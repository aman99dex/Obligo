"""
The core of LicenseGuard: `evaluate()` takes an SBOM (what's installed) and
a Context (how you deploy it) and produces `Finding`s by matching each
package's license against the rules database (license_db/loader.py), then
checking each matching rule's violation conditions against the Context.

Compound licenses follow SPDX semantics: "A OR B" means the user may elect
either license, so a violation is only reported at full severity if EVERY
branch violates — if a clean branch exists, findings from the other branches
are downgraded to warnings (not dropped: "; "/" / " separators are ambiguous
between genuine choice and Debian-style "different licenses cover different
files" aggregates, so the obligation stays visible). "A AND B" means both
apply and every component is evaluated at full severity.

Findings for identical (rule, severity, message) collapse into one entry
with an affected-package list, so 500 packages tripping the same rule don't
produce 500 rows.
"""

import fnmatch
from dataclasses import dataclass, field
from typing import Literal

from pydantic import BaseModel, Field

from licenseguard.core.context import Context
from licenseguard.core.license_normalize import UNRECOGNIZED_LICENSE, normalize
from licenseguard.core.sbom import SBOM, Package
from licenseguard.core.severity import SEVERITY_ORDER
from licenseguard.license_db.loader import (
    LicenseRule,
    Tier,
    Violation,
    context_matches,
    find_rule_by_id,
    rule_matches_package_name,
)


def _effective_context(context: Context, package: Package) -> Context:
    """
    you_distribute_modified_version applied globally makes GPL/AGPL fire
    against every package in the scan, not just the software actually
    forked. When `modified_packages` is set, it is the authoritative list
    for EVERY ecosystem: only packages matching one of its patterns are
    treated as modified. When it isn't set, ecosystem="os" packages default
    to NOT modified (a user forking one application has no reasonable way
    to have also modified their base OS) while other ecosystems keep the
    global flag — the pre-modified_packages behavior.
    """
    if not context.you_distribute_modified_version:
        return context
    if context.modified_packages:
        explicitly_modified = any(
            fnmatch.fnmatch(package.name, pattern) for pattern in context.modified_packages
        )
        if explicitly_modified:
            return context
        return context.model_copy(update={"you_distribute_modified_version": False})
    if package.ecosystem == "os":
        return context.model_copy(update={"you_distribute_modified_version": False})
    return context


class Finding(BaseModel):
    license_id: str
    severity: Literal["critical", "warning", "info", "unknown"]
    message: str
    remediation: str | None = None
    affected_packages: list[str] = Field(default_factory=list)
    rule_id: str
    eligible_tiers: list[str] = Field(default_factory=list)
    # The actual normalized license(s) the affected packages declared —
    # rule_id/license_id name the RULE that fired, which for name-matched
    # rules (e.g. the redis binary with licenses:[]) is not what the package
    # itself reported.
    declared_licenses: list[str] = Field(default_factory=list)


def _tier_eligible(context: Context, tier: Tier) -> bool:
    return context_matches(context, tier.eligibility)


@dataclass
class _BranchEval:
    """One OR-branch of a compound license, evaluated against the context."""

    components: list[str]
    # (rule, violation) pairs that fired for some AND-component of the branch
    triggered: list[tuple[LicenseRule, Violation]] = field(default_factory=list)
    # Components with no matching rule: (component, is_unrecognized)
    unmatched: list[tuple[str, bool]] = field(default_factory=list)

    @property
    def provably_clean(self) -> bool:
        # A branch is only electable as "clean" when every component matched
        # a catalogued rule and none of its violations fired. An uncatalogued
        # or unrecognized component might carry obligations we can't see.
        return not self.triggered and not self.unmatched


def evaluate(sbom: SBOM, context: Context, rules: list[LicenseRule]) -> list[Finding]:
    pending: dict[tuple[str, str, str], Finding] = {}

    for package in sbom.packages:
        license_id = package.license_id or normalize(package.raw_license)
        effective_context = _effective_context(context, package)

        if package.ecosystem == "vendored":
            # ScanCode text-detection findings are heuristic, not manifest-declared
            # — always warrant manual review regardless of deployment context.
            _add_pending(
                pending,
                rule_id="scancode-text-detection",
                license_id=license_id,
                severity="warning",
                message=f"License text matching {license_id} was found in files not "
                "declared in any package manifest. Manual review needed to confirm "
                "this is accurate and intentional. See affected files below.",
                remediation=None,
                package_name=package.path or package.name,
                declared_license=license_id,
            )
            continue

        # Name-pattern rules fire regardless of the declared license string —
        # they exist precisely because license metadata is often missing
        # (syft reports licenses:[] for compiled binaries).
        name_rules = [
            rule
            for rule in rules
            if rule_matches_package_name(rule, package.name, package.ecosystem)
        ]
        for rule in name_rules:
            for violation in rule.violations:
                if violation.severity == "safe":
                    continue
                if context_matches(effective_context, violation.condition):
                    _fire(pending, rule, violation, context, package, license_id)

        _evaluate_license_expression(
            pending,
            rules,
            license_id,
            effective_context,
            context,
            package,
            already_fired_rule_ids={rule.id for rule in name_rules},
        )

    findings = list(pending.values())
    findings.sort(key=lambda f: SEVERITY_ORDER[f.severity])
    return findings


def _evaluate_license_expression(
    pending: dict,
    rules: list[LicenseRule],
    license_id: str,
    effective_context: Context,
    context: Context,
    package: Package,
    already_fired_rule_ids: set[str],
) -> None:
    branches = []
    for branch_text in license_id.split(" OR "):
        branch = _BranchEval(components=[c for c in branch_text.split(" AND ") if c])
        for component in branch.components:
            if component in already_fired_rule_ids:
                # Already fired unconditionally via a name-pattern match —
                # don't double-report, and don't let it count as clean either
                # (its obligations were assessed on the name path).
                continue
            rule = find_rule_by_id(rules, component)
            if rule is None:
                branch.unmatched.append((component, component == UNRECOGNIZED_LICENSE))
                continue
            for violation in rule.violations:
                if violation.severity == "safe":
                    continue
                if context_matches(effective_context, violation.condition):
                    branch.triggered.append((rule, violation))
        branches.append(branch)

    clean_branch = next((b for b in branches if b.provably_clean), None)

    if len(branches) > 1 and clean_branch is not None:
        # SPDX OR: the user may elect the clean branch, so obligations from
        # the other branches are not violations at full severity. They stay
        # visible as warnings because "; "/" / " license strings are
        # ambiguous between a genuine either/or choice and a Debian-style
        # aggregate where each license covers different files.
        elected = " AND ".join(clean_branch.components)
        for branch in branches:
            for rule, violation in branch.triggered:
                severity = "warning" if violation.severity == "critical" else violation.severity
                message = (
                    f"{violation.message.strip()} Dual-licensed: this obligation applies "
                    f"only if you do not elect the alternative license ({elected}) — or "
                    "if this is a per-file license aggregate rather than a choice. "
                    "Verify which applies."
                )
                _fire(
                    pending, rule, violation, context, package, license_id,
                    severity_override=severity, message_override=message,
                )
        # Unmatched components of non-clean branches are electable away too —
        # no point demanding manual review of a license the user need not accept.
        return

    for branch in branches:
        for rule, violation in branch.triggered:
            _fire(pending, rule, violation, context, package, license_id)
        for component, is_unrecognized in branch.unmatched:
            if is_unrecognized:
                _add_pending(
                    pending,
                    rule_id="unknown",
                    license_id=component,
                    severity="unknown",
                    message=f"Could not determine a valid license (raw value: "
                    f"{package.raw_license!r}). Manual review needed.",
                    remediation=None,
                    package_name=package.name,
                    declared_license=license_id,
                )
            else:
                _add_pending(
                    pending,
                    rule_id="uncatalogued",
                    license_id=component,
                    severity="info",
                    message=f"Licensed under {component}, which is not yet in "
                    "LicenseGuard's rules database. Manual review recommended.",
                    remediation=None,
                    package_name=package.name,
                    declared_license=license_id,
                )


def _fire(
    pending: dict,
    rule: LicenseRule,
    violation: Violation,
    context: Context,
    package: Package,
    license_id: str,
    severity_override: str | None = None,
    message_override: str | None = None,
) -> None:
    eligible = [tier.name for tier in violation.tiers if _tier_eligible(context, tier)]
    _add_pending(
        pending,
        rule_id=rule.id,
        license_id=rule.id,
        severity=severity_override or violation.severity,
        message=message_override or violation.message,
        remediation=violation.remediation,
        package_name=package.name,
        eligible_tiers=eligible,
        declared_license=license_id,
    )


def _add_pending(
    pending: dict[tuple[str, str, str], Finding],
    *,
    rule_id: str,
    license_id: str,
    severity: str,
    message: str,
    remediation: str | None,
    package_name: str,
    eligible_tiers: list[str] | None = None,
    declared_license: str | None = None,
) -> None:
    key = (rule_id, severity, message)
    if key in pending:
        if package_name not in pending[key].affected_packages:
            pending[key].affected_packages.append(package_name)
        if declared_license and declared_license not in pending[key].declared_licenses:
            pending[key].declared_licenses.append(declared_license)
    else:
        pending[key] = Finding(
            license_id=license_id,
            severity=severity,
            message=message,
            remediation=remediation,
            affected_packages=[package_name],
            rule_id=rule_id,
            eligible_tiers=eligible_tiers or [],
            declared_licenses=[declared_license] if declared_license else [],
        )
