"""
The core of Obligo: `evaluate()` takes an SBOM (what's installed) and
a Context (how you deploy it) and produces `Finding`s by matching each
package's license against the rules database (license_db/loader.py), then
checking each matching rule's violation conditions against the Context.

Compound licenses follow SPDX semantics. "A OR B" lets the user elect either
one, so the branch whose worst consequence is mildest is elected and the
others are kept only as INFO, naming what was elected. "A AND B" means both
apply and every component is evaluated at full severity.

Before any of that, a package whose licence depends on its version (Redis,
Elasticsearch, Terraform, ...) gets the licence of that release: see
license_db/history.py.

Findings for identical (rule, severity, message) collapse into one entry
with an affected-package list, so 500 packages tripping the same rule don't
produce 500 rows.
"""

import fnmatch
from dataclasses import dataclass, field
from datetime import date
from typing import Literal

from pydantic import BaseModel, Field

from obligo.core.context import Context
from obligo.core.license_normalize import UNRECOGNIZED_LICENSE, normalize
from obligo.core.sbom import SBOM, Package
from obligo.core.severity import SEVERITY_ORDER
from obligo.license_db.history import release_license
from obligo.license_db.loader import (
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
    if package.dev:
        # Build and test tools never reach a customer, whatever the product does.
        return context.model_copy(
            update={
                "deployment_model": "internal",
                "customers_see_ui": False,
                "customers_pay": False,
                "users_interact_over_network": False,
                "you_distribute_modified_version": False,
            }
        )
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
    # Where a version-specific licence was read from, per affected package.
    evidence: list[str] = Field(default_factory=list)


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
    def worst(self) -> int:
        """Rank of the most severe consequence, lower is worse. A component
        with no rule ranks as critical: it may carry obligations we can't see,
        so it must never be the reason a real obligation is waved through."""
        ranks = [SEVERITY_ORDER[violation.severity] for _, violation in self.triggered]
        ranks += [SEVERITY_ORDER["critical"] for _ in self.unmatched]
        return min(ranks, default=SEVERITY_ORDER["safe"])


def _violations(rule: LicenseRule, context: Context, package: Package) -> list[Violation]:
    standalone = package.standalone
    if standalone is None:
        standalone = package.ecosystem in _STANDALONE_ECOSYSTEMS
    return [
        violation
        for violation in rule.violations
        if violation.severity != "safe"
        and violation.applies_to in ("any", "standalone" if standalone else "library")
        and context_matches(context, violation.condition)
    ]


# Installed programs (a deb, a server binary in an image), as opposed to
# libraries that become part of the user's own program.
_STANDALONE_ECOSYSTEMS = {"os", "docker"}


def evaluate(
    sbom: SBOM, context: Context, rules: list[LicenseRule], today: date | None = None
) -> list[Finding]:
    pending: dict[tuple[str, str, str], Finding] = {}

    for package in sbom.packages:
        license_id = package.license_id or normalize(package.raw_license)
        release = release_license(package, today)
        evidence = None
        if release:
            license_id = release.license_id
            evidence = f"{package.name} {package.version}: {license_id} ({release.source})"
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

        # Name-pattern rules exist because licence metadata is often missing
        # (syft reports none for compiled binaries). A version-specific
        # licence is better evidence, so it replaces them.
        name_rules = [
            rule
            for rule in rules
            if not release and rule_matches_package_name(rule, package.name, package.ecosystem)
        ]
        for rule in name_rules:
            for violation in _violations(rule, effective_context, package):
                _fire(pending, rule, violation, context, package, license_id)
        if release and release.converted:
            _add_pending(
                pending,
                rule_id="bsl-converted",
                license_id=license_id,
                severity="info",
                message=release.converted,
                remediation=None,
                package_name=package.name,
                declared_license=license_id,
                evidence=evidence,
            )

        _evaluate_license_expression(
            pending,
            rules,
            license_id,
            effective_context,
            context,
            package,
            already_fired_rule_ids={rule.id for rule in name_rules},
            evidence=evidence,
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
    evidence: str | None,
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
            for violation in _violations(rule, effective_context, package):
                branch.triggered.append((rule, violation))
        branches.append(branch)

    elected = max(branches, key=lambda b: b.worst)
    if any(b.worst < elected.worst for b in branches):
        # The other branches' obligations are avoided by electing this one.
        # They stay visible because someone has to actually make that choice.
        chosen = " AND ".join(elected.components)
        for branch in branches:
            if branch.worst == elected.worst:
                continue
            for rule, violation in branch.triggered:
                _fire(
                    pending, rule, violation, context, package, license_id,
                    severity_override="info",
                    message_override=f"Also offered under {chosen}. Elect that licence and this "
                    f"obligation does not apply: {violation.message.strip()}",
                    evidence=evidence,
                )  # fmt: skip
        branches = [elected]

    for branch in branches:
        for rule, violation in branch.triggered:
            _fire(pending, rule, violation, context, package, license_id, evidence=evidence)
        for component, is_unrecognized in branch.unmatched:
            if is_unrecognized:
                _add_pending(
                    pending,
                    rule_id="unknown",
                    license_id=component,
                    severity="unknown",
                    message="The declared licence text was not recognised. Manual review needed."
                    if package.raw_license
                    else "No licence could be determined: none is recorded locally and no "
                    "registry supplied one. Manual review needed.",
                    remediation=None,
                    package_name=package.name,
                    declared_license=(package.raw_license or "")[:100] or None,
                )
            else:
                _add_pending(
                    pending,
                    rule_id="uncatalogued",
                    license_id=component,
                    severity="info",
                    message=f"Licensed under {component}, which is not yet in "
                    "Obligo's rules database. Manual review recommended.",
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
    evidence: str | None = None,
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
        evidence=evidence,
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
    evidence: str | None = None,
) -> None:
    key = (rule_id, severity, message)
    finding = pending.get(key)
    if finding is None:
        finding = pending[key] = Finding(
            license_id=license_id,
            severity=severity,
            message=message,
            remediation=remediation,
            rule_id=rule_id,
            eligible_tiers=eligible_tiers or [],
        )
    for collected, value in (
        (finding.affected_packages, package_name),
        (finding.declared_licenses, declared_license),
        (finding.evidence, evidence),
    ):
        if value and value not in collected:
            collected.append(value)
