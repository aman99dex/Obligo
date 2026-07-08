"""
The core of LicenseGuard: `evaluate()` takes an SBOM (what's installed) and
a Context (how you deploy it) and produces `Finding`s by matching each
package's license against the rules database (license_db/loader.py), then
checking each matching rule's violation conditions against the Context.
Findings for identical (rule, severity, message) collapse into one entry
with an affected-package list, so 500 packages tripping the same rule don't
produce 500 rows.
"""

import fnmatch
from typing import Literal

from pydantic import BaseModel, Field

from licenseguard.core.context import Context
from licenseguard.license_db.loader import (
    LicenseRule,
    Tier,
    context_matches,
    find_rules_for_package,
)
from licenseguard.core.license_normalize import UNRECOGNIZED_LICENSE, normalize
from licenseguard.core.sbom import SBOM, Package
from licenseguard.core.severity import SEVERITY_ORDER


def _effective_context(context: Context, package: Package) -> Context:
    """
    you_distribute_modified_version applied globally makes GPL/AGPL fire
    against every OS-level package (busybox, bash, git) in a Docker image,
    not just the software actually forked. Packages explicitly listed in
    modified_packages are always treated as modified; ecosystem="os"
    packages default to NOT modified otherwise, since a user forking one
    application has no reasonable way to have also modified their base OS.
    """
    if not context.you_distribute_modified_version:
        return context
    explicitly_modified = any(
        fnmatch.fnmatch(package.name, pattern) for pattern in context.modified_packages
    )
    if explicitly_modified or package.ecosystem != "os":
        return context
    return context.model_copy(update={"you_distribute_modified_version": False})


class Finding(BaseModel):
    license_id: str
    severity: Literal["critical", "warning", "info", "unknown"]
    message: str
    remediation: str | None = None
    affected_packages: list[str] = Field(default_factory=list)
    rule_id: str
    eligible_tiers: list[str] = Field(default_factory=list)


def _tier_eligible(context: Context, tier: Tier) -> bool:
    return context_matches(context, tier.eligibility)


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
            )
            continue

        matched_rules = find_rules_for_package(rules, package.name, license_id)

        if not matched_rules:
            if license_id == UNRECOGNIZED_LICENSE:
                _add_pending(
                    pending,
                    rule_id="unknown",
                    license_id=license_id,
                    severity="unknown",
                    message=f"Could not determine a valid license (raw value: "
                    f"{package.raw_license!r}). Manual review needed.",
                    remediation=None,
                    package_name=package.name,
                )
            else:
                _add_pending(
                    pending,
                    rule_id="uncatalogued",
                    license_id=license_id,
                    severity="info",
                    message=f"Licensed under {license_id}, which is not yet in "
                    "LicenseGuard's rules database. Manual review recommended.",
                    remediation=None,
                    package_name=package.name,
                )
            continue

        for rule in matched_rules:
            if not rule.violations:
                continue
            for violation in rule.violations:
                if violation.severity == "safe":
                    continue
                if context_matches(effective_context, violation.condition):
                    eligible = [
                        tier.name for tier in violation.tiers if _tier_eligible(context, tier)
                    ]
                    _add_pending(
                        pending,
                        rule_id=rule.id,
                        license_id=rule.id,
                        severity=violation.severity,
                        message=violation.message,
                        remediation=violation.remediation,
                        package_name=package.name,
                        eligible_tiers=eligible,
                    )

    findings = list(pending.values())
    findings.sort(key=lambda f: SEVERITY_ORDER[f.severity])
    return findings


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
) -> None:
    key = (rule_id, severity, message)
    if key in pending:
        if package_name not in pending[key].affected_packages:
            pending[key].affected_packages.append(package_name)
    else:
        pending[key] = Finding(
            license_id=license_id,
            severity=severity,
            message=message,
            remediation=remediation,
            affected_packages=[package_name],
            rule_id=rule_id,
            eligible_tiers=eligible_tiers or [],
        )
