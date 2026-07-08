"""
Standard interchange formats: CycloneDX 1.5 (`-f cyclonedx`) so the SBOM can
feed Dependency-Track/OWASP tooling directly, and SARIF 2.1.0 (`-f sarif`)
so findings surface as annotations in GitHub code scanning and other SARIF
consumers.
"""

import json
import uuid

from licenseguard import __version__
from licenseguard.core.evaluator import Finding
from licenseguard.core.license_normalize import NO_LICENSE_FOUND, UNRECOGNIZED_LICENSE
from licenseguard.core.sbom import SBOM

_PURL_TYPES = {
    "npm": "npm",
    "pip": "pypi",
    "go": "golang",
    "cargo": "cargo",
    "bundler": "gem",
    "composer": "composer",
    "nuget": "nuget",
}


def _purl(ecosystem: str, name: str, version: str | None) -> str | None:
    purl_type = _PURL_TYPES.get(ecosystem)
    if purl_type is None:
        return None
    # purl reserves "@" for the version separator; scoped npm names encode
    # their leading "@" (pkg:npm/%40scope/pkg@1.0.0 per the purl spec).
    encoded_name = name.replace("@", "%40", 1) if name.startswith("@") else name
    purl = f"pkg:{purl_type}/{encoded_name}"
    if version:
        purl += f"@{version}"
    return purl


def _cyclonedx_licenses(license_id: str) -> list[dict] | None:
    if not license_id or license_id in (UNRECOGNIZED_LICENSE, NO_LICENSE_FOUND):
        return None
    if " OR " in license_id or " AND " in license_id:
        return [{"expression": license_id}]
    # "name" rather than "id": several catalogued ids (SUL-1.0,
    # RSALv2-OR-SSPLv1, deprecated GPL-2.0) are not valid SPDX ids, and an
    # invalid "id" fails CycloneDX schema validation outright.
    return [{"license": {"name": license_id}}]


def render_cyclonedx(sbom: SBOM) -> str:
    components = []
    for package in sbom.packages:
        component = {
            "type": "library",
            "name": package.name,
            "version": package.version or "",
        }
        purl = _purl(package.ecosystem, package.name, package.version)
        if purl:
            component["purl"] = purl
        licenses = _cyclonedx_licenses(package.license_id)
        if licenses:
            component["licenses"] = licenses
        components.append(component)

    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": sbom.scanned_at.isoformat(),
            "tools": [{"vendor": "LicenseGuard", "name": "licenseguard", "version": __version__}],
            "component": {"type": "application", "name": sbom.scan_target},
        },
        "components": components,
    }
    return json.dumps(document, indent=2)


_SARIF_LEVELS = {"critical": "error", "warning": "warning", "info": "note", "unknown": "note"}


def render_sarif(findings: list[Finding], sbom: SBOM) -> str:
    rules: dict[str, dict] = {}
    results = []
    for finding in findings:
        rules.setdefault(
            finding.rule_id,
            {
                "id": finding.rule_id,
                "shortDescription": {"text": f"License rule {finding.rule_id}"},
                "defaultConfiguration": {"level": _SARIF_LEVELS[finding.severity]},
            },
        )
        message = finding.message.strip()
        if finding.remediation:
            message += f"\n\nRemediation: {finding.remediation.strip()}"
        message += f"\n\nAffected packages: {', '.join(finding.affected_packages)}"
        results.append(
            {
                "ruleId": finding.rule_id,
                "level": _SARIF_LEVELS[finding.severity],
                "message": {"text": message},
                # License findings attach to packages, not source lines — no
                # locations by design. GitHub renders these at repo level.
                "properties": {
                    "license": finding.license_id,
                    "affectedPackages": finding.affected_packages,
                    "declaredLicenses": finding.declared_licenses,
                },
            }
        )

    document = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "LicenseGuard",
                        "version": __version__,
                        "informationUri": "https://pypi.org/project/licenseguard/",
                        "rules": list(rules.values()),
                    }
                },
                "properties": {"scanTarget": sbom.scan_target},
                "results": results,
            }
        ],
    }
    return json.dumps(document, indent=2)
