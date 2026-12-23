"""
Standard interchange formats: CycloneDX 1.5 (`-f cyclonedx`) so the SBOM can
feed Dependency-Track/OWASP tooling directly, and SARIF 2.1.0 (`-f sarif`)
so findings surface as alerts in GitHub code scanning and other SARIF
consumers. Both are validated against the official schemas in the test suite.
"""

import json
import re
import uuid
from urllib.parse import quote

from obligo import __version__
from obligo.core.evaluator import Finding
from obligo.core.license_normalize import (
    CYCLONEDX_IDS,
    NO_LICENSE_FOUND,
    SPDX_IDS,
    UNRECOGNIZED_LICENSE,
)
from obligo.core.sbom import SBOM
from obligo.license_db.history import effective_license

_PURL_TYPES = {
    "npm": "npm",
    "pip": "pypi",
    "go": "golang",
    "cargo": "cargo",
    "bundler": "gem",
    "composer": "composer",
    "nuget": "nuget",
    "maven": "maven",
}


def _purl(ecosystem: str, name: str, version: str | None) -> str | None:
    purl_type = _PURL_TYPES.get(ecosystem)
    if purl_type is None:
        return None
    # Every segment is percent-encoded: pkg:npm/%40scope/pkg@1.0.0. A Maven
    # group:artifact becomes namespace/name.
    segments = (name.replace(":", "/", 1) if ecosystem == "maven" else name).split("/")
    purl = f"pkg:{purl_type}/{'/'.join(quote(s, safe='') for s in segments)}"
    if version:
        purl += f"@{quote(version, safe='')}"
    return purl


_SENTINELS = (UNRECOGNIZED_LICENSE, NO_LICENSE_FOUND)


def _cyclonedx_licenses(license_id: str) -> list[dict] | None:
    parts = re.split(r" (?:OR|AND) ", license_id)
    if not license_id or any(part in _SENTINELS for part in parts):
        return None
    if len(parts) == 1:
        # "id" is an enum in the schema; anything else goes in "name".
        return [{"license": {"id" if license_id in CYCLONEDX_IDS else "name": license_id}}]
    tokens = re.split(r"( OR | AND )", license_id)
    tokens[::2] = [t if t in SPDX_IDS else f"LicenseRef-{t}" for t in tokens[::2]]
    return [{"expression": "".join(tokens)}]


def render_cyclonedx(sbom: SBOM) -> str:
    components = []
    for index, package in enumerate(sbom.packages):
        component = {
            "type": "application" if package.ecosystem == "docker" else "library",
            "bom-ref": f"{index}:{package.name}@{package.version or ''}",
            "name": package.name,
            "version": package.version or "",
        }
        purl = _purl(package.ecosystem, package.name, package.version)
        if purl:
            component["purl"] = purl
        licenses = _cyclonedx_licenses(effective_license(package))
        if licenses:
            component["licenses"] = licenses
        if package.dev:
            component["scope"] = "excluded"  # present at build time, not at run time
        components.append(component)

    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": sbom.scanned_at.isoformat(),
            "tools": [{"vendor": "Obligo", "name": "obligo", "version": __version__}],
            "component": {"type": "application", "name": sbom.scan_target},
        },
        "components": components,
    }
    return json.dumps(document, indent=2)


_SARIF_LEVELS = {"critical": "error", "warning": "warning", "info": "note", "unknown": "note"}


def _sarif_location(source: str) -> dict:
    # GitHub code scanning drops results without a location. A lockfile path
    # is relative to the scanned directory, which should be the repo root;
    # an image reference is not a file, but this is how Trivy reports it too.
    return {
        "physicalLocation": {
            "artifactLocation": {"uri": quote(source), "uriBaseId": "%SRCROOT%"},
            "region": {"startLine": 1},
        }
    }


def render_sarif(findings: list[Finding], sbom: SBOM) -> str:
    rules: dict[str, dict] = {}
    results = []
    sources: dict[str, list[str]] = {}
    for package in sbom.packages:
        sources.setdefault(package.name, []).append(package.source)
    for finding in findings:
        rules.setdefault(
            finding.rule_id,
            {
                "id": finding.rule_id,
                "shortDescription": {"text": f"License rule {finding.rule_id}"},
                "helpUri": "https://github.com/aman99dex/Obligo/tree/main/obligo/license_db/rules",
                "defaultConfiguration": {"level": _SARIF_LEVELS[finding.severity]},
            },
        )
        message = finding.message.strip()
        if finding.remediation:
            message += f"\n\nRemediation: {finding.remediation.strip()}"
        # One alert per file, so each can be triaged where it was introduced.
        by_source: dict[str, list[str]] = {}
        for name in finding.affected_packages:
            for source in sources.get(name) or [sbom.scan_target]:
                by_source.setdefault(source, [])
                if name not in by_source[source]:
                    by_source[source].append(name)
        for source, names in by_source.items():
            results.append(
                {
                    "ruleId": finding.rule_id,
                    "level": _SARIF_LEVELS[finding.severity],
                    "message": {"text": f"{message}\n\nAffected packages: {', '.join(names)}"},
                    "locations": [_sarif_location(source)],
                    "properties": {
                        "license": finding.license_id,
                        "affectedPackages": names,
                        "declaredLicenses": finding.declared_licenses,
                        "evidence": finding.evidence,
                    },
                }
            )

    document = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Obligo",
                        "version": __version__,
                        "informationUri": "https://pypi.org/project/obligo/",
                        "rules": list(rules.values()),
                    }
                },
                "originalUriBaseIds": {
                    "%SRCROOT%": {"description": {"text": "Root of the scanned directory"}}
                },
                "properties": {"scanTarget": sbom.scan_target, "warnings": sbom.warnings},
                "results": results,
            }
        ],
    }
    return json.dumps(document, indent=2)
