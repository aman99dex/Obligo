"""
Reads an SBOM another tool already produced (CycloneDX JSON or SPDX 2.x JSON),
so syft, Trivy or a build plugin can do the package discovery and Obligo only
the licence evaluation.
"""

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote

from obligo.core.license_normalize import NO_LICENSE_FOUND, UNRECOGNIZED_LICENSE
from obligo.core.sbom import SBOM, Package
from obligo.errors import ObligoError
from obligo.license_db.history import release_license

_PURL_ECOSYSTEMS = {
    "npm": "npm",
    "pypi": "pip",
    "golang": "go",
    "cargo": "cargo",
    "gem": "bundler",
    "composer": "composer",
    "nuget": "nuget",
    "maven": "maven",
    "deb": "os",
    "rpm": "os",
    "apk": "os",
    "alpm": "os",
}
# SPDX for "nobody looked" and "looked, could not tell".
_SPDX_EMPTY = {"NOASSERTION", "NONE", ""}


def parse_purl(purl: str) -> tuple[str, str, str | None] | None:
    """(ecosystem, name, version) from a package URL, or None for a type with
    no ecosystem here. https://github.com/package-url/purl-spec"""
    if not purl.startswith("pkg:"):
        return None
    body = purl[4:].split("#", 1)[0].split("?", 1)[0]
    kind, _, path = body.lstrip("/").partition("/")
    ecosystem = _PURL_ECOSYSTEMS.get(kind.lower())
    # The version separator is the last "@" after the last "/": an npm scope
    # may also be written with a literal "@".
    head, slash, tail = path.rpartition("/")
    name, _, version = tail.partition("@")
    if ecosystem is None or not name:
        return None
    namespace, name = unquote(head), unquote(name)
    if ecosystem == "maven":
        name = f"{namespace}:{name}"
    elif slash and ecosystem != "os":  # a deb's namespace is the distribution
        name = f"{namespace}/{name}"
    return ecosystem, name, unquote(version) or None


def join_licenses(values: list[str], ecosystem: str) -> str | None:
    """One expression from a flat list. Distro packages list what each file is
    under, so all apply; language packages list what the author offers."""
    if len(values) == 1:
        return values[0]
    joiner = " AND " if ecosystem == "os" else " OR "
    return joiner.join(f"({v})" for v in values) or None


def set_go_versions_from_tag(packages: list[Package], image_ref: str) -> None:
    """Take an image's main Go module version from the image tag when the
    binary has none: hashicorp/terraform:1.6.6 reports
    github.com/hashicorp/terraform v0.0.0-20231213175811-..."""
    repository, _, tag = image_ref.partition("@")[0].rpartition(":")
    if not re.match(r"v?\d+\.\d+", tag):
        return
    for package in packages:
        if (
            package.ecosystem == "go"
            and str(package.version).startswith(("v0.0.0-", "UNKNOWN", "(devel)"))
            and package.name.rsplit("/", 1)[-1] == repository.rsplit("/", 1)[-1]
        ):
            package.version = tag


def mark_third_party_programs(packages: list[Package]) -> None:
    """A Go module inside a published program (Grafana's binary contains AGPL
    libraries) is not linked into the user's code. A binary whose main module
    has no known public licence may be the user's own and stays unmarked."""
    published = {
        p.name
        for p in packages
        if p.name == p.main_module
        and (release_license(p) or p.license_id not in (UNRECOGNIZED_LICENSE, NO_LICENSE_FOUND))
    }
    for package in packages:
        if package.main_module in published:
            package.standalone = True


def _cyclonedx_components(document: dict) -> list[dict]:
    found = []
    stack = list(document.get("components") or [])
    while stack:
        component = stack.pop()
        if isinstance(component, dict):
            found.append(component)
            stack.extend(component.get("components") or [])
    return found


def _cyclonedx_package(component: dict, source: str) -> Package | None:
    if component.get("type") in ("file", "operating-system", "device", "data"):
        return None
    values = []
    for choice in component.get("licenses") or []:
        lic = choice.get("license") or {}
        if value := choice.get("expression") or lic.get("id") or lic.get("name"):
            values.append(value)
    group = component.get("group")
    name = f"{group}/{component.get('name')}" if group else component.get("name")
    package = _package(name, component.get("version"), component.get("purl"), values, source)
    if package:
        for item in component.get("properties") or []:
            if item.get("name") == "syft:metadata:mainModule":
                package.main_module = item.get("value")
        # Conan, CocoaPods, Swift, ... or no purl at all.
        if package.ecosystem == "docker" and component.get("type") in ("library", "framework"):
            package.standalone = False
    return package


def _spdx_package(entry: dict, source: str) -> Package | None:
    purl = next(
        (
            ref.get("referenceLocator")
            for ref in entry.get("externalRefs") or []
            if ref.get("referenceType") == "purl"
        ),
        None,
    )
    # Concluded is a reviewer's finding and outranks what the author declared.
    stated = [entry.get("licenseConcluded"), entry.get("licenseDeclared")]
    value = next((v for v in stated if v and v not in _SPDX_EMPTY), None)
    package = _package(
        entry.get("name"), entry.get("versionInfo"), purl, [value] if value else [], source
    )
    if package and package.ecosystem == "docker":
        purpose = entry.get("primaryPackagePurpose")
        # "generic" is what syft calls the binaries it recognises.
        if purpose == "LIBRARY" or (not purpose and not (purl or "").startswith("pkg:generic/")):
            package.standalone = False
    return package


def _package(
    name: str | None, version: str | None, purl: str | None, licenses: list[str], source: str
) -> Package | None:
    parsed = parse_purl(purl or "")
    if parsed:
        ecosystem, name, version = parsed[0], parsed[1], parsed[2] or version
    else:
        ecosystem = "docker"  # no usable purl: an opaque binary or application
    if not name:
        return None
    return Package(
        name=name,
        version=str(version) if version else None,
        raw_license=join_licenses(licenses, ecosystem),
        ecosystem=ecosystem,  # type: ignore[arg-type]
        source=source,
        private=bool(re.search(r"[?&](repository_url|vcs_url|download_url)=", purl or "")),
    )


def scan_sbom_file(path: Path, online: bool = True) -> SBOM:
    from obligo.scanner.codebase import _capture_scanner_warnings, fill_missing_licenses

    try:
        document = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError) as exc:
        raise ObligoError(f"Could not read SBOM {path}: {exc}") from exc
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ObligoError(
            f"{path} is not JSON ({exc}). CycloneDX and SPDX are supported in their JSON form."
        ) from exc
    document = document if isinstance(document, dict) else {}
    try:
        image_ref = ""
        if document.get("bomFormat") == "CycloneDX":
            subject = (document.get("metadata") or {}).get("component") or {}
            image_ref = f"{subject.get('name')}:{subject.get('version')}"
            candidates = [_cyclonedx_package(c, path.name) for c in _cyclonedx_components(document)]
        elif str(document.get("spdxVersion", "")).startswith("SPDX-2"):
            described = set(document.get("documentDescribes") or []) | {
                r.get("relatedSpdxElement")
                for r in document.get("relationships") or []
                if r.get("relationshipType") == "DESCRIBES"
            }
            # The described element is the scanned thing itself.
            candidates = [
                _spdx_package(entry, path.name)
                for entry in document.get("packages") or []
                if entry.get("SPDXID") not in described or len(document["packages"]) == 1
            ]
        else:
            raise ObligoError(f"{path} is neither CycloneDX JSON nor SPDX 2.x JSON")
    except (AttributeError, TypeError, ValueError) as exc:
        raise ObligoError(f"{path} does not follow its SBOM schema: {exc}") from exc

    packages = [p for p in candidates if p]
    warnings: list[str] = []
    set_go_versions_from_tag(packages, image_ref)
    with _capture_scanner_warnings(warnings):
        fill_missing_licenses(packages, online)
    mark_third_party_programs(packages)
    if not packages:
        warnings.append(f"{path} lists no packages")
    return SBOM(
        packages=packages,
        scan_target=str(path),
        scanned_at=datetime.now(timezone.utc),
        scanner="sbom-file",
        warnings=warnings,
    )
