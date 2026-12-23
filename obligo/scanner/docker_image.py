"""
Docker image scanning via Syft — works fully offline against a local image
or directly against a registry, no vulnerability DB needed. `_map_ecosystem`
is the seam between syft's artifact-type vocabulary and Obligo's own
ecosystem labels (Package.ecosystem); it's also what routes OS-level/binary
artifacts to the "os" ecosystem so evaluator.py's modified-version exemption
applies to them (see _effective_context in core/evaluator.py).
"""

import json
import logging
import os
import re
import shutil
import subprocess
from datetime import datetime, timezone

from obligo.core.sbom import SBOM, Package
from obligo.errors import ObligoError
from obligo.scanner.codebase import _capture_scanner_warnings, fill_missing_licenses
from obligo.scanner.sbom_file import join_licenses, parse_purl

logger = logging.getLogger(__name__)

_REGISTRY_PATTERNS = {
    "ecr": re.compile(r"^\d{12}\.dkr\.ecr\.[\w-]+\.amazonaws\.com/"),
    "gcr": re.compile(r"^(gcr\.io|[\w-]+\.pkg\.dev)/"),
    "acr": re.compile(r"^[\w-]+\.azurecr\.io/"),
}

# "binary" covers base-image binaries syft can only fingerprint by content
# (e.g. busybox) — these ship as part of the OS image, not something a user
# forked, so they get the same "os" treatment as apk/deb/rpm packages for
# _effective_context's modified-version exemption (see evaluator.py).
_OS_PACKAGE_TYPES = {"apk", "deb", "rpm", "binary"}


def detect_private_registry(image_ref: str) -> str | None:
    for registry, pattern in _REGISTRY_PATTERNS.items():
        if pattern.match(image_ref):
            return registry
    return None


def auth_instructions(image_ref: str, registry: str) -> str:
    if registry == "ecr":
        match = re.match(r"^(\d{12})\.dkr\.ecr\.([\w-]+)\.amazonaws\.com/", image_ref)
        account, region = match.groups() if match else ("<account>", "<region>")
        host = f"{account}.dkr.ecr.{region}.amazonaws.com"
        return (
            f"ECR image detected. Authenticate first:\n"
            f"  aws ecr get-login-password --region {region} | "
            f"docker login --username AWS --password-stdin {host}"
        )
    if registry == "gcr":
        return "GCR/Artifact Registry image detected. Authenticate first:\n  gcloud auth configure-docker"
    if registry == "acr":
        match = re.match(r"^([\w-]+)\.azurecr\.io/", image_ref)
        name = match.group(1) if match else "<registry>"
        return f"ACR image detected. Authenticate first:\n  az acr login --name {name}"
    return "Private registry detected. Authenticate with `docker login` before scanning."


def scan_docker_image(image_ref: str, online: bool = True) -> SBOM:
    if shutil.which("syft") is None:
        raise ObligoError(
            "syft is not installed. Install it with:\n"
            "  macOS: brew install syft\n"
            "  Linux: curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh"
        )

    registry = detect_private_registry(image_ref)
    if registry:
        logger.warning(auth_instructions(image_ref, registry))

    # syft may pull a multi-GB image from a slow or unreachable registry —
    # without a ceiling that blocks a CI job indefinitely.
    timeout = int(os.environ.get("OBLIGO_SYFT_TIMEOUT", "600"))
    try:
        result = subprocess.run(
            ["syft", image_ref, "-o", "json"],
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        raise ObligoError(
            f"syft timed out after {timeout}s scanning {image_ref} "
            "(override with OBLIGO_SYFT_TIMEOUT)"
        ) from exc
    if result.returncode != 0:
        hint = f"\n\n{auth_instructions(image_ref, registry)}" if registry else ""
        raise ObligoError(f"syft failed to scan {image_ref}:\n{result.stderr.strip()}{hint}")

    try:
        data = json.loads(result.stdout or "{}")
    except json.JSONDecodeError as exc:
        raise ObligoError(
            f"syft produced unparseable JSON for {image_ref} ({exc}) — "
            "cannot report a package list for this image"
        ) from exc
    warnings: list[str] = []
    packages = [
        _to_package(artifact, image_ref)
        for artifact in data.get("artifacts", [])
        # ".redis-rundeps": a bookmark made by `apk add --virtual`, not software.
        if not (artifact.get("type") == "apk" and artifact.get("name", "").startswith("."))
    ]
    with _capture_scanner_warnings(warnings):
        fill_missing_licenses(packages, online)

    return SBOM(
        packages=packages,
        scan_target=image_ref,
        scanned_at=datetime.now(timezone.utc),
        scanner="syft",
        warnings=warnings,
    )


def _to_package(artifact: dict, image_ref: str) -> Package:
    values = []
    for lic in artifact.get("licenses") or []:
        value = (lic.get("value") or lic.get("spdxExpression")) if isinstance(lic, dict) else lic
        # syft reports a licence file it could not identify by its hash.
        if value and not str(value).startswith("sha256:"):
            values.append(str(value))
    artifact_type = artifact.get("type", "")
    name, version = artifact.get("name", "unknown"), artifact.get("version")
    ecosystem = _map_ecosystem(artifact_type)
    if ecosystem == "maven" and (parsed := parse_purl(artifact.get("purl") or "")):
        name = parsed[1]  # syft names a jar by its artifactId alone
    if ecosystem == "go" and str(version).startswith(("v0.0.0-", "UNKNOWN", "(devel)")):
        version = _tag_version(image_ref, name) or version
    return Package(
        name=name,
        version=version,
        raw_license=join_licenses(values, ecosystem),
        ecosystem=ecosystem,  # type: ignore[arg-type]
        source=image_ref,
        path=_first_location(artifact),
    )


def _tag_version(image_ref: str, module: str) -> str | None:
    """Release version of an image's main Go binary from the image tag, when
    the binary itself only carries a pseudo-version: hashicorp/terraform:1.6.6
    reports github.com/hashicorp/terraform v0.0.0-20231213175811-..."""
    repository, _, tag = image_ref.partition("@")[0].rpartition(":")
    same_name = repository.rsplit("/", 1)[-1] == module.rsplit("/", 1)[-1]
    return tag if same_name and re.match(r"v?\d+\.\d+", tag) else None


_SYFT_TYPES = {
    "npm": "npm",
    "node": "npm",
    "python": "pip",
    "python-package": "pip",
    "go-module": "go",
    "php-composer": "composer",
    "rust-crate": "cargo",
    "dotnet": "nuget",
    "gem": "bundler",
    "java-archive": "maven",
    "jenkins-plugin": "maven",
}


def _map_ecosystem(artifact_type: str) -> str:
    if artifact_type in _OS_PACKAGE_TYPES:
        return "os"
    return _SYFT_TYPES.get(artifact_type, "docker")


def _first_location(artifact: dict) -> str | None:
    locations = artifact.get("locations") or []
    if locations and isinstance(locations[0], dict):
        return locations[0].get("path")
    return None
