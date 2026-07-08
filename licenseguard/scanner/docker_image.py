"""
Docker image scanning via Syft — works fully offline against a local image
or directly against a registry, no vulnerability DB needed. `_map_ecosystem`
is the seam between syft's artifact-type vocabulary and LicenseGuard's own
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

from licenseguard.core.license_normalize import normalize
from licenseguard.core.sbom import SBOM, Package
from licenseguard.errors import LicenseGuardError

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


def scan_docker_image(image_ref: str) -> SBOM:
    if shutil.which("syft") is None:
        raise LicenseGuardError(
            "syft is not installed. Install it with:\n"
            "  macOS: brew install syft\n"
            "  Linux: curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh"
        )

    registry = detect_private_registry(image_ref)
    if registry:
        logger.warning(auth_instructions(image_ref, registry))

    # syft may pull a multi-GB image from a slow or unreachable registry —
    # without a ceiling that blocks a CI job indefinitely.
    timeout = int(os.environ.get("LICENSEGUARD_SYFT_TIMEOUT", "600"))
    try:
        result = subprocess.run(
            ["syft", image_ref, "-o", "json"],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        raise LicenseGuardError(
            f"syft timed out after {timeout}s scanning {image_ref} "
            "(override with LICENSEGUARD_SYFT_TIMEOUT)"
        ) from exc
    if result.returncode != 0:
        hint = f"\n\n{auth_instructions(image_ref, registry)}" if registry else ""
        raise LicenseGuardError(
            f"syft failed to scan {image_ref}:\n{result.stderr.strip()}{hint}"
        )

    try:
        data = json.loads(result.stdout or "{}")
    except json.JSONDecodeError as exc:
        raise LicenseGuardError(
            f"syft produced unparseable JSON for {image_ref} ({exc}) — "
            "cannot report a package list for this image"
        ) from exc
    packages = []
    for artifact in data.get("artifacts", []):
        raw_licenses = artifact.get("licenses", [])
        license_values = []
        for lic in raw_licenses:
            if isinstance(lic, dict):
                value = lic.get("value") or lic.get("spdxExpression")
            else:
                value = lic
            if value:
                license_values.append(value)
        raw_license = " OR ".join(license_values) if license_values else None

        artifact_type = artifact.get("type", "")
        ecosystem = _map_ecosystem(artifact_type)

        packages.append(
            Package(
                name=artifact.get("name", "unknown"),
                version=artifact.get("version"),
                raw_license=raw_license,
                license_id=normalize(raw_license),
                ecosystem=ecosystem,
                source=image_ref,
                path=_first_location(artifact),
            )
        )

    return SBOM(
        packages=packages,
        scan_target=image_ref,
        scanned_at=datetime.now(timezone.utc),
        scanner="syft",
    )


def _map_ecosystem(artifact_type: str) -> str:
    if artifact_type in ("npm", "node"):
        return "npm"
    if artifact_type in ("python", "python-package"):
        return "pip"
    if artifact_type in ("go-module",):
        return "go"
    if artifact_type in ("php-composer",):
        return "composer"
    if artifact_type in ("rust-crate",):
        return "cargo"
    if artifact_type in ("dotnet",):
        return "nuget"
    if artifact_type in ("gem",):
        return "bundler"
    if artifact_type in _OS_PACKAGE_TYPES:
        return "os"
    return "docker"


def _first_location(artifact: dict) -> str | None:
    locations = artifact.get("locations") or []
    if locations and isinstance(locations[0], dict):
        return locations[0].get("path")
    return None
