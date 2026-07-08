"""
Kubernetes scanning: enumerates running pods in a namespace (or across all
namespaces) via `kubectl get pods -o json`, extracts each container's image
reference, and scans each unique image with the same syft-backed Docker
scanner used for `scan docker`. No kubernetes Python client dependency —
shelling out to kubectl avoids version-skew issues between that library and
whatever cluster the user's kubeconfig points at.
"""

import json
import logging
import shutil
import subprocess
from datetime import datetime, timezone

from licenseguard.core.sbom import SBOM, Package
from licenseguard.errors import LicenseGuardError
from licenseguard.scanner.docker_image import scan_docker_image

logger = logging.getLogger(__name__)


def _extract_images(pods_json: dict) -> list[str]:
    images = set()
    for pod in pods_json.get("items", []):
        spec = pod.get("spec", {})
        for container in spec.get("containers", []) + spec.get("initContainers", []):
            image = container.get("image")
            if image:
                images.add(image)
    return sorted(images)


def scan_k8s(namespace: str | None = None, kubeconfig: str | None = None) -> SBOM:
    if shutil.which("kubectl") is None:
        raise LicenseGuardError(
            "kubectl is not installed or not on PATH. Install it and configure "
            "a kubeconfig before running `licenseguard scan k8s`."
        )

    cmd = ["kubectl", "get", "pods", "-o", "json"]
    if namespace:
        cmd += ["-n", namespace]
    else:
        cmd += ["--all-namespaces"]
    if kubeconfig:
        cmd += ["--kubeconfig", kubeconfig]

    result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    if result.returncode != 0:
        raise LicenseGuardError(
            f"kubectl failed to list pods:\n{result.stderr.strip()}\n\n"
            "Check that your kubeconfig is set and the cluster is reachable "
            "(`kubectl cluster-info`)."
        )

    try:
        pods_json = json.loads(result.stdout or "{}")
    except json.JSONDecodeError as exc:
        raise LicenseGuardError(f"Could not parse kubectl output as JSON: {exc}") from exc

    images = _extract_images(pods_json)
    if not images:
        scope = f"namespace '{namespace}'" if namespace else "any namespace"
        logger.warning("No running pods found in %s", scope)

    packages: list[Package] = []
    warnings: list[str] = []
    for image_ref in images:
        try:
            docker_sbom = scan_docker_image(image_ref)
        except LicenseGuardError as exc:
            warnings.append(
                f"Pod image {image_ref} was NOT scanned: {exc} — cluster images "
                "are pulled and scanned with the local syft, so this machine "
                "needs registry access/credentials for them. Findings for this "
                "cluster are INCOMPLETE."
            )
            continue
        packages.extend(docker_sbom.packages)

    scope = f"namespace={namespace}" if namespace else "all-namespaces"
    return SBOM(
        packages=packages,
        scan_target=f"k8s:{scope}",
        scanned_at=datetime.now(timezone.utc),
        scanner="kubectl+syft",
        warnings=warnings,
    )
