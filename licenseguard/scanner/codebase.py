import json
import logging
import shutil
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path

import yaml

from licenseguard.errors import LicenseGuardError
from licenseguard.license_normalize import normalize
from licenseguard.sbom import SBOM, Package

logger = logging.getLogger(__name__)

_IGNORED_DIRS = {"node_modules", ".venv", "venv", ".git", "__pycache__", "dist", "build"}


def scan_npm(project_path: Path) -> list[Package]:
    package_json = project_path / "package.json"
    try:
        json.loads(package_json.read_text())
    except json.JSONDecodeError as exc:
        raise LicenseGuardError(
            f"{package_json} is not valid JSON ({exc}). license-checker would "
            "silently report zero packages for this — fix the manifest and re-scan."
        ) from exc

    if shutil.which("license-checker") is None:
        logger.warning("license-checker not found on PATH — skipping npm scan")
        return []

    result = subprocess.run(
        ["license-checker", "--json"],
        cwd=project_path,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise LicenseGuardError(
            f"license-checker failed in {project_path}:\n{result.stderr.strip()}"
        )

    data = json.loads(result.stdout or "{}")
    packages = []
    for key, info in data.items():
        name, _, version = key.rpartition("@")
        name = name or key
        raw_license = info.get("licenses")
        if isinstance(raw_license, list):
            raw_license = " OR ".join(raw_license)
        packages.append(
            Package(
                name=name,
                version=version or None,
                raw_license=raw_license,
                license_id=normalize(raw_license),
                ecosystem="npm",
                source=str(project_path),
                path=info.get("path"),
            )
        )
    return packages


def _target_python(project_path: Path) -> str | None:
    """Finds the project's own interpreter so pip-licenses inspects the
    packages actually installed for this project, not whatever environment
    LicenseGuard itself happens to be running in."""
    for candidate in (project_path / ".venv" / "bin" / "python", project_path / "venv" / "bin" / "python"):
        if candidate.exists():
            return str(candidate)
    return None


def scan_pip(project_path: Path) -> list[Package]:
    if shutil.which("pip-licenses") is None:
        logger.warning("pip-licenses not found on PATH — skipping pip scan")
        return []

    cmd = ["pip-licenses", "--format=json", "--with-urls"]
    target_python = _target_python(project_path)
    if target_python:
        cmd += ["--python", target_python]
    else:
        logger.warning(
            "No .venv found in %s — pip-licenses will inspect the current "
            "interpreter's environment instead, which may not reflect this "
            "project's actual dependencies.",
            project_path,
        )

    result = subprocess.run(
        cmd,
        cwd=project_path,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise LicenseGuardError(
            f"pip-licenses failed in {project_path}:\n{result.stderr.strip()}"
        )

    data = json.loads(result.stdout or "[]")
    packages = []
    for entry in data:
        raw_license = entry.get("License")
        packages.append(
            Package(
                name=entry.get("Name", "unknown"),
                version=entry.get("Version"),
                raw_license=raw_license,
                license_id=normalize(raw_license),
                ecosystem="pip",
                source=str(project_path),
                path=None,
            )
        )
    return packages


def scan_go(project_path: Path) -> list[Package]:
    if shutil.which("go-licenses") is None:
        logger.warning("go-licenses not found on PATH — skipping go scan")
        return []

    result = subprocess.run(
        ["go-licenses", "csv", "./..."],
        cwd=project_path,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        logger.warning(
            "go-licenses exited non-zero in %s — skipping go scan (%s)",
            project_path,
            result.stderr.strip(),
        )
        return []

    packages = []
    for line in result.stdout.splitlines():
        parts = line.strip().split(",")
        if len(parts) != 3:
            continue
        module_path, _url, raw_license = parts
        packages.append(
            Package(
                name=module_path,
                version=None,
                raw_license=raw_license,
                license_id=normalize(raw_license),
                ecosystem="go",
                source=str(project_path),
                path=None,
            )
        )
    return packages


def extract_compose_images(compose_path: Path) -> list[str]:
    data = yaml.safe_load(compose_path.read_text()) or {}
    services = data.get("services") or {}
    images = []
    for service in services.values():
        image = service.get("image") if isinstance(service, dict) else None
        if image:
            images.append(image)
    return images


def scan_vendored_licenses(project_path: Path) -> list[Package]:
    """
    Secondary pass via ScanCode Toolkit: detects license text in files that
    aren't declared in any manifest (vendored/inlined code). Manifest-based
    scanners (license-checker, pip-licenses, go-licenses) are blind to this —
    see the "Manifest-Only Scanner Blindness" failure mode. Slow relative to
    the manifest scanners, so this is opt-in (`--deep`), not run by default.
    """
    if shutil.which("scancode") is None:
        logger.warning("scancode not found on PATH — skipping vendored-license pass")
        return []

    with tempfile.TemporaryDirectory() as tmp_dir:
        out_path = Path(tmp_dir) / "scancode.json"
        ignore_args = []
        for ignored in _IGNORED_DIRS:
            ignore_args += ["--ignore", f"*/{ignored}/*"]

        result = subprocess.run(
            ["scancode", "--license", "--json-pp", str(out_path), *ignore_args, str(project_path)],
            capture_output=True,
            text=True,
        )
        if result.returncode != 0 or not out_path.exists():
            logger.warning(
                "scancode failed to scan %s — skipping vendored-license pass (%s)",
                project_path,
                result.stderr.strip(),
            )
            return []

        data = json.loads(out_path.read_text())

    packages = []
    for file_entry in data.get("files", []):
        if file_entry.get("type") != "file":
            continue
        for detection in file_entry.get("license_detections", []) or []:
            spdx = detection.get("license_expression_spdx")
            if not spdx:
                continue
            packages.append(
                Package(
                    name=f"vendored:{file_entry['path']}",
                    version=None,
                    raw_license=spdx,
                    license_id=normalize(spdx),
                    ecosystem="vendored",
                    source=str(project_path),
                    path=file_entry["path"],
                )
            )
    return packages


def scan_codebase(project_path: Path, deep: bool = False) -> SBOM:
    project_path = Path(project_path)
    if not project_path.exists():
        raise LicenseGuardError(f"Path does not exist: {project_path}")
    if not project_path.is_dir():
        raise LicenseGuardError(f"Not a directory: {project_path}")

    packages: list[Package] = []
    scanners_used = []

    if (project_path / "package.json").exists():
        packages.extend(scan_npm(project_path))
        scanners_used.append("license-checker")

    if any(
        (project_path / f).exists()
        for f in ("requirements.txt", "pyproject.toml", "setup.py")
    ):
        packages.extend(scan_pip(project_path))
        scanners_used.append("pip-licenses")

    if (project_path / "go.mod").exists():
        packages.extend(scan_go(project_path))
        scanners_used.append("go-licenses")

    if deep:
        packages.extend(scan_vendored_licenses(project_path))
        scanners_used.append("scancode")

    compose_images: list[str] = []
    for compose_name in ("docker-compose.yml", "docker-compose.yaml"):
        compose_path = project_path / compose_name
        if compose_path.exists():
            compose_images.extend(extract_compose_images(compose_path))

    if not scanners_used and not compose_images:
        logger.warning(
            "No recognized package manifest (package.json, requirements.txt, "
            "pyproject.toml, setup.py, go.mod) found in %s",
            project_path,
        )

    return SBOM(
        packages=packages,
        scan_target=str(project_path),
        scanned_at=datetime.now(timezone.utc),
        scanner="+".join(scanners_used) or "none",
        compose_images=compose_images,
    )
