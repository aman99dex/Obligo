"""
Local-codebase scanning: finds every ecosystem manifest in a project
(recursively — see _find_manifest_dirs), dispatches each to its scanner in
scanner/manifests.py, and merges the results into one SBOM. Also handles two
scanning concerns that aren't per-ecosystem: docker-compose image extraction
(so `scan codebase` can tell you which images to also `scan docker`) and the
optional ScanCode vendored-license text-detection pass.
"""

import json
import logging
import os
import shutil
import subprocess
import tempfile
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

import yaml

from obligo.core.license_normalize import normalize
from obligo.core.sbom import SBOM, Package
from obligo.errors import ObligoError
from obligo.scanner.lockfiles import LOCKFILE_NAMES, scan_lockfile
from obligo.scanner.manifests import (
    scan_bundler,
    scan_cargo,
    scan_composer,
    scan_go,
    scan_npm,
    scan_nuget,
    scan_pip,
)

logger = logging.getLogger(__name__)

_IGNORED_DIRS = {"node_modules", ".venv", "venv", ".git", "__pycache__", "dist", "build"}

_MANIFEST_FILES = {
    "npm": ("package.json",),
    "pip": ("requirements.txt", "pyproject.toml", "setup.py"),
    "go": ("go.mod",),
    "cargo": ("Cargo.toml",),
    "bundler": ("Gemfile",),
    "composer": ("composer.json",),
    "nuget": ("packages.config",),
}

_NUGET_GLOB_PATTERNS = ("*.csproj", "*.sln")

# Maps each ecosystem to (scanner function, human-readable tool name shown
# in the SBOM's `scanner` field). Add a new ecosystem by: adding its
# manifest filename(s) to _MANIFEST_FILES above, its scan_<ecosystem>()
# function to scanner/manifests.py, and an entry here.
_SCANNERS = {
    "npm": (scan_npm, "license-checker"),
    "pip": (scan_pip, "pip-licenses"),
    "go": (scan_go, "go-licenses"),
    "cargo": (scan_cargo, "cargo-license"),
    "bundler": (scan_bundler, "license_finder"),
    "composer": (scan_composer, "composer"),
    "nuget": (scan_nuget, "dotnet-project-licenses"),
}


def _find_manifest_dirs(root: Path) -> dict[str, list[Path]]:
    """
    Depth-first walk collecting, for each ecosystem, every directory
    containing that ecosystem's manifest. A monorepo with manifests nested
    under subdirectories (frontend/package.json, backend/requirements.txt,
    services/x/go.mod, nothing at root) previously produced a silently
    "clean" scan since only the project root itself was ever checked.
    """
    found: dict[str, list[Path]] = {eco: [] for eco in _MANIFEST_FILES}
    stack = [root]
    while stack:
        current = stack.pop()
        try:
            for eco, names in _MANIFEST_FILES.items():
                if eco == "nuget":
                    continue
                if any((current / name).exists() for name in names):
                    found[eco].append(current)
            # NuGet has no single fixed manifest filename — packages.config
            # (legacy) or any *.csproj/*.sln (PackageReference-style, the
            # modern default).
            has_nuget = any(
                (current / name).exists() for name in _MANIFEST_FILES["nuget"]
            ) or any(list(current.glob(pattern)) for pattern in _NUGET_GLOB_PATTERNS)
            if has_nuget:
                found["nuget"].append(current)
            children = [c for c in current.iterdir() if c.is_dir() and c.name not in _IGNORED_DIRS]
        except (PermissionError, OSError):
            continue
        stack.extend(children)
    return found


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

        timeout = int(os.environ.get("OBLIGO_SCANCODE_TIMEOUT", "1800"))
        try:
            result = subprocess.run(
                ["scancode", "--license", "--json-pp", str(out_path), *ignore_args, str(project_path)],
                capture_output=True,
                text=True,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired:
            logger.warning(
                "scancode timed out after %ss in %s — skipping vendored-license "
                "pass (override with OBLIGO_SCANCODE_TIMEOUT)",
                timeout,
                project_path,
            )
            return []
        if result.returncode != 0 or not out_path.exists():
            logger.warning(
                "scancode failed to scan %s — skipping vendored-license pass (%s)",
                project_path,
                result.stderr.strip(),
            )
            return []

        try:
            data = json.loads(out_path.read_text())
        except json.JSONDecodeError:
            logger.warning(
                "scancode produced unparseable JSON in %s — skipping vendored-license pass",
                project_path,
            )
            return []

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


@contextmanager
def _capture_scanner_warnings(warnings: list[str]):
    """
    Every scanner reports degradation ("X not found on PATH — skipping Y
    scan") via logger.warning — visible on a terminal, but invisible to
    anything consuming the SBOM (JSON output, --strict, CI). Capturing the
    scanner-namespace WARNING records into SBOM.warnings makes an incomplete
    scan machine-detectable instead of indistinguishable from a clean one.
    """
    scanner_logger = logging.getLogger("obligo.scanner")

    class _Collector(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            warnings.append(record.getMessage())

    collector = _Collector(level=logging.WARNING)
    scanner_logger.addHandler(collector)
    try:
        yield
    finally:
        scanner_logger.removeHandler(collector)


def scan_codebase(project_path: Path, deep: bool = False, online: bool = True) -> SBOM:
    project_path = Path(project_path)
    if not project_path.exists():
        raise ObligoError(f"Path does not exist: {project_path}")
    if not project_path.is_dir():
        raise ObligoError(f"Not a directory: {project_path}")

    packages: list[Package] = []
    scanners_used = []
    warnings: list[str] = []

    manifest_dirs = _find_manifest_dirs(project_path)

    with _capture_scanner_warnings(warnings):
        for eco, (scan_fn, tool_name) in _SCANNERS.items():
            dirs = manifest_dirs[eco]
            for manifest_dir in dirs:
                found = scan_fn(manifest_dir)
                if not found and eco in LOCKFILE_NAMES:
                    # The environment-based scanner came up empty (tool
                    # missing, nothing installed) — a lockfile still pins
                    # the full dependency graph on disk. scan_lockfile
                    # warns for itself; a bare checkout stops scanning
                    # as silently clean.
                    found = scan_lockfile(eco, manifest_dir, online=online)
                packages.extend(found)
            if dirs:
                scanners_used.append(tool_name)

        if deep:
            packages.extend(scan_vendored_licenses(project_path))
            scanners_used.append("scancode")

        compose_images: list[str] = []
        for compose_name in ("docker-compose.yml", "docker-compose.yaml"):
            compose_path = project_path / compose_name
            # Path.exists() is NOT permission-safe on Linux: stat() on a
            # child of a search-denied directory raises EACCES (macOS
            # returns False), so an unreadable scan root crashed here with
            # a raw PermissionError instead of degrading. Malformed YAML in
            # a compose file is the same class of input problem.
            try:
                if compose_path.exists():
                    compose_images.extend(extract_compose_images(compose_path))
            except OSError as exc:
                logger.warning(
                    "Could not read %s (%s) — skipping compose-image extraction",
                    compose_path,
                    exc,
                )
            except yaml.YAMLError as exc:
                logger.warning(
                    "%s is not valid YAML (%s) — skipping compose-image extraction",
                    compose_path,
                    exc,
                )

        if not scanners_used and not compose_images:
            logger.warning(
                "No recognized package manifest (package.json, requirements.txt, "
                "pyproject.toml, setup.py, go.mod, Cargo.toml, Gemfile, "
                "composer.json, packages.config/*.csproj/*.sln) found in %s",
                project_path,
            )

    return SBOM(
        packages=packages,
        scan_target=str(project_path),
        scanned_at=datetime.now(timezone.utc),
        scanner="+".join(scanners_used) or "none",
        compose_images=compose_images,
        warnings=warnings,
    )
