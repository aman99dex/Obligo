"""
Per-ecosystem manifest scanners: each shells out to a real package-manager
tool (license-checker, pip-licenses, go-licenses, cargo-license,
license_finder, composer, dotnet-project-licenses) and maps that tool's
output into `Package` objects with a normalized `license_id`.

All 7 fail the same way on tool problems: missing binary or non-zero exit
both log a warning and return an empty list rather than aborting the whole
scan (`scan_codebase` in codebase.py continues with whatever other
ecosystems it found). A malformed *input* file the scanner can directly
inspect before ever shelling out (currently only `scan_npm`'s
`package.json`) is a different failure class — a manifest-authoring bug
worth surfacing loudly — and still raises `LicenseGuardError`.
"""

import json
import logging
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from licenseguard.core.license_normalize import normalize
from licenseguard.core.sbom import Package
from licenseguard.errors import LicenseGuardError

logger = logging.getLogger(__name__)

# go-licenses triggers a Go build (module downloads over the network), cargo/
# composer/license_finder can all reach out too — without a ceiling, a hung
# tool freezes a CI job forever with no diagnostic.
_TOOL_TIMEOUT_SECONDS = int(os.environ.get("LICENSEGUARD_TOOL_TIMEOUT", "300"))


def _run_tool(
    cmd: list[str], cwd: Path, timeout: int | None = None
) -> subprocess.CompletedProcess:
    # Timeouts and missing binaries come back as synthetic non-zero
    # CompletedProcess results (124/127, shell convention) instead of
    # exceptions, so every scanner's existing warn-and-skip path handles
    # them — a shutil.which() pre-check can still race a `cargo` shim whose
    # underlying binary is absent.
    timeout = timeout or _TOOL_TIMEOUT_SECONDS
    try:
        return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(
            cmd,
            returncode=124,
            stdout="",
            stderr=f"timed out after {timeout}s (override with LICENSEGUARD_TOOL_TIMEOUT)",
        )
    except FileNotFoundError as exc:
        return subprocess.CompletedProcess(cmd, returncode=127, stdout="", stderr=str(exc))


def scan_npm(project_path: Path) -> list[Package]:
    """Verified against real `license-checker --json` output: keyed by
    `name@version`, `licenses` is either a bare string or a list (dual/multi
    license) — joined with " OR " before normalizing either way."""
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

    result = _run_tool(["license-checker", "--json"], project_path)
    if result.returncode != 0:
        logger.warning(
            "license-checker exited non-zero in %s — skipping npm scan (%s)",
            project_path,
            result.stderr.strip(),
        )
        return []

    try:
        data = json.loads(result.stdout or "{}")
    except json.JSONDecodeError:
        logger.warning(
            "license-checker returned non-JSON output in %s — skipping npm scan",
            project_path,
        )
        return []
    packages = []
    for key, info in data.items():
        name, sep, version = key.rpartition("@")
        if not sep or not name:
            # No "@version" suffix ("pkg"), or a scoped package with no
            # version ("@scope/pkg") where the leading @ was the only match —
            # either way the whole key is the name and there is no version.
            name, version = key, None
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


def _poetry_python(project_path: Path) -> str | None:
    """
    Poetry projects (pyproject.toml with no requirements.txt, no local
    .venv) keep their venv under ~/.cache/pypoetry/virtualenvs/ by default —
    invisible to the plain .venv/venv check below. Without this, pip-licenses
    silently falls back to scanning whatever's on PATH instead of the
    project's actual dependencies.
    """
    pyproject = project_path / "pyproject.toml"
    if not pyproject.exists() or shutil.which("poetry") is None:
        return None
    try:
        if "[tool.poetry]" not in pyproject.read_text():
            return None
    except OSError:
        return None

    result = _run_tool(["poetry", "env", "info", "--path"], project_path)
    if result.returncode != 0:
        return None
    venv_path = result.stdout.strip()
    if not venv_path:
        return None
    candidate = Path(venv_path) / "bin" / "python"
    return str(candidate) if candidate.exists() else None


def _target_python(project_path: Path) -> str | None:
    """Finds the project's own interpreter so pip-licenses inspects the
    packages actually installed for this project, not whatever environment
    LicenseGuard itself happens to be running in."""
    poetry_python = _poetry_python(project_path)
    if poetry_python:
        return poetry_python
    for candidate in (project_path / ".venv" / "bin" / "python", project_path / "venv" / "bin" / "python"):
        if candidate.exists():
            return str(candidate)
    return None


def scan_pip(project_path: Path) -> list[Package]:
    """Verified against real `pip-licenses --format=json` output: a flat
    list of {Name, Version, License}, where an unclassified package reports
    the literal string "UNKNOWN" — caught by normalize()'s NO-LICENSE-FOUND
    handling, not treated as a real (if odd) license name."""
    if shutil.which("pip-licenses") is None:
        logger.warning("pip-licenses not found on PATH — skipping pip scan")
        return []

    target_python = _target_python(project_path)
    if target_python is None:
        # Falling back to the current interpreter would report LicenseGuard's
        # OWN dependencies as if they were the target project's — a plausible-
        # looking but entirely wrong result. Skipping loudly is the only
        # honest option.
        logger.warning(
            "No project environment found in %s (looked for .venv/, venv/, and "
            "a poetry env) — skipping pip scan rather than inspecting "
            "LicenseGuard's own interpreter. Install the project's dependencies "
            "into a local venv and re-scan.",
            project_path,
        )
        return []
    cmd = ["pip-licenses", "--format=json", "--with-urls", "--python", target_python]

    result = _run_tool(cmd, project_path)
    if result.returncode != 0:
        logger.warning(
            "pip-licenses exited non-zero in %s — skipping pip scan (%s)",
            project_path,
            result.stderr.strip(),
        )
        return []

    try:
        data = json.loads(result.stdout or "[]")
    except json.JSONDecodeError:
        logger.warning(
            "pip-licenses returned non-JSON output in %s — skipping pip scan",
            project_path,
        )
        return []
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
    """Verified against real `go-licenses csv ./...` output: 3-column CSV
    (module_path,url,license), no version column — go-licenses doesn't
    report one, so Package.version is always None here."""
    if shutil.which("go-licenses") is None:
        logger.warning("go-licenses not found on PATH — skipping go scan")
        return []

    result = _run_tool(["go-licenses", "csv", "./..."], project_path)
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


def scan_cargo(project_path: Path) -> list[Package]:
    # Requires the `cargo-license` subcommand (`cargo install cargo-license`),
    # not just `cargo` itself. Verified against real `cargo license --json`
    # output: a flat list of {name, version, authors, repository, license,
    # license_file, description}, where `license` is already a raw SPDX
    # string (including "A OR B" expressions) or null.
    if shutil.which("cargo-license") is None:
        logger.warning("cargo-license not found on PATH — skipping cargo scan")
        return []

    result = _run_tool(["cargo", "license", "--json"], project_path)
    if result.returncode != 0:
        logger.warning(
            "cargo license exited non-zero in %s — skipping cargo scan (%s)",
            project_path,
            result.stderr.strip(),
        )
        return []

    try:
        data = json.loads(result.stdout or "[]")
    except json.JSONDecodeError:
        logger.warning(
            "cargo license returned non-JSON output in %s — skipping cargo scan",
            project_path,
        )
        return []
    packages = []
    for entry in data:
        raw_license = entry.get("license")
        packages.append(
            Package(
                name=entry.get("name", "unknown"),
                version=entry.get("version"),
                raw_license=raw_license,
                license_id=normalize(raw_license),
                ecosystem="cargo",
                source=str(project_path),
                path=None,
            )
        )
    return packages


def scan_bundler(project_path: Path) -> list[Package]:
    """
    Verified against real `license_finder --format json` output — a
    top-level {"dependencies": [{"name", "version", "licenses": [...]}]}
    shape. Two surprises only found by actually running the tool: (1)
    license_finder exits 1 whenever any dependency lacks a recorded
    approval — the normal case for a first scan of someone else's repo, not
    a real failure, so a non-zero exit code must not short-circuit this
    scanner the way it does for go-licenses; (2) stdout is a colored banner
    ("Dependencies that need approval:") followed by the JSON payload on its
    own line, not pure JSON, so the JSON line has to be located rather than
    parsed directly.
    """
    if shutil.which("license_finder") is None:
        logger.warning("license_finder not found on PATH — skipping bundler scan")
        return []

    result = _run_tool(["license_finder", "--format", "json"], project_path)
    json_line = next(
        (line for line in result.stdout.splitlines() if line.strip().startswith("{")), None
    )
    if json_line is None:
        logger.warning(
            "license_finder produced no parseable JSON in %s — skipping bundler scan (%s)",
            project_path,
            result.stderr.strip(),
        )
        return []

    try:
        data = json.loads(json_line)
    except json.JSONDecodeError:
        logger.warning(
            "license_finder returned malformed JSON in %s — skipping bundler scan",
            project_path,
        )
        return []

    packages = []
    for entry in data.get("dependencies", []):
        licenses = entry.get("licenses") or []
        raw_license = " OR ".join(licenses) if licenses else None
        packages.append(
            Package(
                name=entry.get("name", "unknown"),
                version=entry.get("version"),
                raw_license=raw_license,
                license_id=normalize(raw_license),
                ecosystem="bundler",
                source=str(project_path),
                path=None,
            )
        )
    return packages


def scan_composer(project_path: Path) -> list[Package]:
    # `composer licenses` is a built-in Composer command, not a separate
    # install. Documented output shape (composer's own source) — NOT
    # live-verified, see the "nuget-composer-scanners-unverified" known
    # limitation: {"name", "version", "license": [...], "dependencies":
    # {pkg: {"version", "license": [...], "description"}}}. `license` is
    # always an array — multiple entries mean the package is available
    # under any one of them (composer.json's own "or" convention for
    # multi-license projects).
    if shutil.which("composer") is None:
        logger.warning("composer not found on PATH — skipping composer scan")
        return []

    result = _run_tool(["composer", "licenses", "--format=json", "--no-interaction"], project_path)
    if result.returncode != 0:
        logger.warning(
            "composer licenses exited non-zero in %s — skipping composer scan (%s)",
            project_path,
            result.stderr.strip(),
        )
        return []

    try:
        data = json.loads(result.stdout or "{}")
    except json.JSONDecodeError:
        logger.warning(
            "composer licenses returned non-JSON output in %s — skipping composer scan",
            project_path,
        )
        return []

    packages = []
    for name, info in (data.get("dependencies") or {}).items():
        licenses = info.get("license") or []
        if isinstance(licenses, str):
            licenses = [licenses]
        raw_license = " OR ".join(licenses) if licenses else None
        packages.append(
            Package(
                name=name,
                version=info.get("version"),
                raw_license=raw_license,
                license_id=normalize(raw_license),
                ecosystem="composer",
                source=str(project_path),
                path=None,
            )
        )
    return packages


def scan_nuget(project_path: Path) -> list[Package]:
    # dotnet-project-licenses (`dotnet tool install --global
    # dotnet-project-licenses`) writes its result to a JSON file rather than
    # stdout by default. Unlike scan_cargo/scan_bundler, this one has not
    # been verified against real tool output (no .NET SDK in the environment
    # this was developed in) — see the "nuget-composer-scanners-unverified"
    # known limitation. Parsing is deliberately defensive: any shape
    # surprise degrades to a warning + empty list rather than a crash or a
    # wrong-but-plausible Package.
    if shutil.which("dotnet-project-licenses") is None:
        logger.warning("dotnet-project-licenses not found on PATH — skipping nuget scan")
        return []

    with tempfile.TemporaryDirectory() as tmp_dir:
        output_path = Path(tmp_dir) / "licenses.json"
        result = _run_tool(
            [
                "dotnet-project-licenses",
                "--input",
                str(project_path),
                "--json",
                "--output-directory",
                tmp_dir,
                "--filename",
                output_path.name,
            ],
            project_path,
        )
        if result.returncode != 0 or not output_path.exists():
            logger.warning(
                "dotnet-project-licenses exited non-zero in %s — skipping nuget scan (%s)",
                project_path,
                result.stderr.strip(),
            )
            return []

        try:
            data = json.loads(output_path.read_text() or "[]")
        except json.JSONDecodeError:
            logger.warning(
                "dotnet-project-licenses returned non-JSON output in %s — skipping nuget scan",
                project_path,
            )
            return []

    packages = []
    for entry in data if isinstance(data, list) else []:
        raw_license = entry.get("License") or entry.get("LicenseUrl")
        packages.append(
            Package(
                name=entry.get("PackageName", "unknown"),
                version=entry.get("PackageVersion"),
                raw_license=raw_license,
                license_id=normalize(raw_license),
                ecosystem="nuget",
                source=str(project_path),
                path=None,
            )
        )
    return packages
