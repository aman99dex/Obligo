"""
Static lockfile scanning: the fallback that makes a freshly cloned,
never-installed repository scannable. The primary scanners in manifests.py
all inspect an INSTALLED environment (node_modules, a venv, a built Go
module) — on a bare checkout they return nothing and the scan used to look
clean. Lockfiles pin the full transitive dependency graph on disk, so names
and versions come from the lockfile; licenses come from composer.lock
directly (the only lockfile that records them) or from the public registry
APIs (npm/PyPI/crates.io/RubyGems) when network access is allowed.

Everything here degrades loudly, never silently: unresolvable licenses
become UNRECOGNIZED-LICENSE (an "unknown"-severity finding, not a clean
pass), and every fallback emits a warning that lands in SBOM.warnings.
"""

import json
import logging
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    import tomli as tomllib  # type: ignore[no-redef]

import yaml

from licenseguard import __version__
from licenseguard.core.license_normalize import UNRECOGNIZED_LICENSE, normalize
from licenseguard.core.sbom import Package

logger = logging.getLogger(__name__)

_REGISTRY_TIMEOUT = int(os.environ.get("LICENSEGUARD_REGISTRY_TIMEOUT", "10"))
_REGISTRY_WORKERS = 12
# name@version -> raw license string, persisted across runs so repeated CI
# scans don't re-query the registry for an unchanged lockfile.
_CACHE_PATH = Path.home() / ".licenseguard" / "registry-cache.json"

# Lockfiles per ecosystem, in preference order (first existing wins).
LOCKFILE_NAMES = {
    "npm": ("package-lock.json", "yarn.lock", "pnpm-lock.yaml"),
    "pip": ("poetry.lock", "uv.lock", "requirements.txt"),
    "cargo": ("Cargo.lock",),
    "bundler": ("Gemfile.lock",),
    "composer": ("composer.lock",),
}


@dataclass
class LockedPackage:
    name: str
    version: str | None
    raw_license: str | None = None  # only composer.lock carries licenses


# ---------------------------------------------------------------------------
# Parsers — each returns a deduplicated list of LockedPackage.
# ---------------------------------------------------------------------------


def _parse_package_lock(path: Path) -> list[LockedPackage]:
    data = json.loads(path.read_text(encoding="utf-8"))
    seen: dict[tuple[str, str | None], LockedPackage] = {}
    packages = data.get("packages")
    if isinstance(packages, dict):  # lockfileVersion 2/3
        for entry_path, info in packages.items():
            if not entry_path or not isinstance(info, dict) or info.get("link"):
                continue  # "" is the project itself; links point elsewhere
            name = info.get("name") or entry_path.rsplit("node_modules/", 1)[-1]
            seen.setdefault((name, info.get("version")), LockedPackage(name, info.get("version")))
    else:  # lockfileVersion 1: nested "dependencies" tree
        def walk(deps: dict) -> None:
            for name, info in deps.items():
                if not isinstance(info, dict):
                    continue
                seen.setdefault((name, info.get("version")), LockedPackage(name, info.get("version")))
                walk(info.get("dependencies") or {})

        walk(data.get("dependencies") or {})
    return list(seen.values())


_YARN_VERSION_RE = re.compile(r'^\s{2}version:?\s+"?([^"\s]+)"?\s*$')


def _yarn_spec_name(spec: str) -> str:
    # "@scope/pkg@^1.0.0" / "pkg@npm:^1.0.0" (berry) — the name is
    # everything before the last "@" that isn't the scope marker.
    spec = spec.strip().strip('"')
    at = spec.rfind("@")
    return spec[:at] if at > 0 else spec


def _parse_yarn_lock(path: Path) -> list[LockedPackage]:
    seen: dict[tuple[str, str | None], LockedPackage] = {}
    current_names: list[str] = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if line and not line.startswith((" ", "#")) and line.rstrip().endswith(":"):
            current_names = [_yarn_spec_name(s) for s in line.rstrip(":").split(", ")]
            continue
        match = _YARN_VERSION_RE.match(line)
        if match and current_names:
            for name in current_names:
                seen.setdefault((name, match.group(1)), LockedPackage(name, match.group(1)))
            current_names = []
    return list(seen.values())


def _parse_pnpm_lock(path: Path) -> list[LockedPackage]:
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    seen: dict[tuple[str, str | None], LockedPackage] = {}
    for key in (data.get("packages") or {}):
        # v6: "/@scope/pkg@1.2.3(peer@x)" — v9: "@scope/pkg@1.2.3"
        entry = key.lstrip("/").split("(", 1)[0]
        at = entry.rfind("@")
        if at <= 0:
            continue
        name, version = entry[:at], entry[at + 1 :]
        seen.setdefault((name, version), LockedPackage(name, version))
    return list(seen.values())


def _parse_toml_package_array(path: Path) -> list[LockedPackage]:
    """poetry.lock, uv.lock, and Cargo.lock all share the [[package]]
    name/version array shape."""
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    seen: dict[tuple[str, str | None], LockedPackage] = {}
    for entry in data.get("package") or []:
        name = entry.get("name")
        if name:
            seen.setdefault((name, entry.get("version")), LockedPackage(name, entry.get("version")))
    return list(seen.values())


_REQUIREMENT_PIN_RE = re.compile(r"^\s*([A-Za-z0-9._-]+)(?:\[[^\]]*\])?\s*==\s*([^\s;#]+)")


def _parse_requirements_txt(path: Path) -> list[LockedPackage]:
    """Only exact `==` pins are trustworthy without a resolver; ranges are
    skipped (and counted by the caller's warning)."""
    packages = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        match = _REQUIREMENT_PIN_RE.match(line)
        if match:
            packages.append(LockedPackage(match.group(1), match.group(2)))
    return packages


_GEMFILE_SPEC_RE = re.compile(r"^ {4}([^\s(]+) \(([^)]+)\)$")


def _parse_gemfile_lock(path: Path) -> list[LockedPackage]:
    packages = []
    in_specs = False
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.strip() == "specs:":
            in_specs = True
            continue
        if in_specs and not line.startswith(" "):
            in_specs = False
        if in_specs:
            match = _GEMFILE_SPEC_RE.match(line)
            if match:
                packages.append(LockedPackage(match.group(1), match.group(2)))
    return packages


def _parse_composer_lock(path: Path) -> list[LockedPackage]:
    data = json.loads(path.read_text(encoding="utf-8"))
    packages = []
    for section in ("packages", "packages-dev"):
        for entry in data.get(section) or []:
            licenses = entry.get("license") or []
            if isinstance(licenses, str):
                licenses = [licenses]
            packages.append(
                LockedPackage(
                    name=entry.get("name", "unknown"),
                    version=entry.get("version"),
                    raw_license=" OR ".join(licenses) if licenses else None,
                )
            )
    return packages


_PARSERS = {
    "package-lock.json": _parse_package_lock,
    "yarn.lock": _parse_yarn_lock,
    "pnpm-lock.yaml": _parse_pnpm_lock,
    "poetry.lock": _parse_toml_package_array,
    "uv.lock": _parse_toml_package_array,
    "requirements.txt": _parse_requirements_txt,
    "Cargo.lock": _parse_toml_package_array,
    "Gemfile.lock": _parse_gemfile_lock,
    "composer.lock": _parse_composer_lock,
}


# ---------------------------------------------------------------------------
# Registry license lookup
# ---------------------------------------------------------------------------


def _fetch_json(url: str) -> dict | None:
    request = urllib.request.Request(url, headers={"User-Agent": f"licenseguard/{__version__}"})
    try:
        with urllib.request.urlopen(request, timeout=_REGISTRY_TIMEOUT) as response:
            return json.loads(response.read().decode("utf-8", errors="replace"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
        return None


def _npm_license(name: str, version: str) -> str | None:
    quoted = urllib.parse.quote(name, safe="@")
    data = _fetch_json(f"https://registry.npmjs.org/{quoted}/{urllib.parse.quote(version)}")
    if not data:
        return None
    license_field = data.get("license")
    if isinstance(license_field, dict):
        return license_field.get("type")
    if isinstance(license_field, str):
        return license_field
    licenses = data.get("licenses")
    if isinstance(licenses, list):
        return " OR ".join(
            entry.get("type", "") for entry in licenses if isinstance(entry, dict)
        ) or None
    return None


def _pypi_license(name: str, version: str) -> str | None:
    data = _fetch_json(
        f"https://pypi.org/pypi/{urllib.parse.quote(name)}/{urllib.parse.quote(version)}/json"
    )
    if not data:
        return None
    info = data.get("info") or {}
    # Trove classifiers are more reliably normalized than the free-text
    # license field (which is often the entire license text).
    classifiers = [
        c.rsplit("::", 1)[-1].strip()
        for c in info.get("classifiers") or []
        if c.startswith("License ::")
    ]
    if classifiers:
        return "; ".join(classifiers)
    license_field = (info.get("license") or "").strip()
    # A license field longer than a line is license TEXT, not a name.
    if license_field and len(license_field) < 120:
        return license_field
    return None


def _crates_license(name: str, version: str) -> str | None:
    data = _fetch_json(
        f"https://crates.io/api/v1/crates/{urllib.parse.quote(name)}/{urllib.parse.quote(version)}"
    )
    if not data:
        return None
    return (data.get("version") or {}).get("license")


def _rubygems_license(name: str, version: str) -> str | None:
    data = _fetch_json(
        f"https://rubygems.org/api/v2/rubygems/{urllib.parse.quote(name)}/versions/"
        f"{urllib.parse.quote(version)}.json"
    )
    if not data:
        return None
    licenses = data.get("licenses")
    if isinstance(licenses, list) and licenses:
        return " OR ".join(licenses)
    return None


_REGISTRY_LOOKUPS = {
    "npm": _npm_license,
    "pip": _pypi_license,
    "cargo": _crates_license,
    "bundler": _rubygems_license,
}


def _load_cache() -> dict[str, str]:
    try:
        return json.loads(_CACHE_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}


def _save_cache(cache: dict[str, str]) -> None:
    try:
        _CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
        _CACHE_PATH.write_text(json.dumps(cache, sort_keys=True), encoding="utf-8")
    except OSError:
        pass  # a cache that can't persist is not worth failing a scan over


def _resolve_licenses(
    ecosystem: str, packages: list[LockedPackage], online: bool
) -> tuple[list[LockedPackage], int]:
    """Fills raw_license in place via the ecosystem's registry (with a
    persistent name@version cache). Returns (packages, unresolved_count)."""
    lookup = _REGISTRY_LOOKUPS.get(ecosystem)
    pending = [p for p in packages if p.raw_license is None and p.version]
    if lookup is None or not online:
        return packages, len([p for p in packages if p.raw_license is None])

    cache = _load_cache()
    misses = []
    for package in pending:
        cached = cache.get(f"{ecosystem}:{package.name}@{package.version}")
        if cached is not None:
            package.raw_license = cached or None  # "" caches a known-missing license
        else:
            misses.append(package)

    if misses:
        with ThreadPoolExecutor(max_workers=_REGISTRY_WORKERS) as pool:
            results = pool.map(lambda p: lookup(p.name, p.version), misses)
        for package, raw in zip(misses, results, strict=True):
            package.raw_license = raw
            cache[f"{ecosystem}:{package.name}@{package.version}"] = raw or ""
        _save_cache(cache)

    return packages, sum(1 for p in packages if p.raw_license is None)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def scan_lockfile(ecosystem: str, project_path: Path, online: bool = True) -> list[Package]:
    """Scans the first present lockfile for `ecosystem` in `project_path`.
    Returns [] (silently) when no lockfile exists — the caller decides
    whether that is worth a warning."""
    lockfile_path = None
    for name in LOCKFILE_NAMES.get(ecosystem, ()):
        candidate = project_path / name
        if candidate.exists():
            lockfile_path = candidate
            break
    if lockfile_path is None:
        return []

    try:
        locked = _PARSERS[lockfile_path.name](lockfile_path)
    except Exception as exc:
        logger.warning(
            "Could not parse %s (%s) — skipping lockfile fallback for %s",
            lockfile_path,
            exc,
            ecosystem,
        )
        return []
    if not locked:
        return []

    locked, unresolved = _resolve_licenses(ecosystem, locked, online)

    source_note = "registry" if online and ecosystem in _REGISTRY_LOOKUPS else "lockfile"
    logger.warning(
        "%s: %s environment not available — fell back to %s (%d packages, "
        "licenses from %s%s). Static fallback can't see what an install "
        "would add or patch.",
        project_path,
        ecosystem,
        lockfile_path.name,
        len(locked),
        source_note,
        f", {unresolved} unresolved" if unresolved else "",
    )

    packages = []
    for entry in locked:
        if entry.raw_license is not None:
            license_id = normalize(entry.raw_license)
            raw = entry.raw_license
        else:
            # Genuinely unresolved (offline, or the registry had nothing) —
            # this is "we couldn't determine it", NOT "no license declared";
            # the latter would wrongly fire the NO-LICENSE-FOUND rule's
            # criticals for every package in an offline scan.
            license_id = UNRECOGNIZED_LICENSE
            raw = None
        packages.append(
            Package(
                name=entry.name,
                version=entry.version,
                raw_license=raw,
                license_id=license_id,
                ecosystem=ecosystem,  # type: ignore[arg-type]
                source=str(lockfile_path),
            )
        )
    return packages
