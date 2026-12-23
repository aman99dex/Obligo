"""
Local-codebase scanning: walk the tree, read every dependency file found
(lockfiles.py, maven.py), look up the licences those files do not record
(registry.py) and merge it all into one SBOM. Also extracts docker-compose
image names and runs the optional ScanCode pass over vendored files.

Nothing from the scanned project is executed and no package manager is
started: a Gemfile is Ruby code, MSBuild and Cargo honour project-supplied
build configuration, so running them on an untrusted checkout runs that
checkout. See docs/adr/0002-static-lockfiles.md.
"""

import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from fnmatch import fnmatch
from functools import partial
from pathlib import Path
from typing import NamedTuple

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    import tomli as tomllib  # type: ignore[no-redef]

import yaml

from obligo.core.license_normalize import UNRECOGNIZED_LICENSE, normalize
from obligo.core.sbom import SBOM, Package
from obligo.errors import ObligoError
from obligo.paths import inside, is_link
from obligo.scanner.lockfiles import (
    INSTALLED,
    INSTALLED_SOURCE,
    LOCKFILES,
    LockedPackage,
    _parse_requirements_txt,
    mark_dev_only,
    parse_gemfile,
    private_by_config,
    read_text,
    real_npm_name,
)
from obligo.scanner.maven import parse_pom, resolve_pom
from obligo.scanner.registry import SUPPORTED, LookupFailed, resolve_licenses

logger = logging.getLogger(__name__)

_IGNORED_DIRS = {
    "node_modules", ".venv", "venv", ".git", "__pycache__", "dist", "build", "target", "vendor",
    ".tox", ".nox", ".gradle", "site-packages", "bower_components",
}  # fmt: skip

# Files that declare dependencies. Finding one with nothing readable next to
# it (no lockfile, nothing installed) is reported, never ignored.
_MANIFESTS = {
    "npm": ("package.json",),
    "pip": (
        "pyproject.toml",
        "setup.py",
        "setup.cfg",
        "*requirements*.txt",
        "requirements*.in",
        "Pipfile",
    ),
    "go": ("go.mod",),
    "cargo": ("Cargo.toml",),
    "bundler": ("Gemfile",),
    "composer": ("composer.json",),
    "nuget": ("*.[cfv][sb]proj", "packages.config"),
    "maven": ("pom.xml", "build.gradle", "build.gradle.kts"),
}
# These record who depends on whom, but not what is only a dev dependency.
_LOCKFILES_WITHOUT_DEV_FLAG = {"yarn.lock", "Cargo.lock", "Gemfile.lock"}
_NO_LOCKFILE_HINT = {
    "npm": "commit a lockfile or run npm install",
    "pip": "add a lockfile, pin requirements.txt, or create .venv",
    "cargo": "run cargo generate-lockfile",
    "bundler": "run bundle lock",
    "composer": "run composer update --lock",
    "maven": "for Gradle, enable dependency locking",
}


def _walk(root: Path) -> Iterator[tuple[str, list[str], list[str]]]:
    """os.walk() asks where a link leads in order to classify it, which is too
    late if that is a network share. Here a link is never a directory."""
    stack = [str(root)]
    while stack:
        current = stack.pop()
        dirs, files = [], []
        try:
            with os.scandir(current) as entries:
                for entry in entries:
                    is_dir = not is_link(entry) and entry.is_dir()
                    (dirs if is_dir else files).append(entry.name)
        except OSError as exc:
            logger.warning("%s could not be read and was NOT scanned (%s)", current, exc)
            continue
        yield current, dirs, files  # the caller prunes `dirs`
        stack += [os.path.join(current, d) for d in reversed(dirs)]


def _stays_inside(root: Path, file: Path) -> bool:
    if not is_link(file):
        return True
    target = inside(root, file)
    if target is None:
        logger.warning("%s is a link out of the scanned directory and was NOT read", file)
    return target is not None and not target.is_dir()


def _find_files(root: Path, exclude: list[str]) -> dict[str, dict[Path, list[str]]]:
    """{ecosystem: {directory: manifest and lockfile names}}, parents first.
    Links to directories are not followed, links to files only within `root`."""
    found: dict[str, dict[Path, list[str]]] = {eco: {} for eco in _MANIFESTS}
    patterns = {
        eco: (*names, *(glob for glob, _ in LOCKFILES[eco])) for eco, names in _MANIFESTS.items()
    }
    for current, dirs, files in _walk(root):
        relative = Path(current).relative_to(root).as_posix()
        prefix = "" if relative == "." else relative + "/"
        dirs[:] = sorted(
            d
            for d in dirs
            if d not in _IGNORED_DIRS and not any(fnmatch(prefix + d, pat) for pat in exclude)
        )
        for eco, globs in patterns.items():
            if eco == "pip" and Path(current).name != "requirements":
                globs = tuple(g for g in globs if g != "*.txt")
            names = sorted(f for f in files if any(fnmatch(f, g) for g in globs))
            names = [n for n in names if _stays_inside(root, Path(current) / n)]
            if names:
                found[eco][Path(current)] = names
    return found


def extract_compose_images(compose_path: Path) -> list[str]:
    data = yaml.safe_load(compose_path.read_text(encoding="utf-8")) or {}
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
    aren't declared in any manifest (vendored/inlined code). Everything that
    reads manifests is blind to this. Slow, so opt-in (`--deep`).
    """
    if shutil.which("scancode") is None:
        logger.warning("scancode not found on PATH — skipping vendored-license pass")
        return []

    with tempfile.TemporaryDirectory() as tmp_dir:
        out_path = Path(tmp_dir) / "scancode.json"
        ignore_args = []
        for ignored in sorted(_IGNORED_DIRS):
            ignore_args += ["--ignore", f"*/{ignored}/*"]

        timeout = int(os.environ.get("OBLIGO_SCANCODE_TIMEOUT", "1800"))
        try:
            result = subprocess.run(
                [
                    "scancode",
                    "--license",
                    "--json-pp",
                    str(out_path),
                    *ignore_args,
                    str(project_path),
                ],
                capture_output=True,
                encoding="utf-8",
                errors="replace",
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
            data = json.loads(out_path.read_text(encoding="utf-8"))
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


class _Declared(NamedTuple):
    """What one manifest says. The sets are None when it cannot be read
    statically (setup.py, a Gemfile with a gemspec, build.gradle)."""

    name: str | None = None
    dependencies: set[str] | None = None  # direct, development ones included
    runtime: set[str] | None = None


_LOCAL_SPECS = ("workspace:", "file:", "link:", "portal:")


def _declared(eco: str, directory: Path, names: list[str]) -> _Declared:
    try:
        if eco == "npm" and "package.json" in names:
            data = json.loads(read_text(directory / "package.json"))

            def npm_section(*sections: str, skip: tuple[str, ...] = _LOCAL_SPECS) -> set[str]:
                return {
                    real_npm_name(name, str(spec))
                    for section in sections
                    for name, spec in (data.get(section) or {}).items()
                    if not str(spec).startswith(skip)
                }

            runtime = npm_section("dependencies", "optionalDependencies", "peerDependencies")
            return _Declared(
                data.get("name"),
                # "catalog:" names a version kept in the workspace root, so it
                # is no sign of a project with a lockfile of its own.
                npm_section(
                    "dependencies",
                    "devDependencies",
                    "optionalDependencies",
                    skip=(*_LOCAL_SPECS, "catalog:"),
                ),
                runtime,
            )
        if eco == "cargo" and "Cargo.toml" in names:
            data = tomllib.loads(read_text(directory / "Cargo.toml"))
            tables = [data, *(data.get("target") or {}).values()]

            def cargo_section(*sections: str) -> set[str]:
                return {
                    (spec.get("package") if isinstance(spec, dict) else None) or name
                    for table in tables
                    for section in sections
                    for name, spec in (table.get(section) or {}).items()
                    if not (isinstance(spec, dict) and "path" in spec)
                }

            runtime = cargo_section("dependencies", "build-dependencies")
            return _Declared(
                (data.get("package") or {}).get("name"),
                runtime | cargo_section("dev-dependencies"),
                runtime,
            )
        if eco == "bundler" and "Gemfile" in names:
            gems = parse_gemfile(directory / "Gemfile")
            return _Declared(None, gems[1], gems[0]) if gems else _Declared()
        if eco == "pip" and "pyproject.toml" in names and "setup.py" not in names:
            data = tomllib.loads(read_text(directory / "pyproject.toml"))
            project = data.get("project") or {}
            poetry = (data.get("tool") or {}).get("poetry") or {}
            deps = {
                re.split(r"[^\w.-]", spec.strip(), maxsplit=1)[0]
                for spec in project.get("dependencies") or []
            } | (set(poetry.get("dependencies") or {}) - {"python"})
            return _Declared(project.get("name") or poetry.get("name"), deps)
        if eco == "composer" and "composer.json" in names:
            data = json.loads(read_text(directory / "composer.json"))
            requires = {**(data.get("require") or {}), **(data.get("require-dev") or {})}
            # "php" and "ext-json" are platform requirements, not packages.
            return _Declared(data.get("name"), {name for name in requires if "/" in name})
    except (OSError, ValueError, AttributeError, TypeError, RecursionError) as exc:
        logger.warning("%s: unreadable %s manifest (%s)", directory, eco, exc)
    return _Declared()


def _canonical(names: set[str]) -> set[str]:
    return {re.sub(r"[-_.]+", "-", name).lower() for name in names}


def _read_static(
    eco: str, directory: Path, names: list[str], root: Path, online: bool, own_poms: frozenset[str]
) -> tuple[str, list[LockedPackage]] | None:
    """(file read, packages) from the best static source here, or None."""
    # Only files matching the best glob: package-lock.json wins over yarn.lock.
    matches = ((g, p, [n for n in names if fnmatch(n, g)]) for g, p in LOCKFILES[eco])
    best, parser, readable = next((m for m in matches if m[2]), (None, None, []))
    readers = [(name, parser) for name in readable]
    # These two name direct dependencies only, so an installed tree beats them.
    loose = best in ("*requirements*.txt", "*.txt", "*.[cfv][sb]proj")
    packages: list[LockedPackage] = []
    read = None
    try:
        if (loose or not readers) and eco in INSTALLED:
            packages = INSTALLED[eco](directory)
            if packages:
                read, readers = INSTALLED_SOURCE[eco], []
        if eco == "maven" and "pom.xml" in names:
            read = "pom.xml"
            resolved = resolve_pom(directory / read, root, online, own_poms)
            packages += [LockedPackage(name, version, dev=dev) for name, version, dev in resolved]
        for name, parser in readers:
            read = name
            if parser is _parse_requirements_txt:
                parser = partial(parser, root=root)
            packages += parser(directory / name)
        is_private = private_by_config(eco, directory, root)
        for package in packages:
            if package.public is None:
                package.public = not is_private(package.name)
    except (
        OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError, yaml.YAMLError
    ) as exc:  # fmt: skip
        logger.warning(
            "Could not parse %s (%s) - its packages were NOT scanned", directory / str(read), exc
        )
        return None
    except LookupFailed as exc:
        logger.warning("%s: %s - its packages were NOT scanned", directory / str(read), exc)
        return None
    return (read, packages) if read else None


def _own_maven_artifacts(directories: dict[Path, list[str]]) -> frozenset[str]:
    keys = set()
    for directory, names in directories.items():
        if "pom.xml" in names:
            try:
                pom = parse_pom((directory / "pom.xml").read_bytes())
            except (OSError, ValueError):
                continue
            keys.add(f"{pom.group}:{pom.artifact}")
    return frozenset(keys)


def _collect(root: Path, exclude: list[str], online: bool) -> tuple[list[Package], list[str]]:
    """Every dependency found, licences filled in only where the files record
    them, plus the names of the sources read."""
    packages: dict[tuple[str, str, str | None], Package] = {}
    sources: list[str] = []

    for eco, directories in _find_files(root, exclude).items():
        own_poms = _own_maven_artifacts(directories) if eco == "maven" else frozenset()
        declared = {d: _declared(eco, d, names) for d, names in directories.items()}
        own_names = _canonical({d.name for d in declared.values() if d.name})
        locked_names: dict[Path, set[str]] = {}
        unscanned: list[str] = []

        for directory, names in directories.items():
            result = _read_static(eco, directory, names, root, online, own_poms)
            if result is None:
                wanted = declared[directory].dependencies
                needed = _canonical(wanted or set()) - own_names
                if wanted is not None and (
                    not needed
                    or any(needed <= locked_names.get(p, set()) for p in directory.parents)
                ):
                    continue  # nothing to scan, or covered by the workspace lockfile
                unscanned.append(directory.relative_to(root).as_posix())
                continue

            file_name, locked = result
            if file_name in _LOCKFILES_WITHOUT_DEV_FLAG:
                members = [d for path, d in declared.items() if path.is_relative_to(directory)]
                runtime = set().union(*(m.runtime or set() for m in members))
                everything = set().union(*(m.dependencies or set() for m in members))
                known = _canonical({p.name for p in locked}) | own_names
                # A runtime dependency missing from the lockfile (a renamed
                # crate, a stale lock) would make its whole subtree look
                # dev-only. Then everything stays "shipped".
                if all(m.runtime is not None for m in members) and (
                    _canonical(runtime & everything) <= known
                ):
                    mark_dev_only(locked, runtime, everything)
            sources.append(file_name)
            locked_names[directory] = _canonical({p.name for p in locked})
            source = (directory / file_name).relative_to(root).as_posix()
            for entry in locked:
                key = (eco, entry.name, entry.version)
                existing = packages.get(key)
                if existing:
                    existing.private = existing.private or not entry.public
                    existing.dev = existing.dev and entry.dev
                    existing.raw_license = existing.raw_license or entry.raw_license
                    continue
                packages[key] = Package(
                    name=entry.name,
                    version=entry.version,
                    raw_license=entry.raw_license,
                    ecosystem=eco,  # type: ignore[arg-type]
                    source=source,
                    dev=entry.dev,
                    private=not entry.public,
                )

        if unscanned:
            shown = ", ".join(unscanned[:5]) + (", ..." if len(unscanned) > 5 else "")
            logger.warning(
                "%s: %d manifest(s) have no lockfile and nothing installed, so their dependencies "
                "were NOT scanned (%s): %s",
                eco, len(unscanned), _NO_LOCKFILE_HINT.get(eco, "no static reader"), shown,
            )  # fmt: skip

    if private := sum(p.private for p in packages.values()):
        logger.warning(
            "%d package(s) come from git or a private registry. Their names were not sent to any "
            "public registry; licences not recorded locally are reported as unknown.",
            private,
        )
    fill_missing_licenses(list(packages.values()), online)
    return list(packages.values()), list(dict.fromkeys(sources))


def fill_missing_licenses(packages: list[Package], online: bool) -> None:
    """Set `license_id` on every package, asking registries for licences that
    are missing or unintelligible. What stays undetermined is
    UNRECOGNIZED-LICENSE: not having found a licence is this tool's
    blindness, not proof that the package has none."""
    unresolved = {
        (p.ecosystem, p.name, p.version): p
        for p in packages
        if p.version
        and p.ecosystem in SUPPORTED
        and not p.private
        and (p.raw_license is None or normalize(p.raw_license) == UNRECOGNIZED_LICENSE)
    }
    if unresolved and online:
        answers, failed = resolve_licenses(set(unresolved))  # type: ignore[arg-type]
        for package in packages:
            answer = answers.get((package.ecosystem, package.name, package.version))  # type: ignore[arg-type]
            if answer:
                package.raw_license = answer
        if failed:
            names = ", ".join(sorted(f"{n}@{v}" for _, n, v in failed)[:5])
            logger.warning(
                "Could not reach a registry for %d package(s), licences unknown: %s. Re-run to "
                "retry; failures are not cached.",
                len(failed), names,
            )  # fmt: skip
    elif unresolved:
        logger.warning(
            "--offline: %d package(s) have no licence recorded locally and are reported as unknown",
            len(unresolved),
        )
    for package in packages:
        package.license_id = (
            normalize(package.raw_license) if package.raw_license else UNRECOGNIZED_LICENSE
        )


def _compose_images(project_path: Path) -> list[str]:
    images: list[str] = []
    for name in ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"):
        path = project_path / name
        # Path.exists() is NOT permission-safe on Linux: stat() on a child of
        # a search-denied directory raises EACCES (macOS returns False).
        try:
            if _stays_inside(project_path, path) and path.exists():
                images.extend(extract_compose_images(path))
        except OSError as exc:
            logger.warning("Could not read %s (%s) — skipping compose-image extraction", path, exc)
        except (yaml.YAMLError, UnicodeDecodeError, AttributeError) as exc:
            logger.warning(
                "%s is not valid YAML (%s) — skipping compose-image extraction", path, exc
            )
    return images


def scan_codebase(
    project_path: Path,
    deep: bool = False,
    online: bool = True,
    exclude: list[str] | None = None,
) -> SBOM:
    project_path = Path(project_path)
    if not project_path.exists():
        raise ObligoError(f"Path does not exist: {project_path}")
    if not project_path.is_dir():
        raise ObligoError(f"Not a directory: {project_path}")

    warnings: list[str] = []
    with _capture_scanner_warnings(warnings):
        packages, sources = _collect(project_path, exclude or [], online)
        if deep:
            packages.extend(scan_vendored_licenses(project_path))
            sources.append("scancode")
        compose_images = _compose_images(project_path)
        if not sources and not compose_images and not warnings:
            logger.warning(
                "No dependency manifest or lockfile of a supported ecosystem (%s) found in %s",
                ", ".join(_MANIFESTS),
                project_path,
            )

    return SBOM(
        packages=packages,
        scan_target=str(project_path),
        scanned_at=datetime.now(timezone.utc),
        scanner="+".join(sources) or "none",
        compose_images=compose_images,
        warnings=warnings,
    )
