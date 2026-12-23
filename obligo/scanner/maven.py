"""
Maven dependency and licence resolution without running Maven.

A pom.xml rarely states what it means directly: versions sit in a parent POM,
a `<properties>` entry or an imported BOM, and most published artifacts
inherit `<licenses>` from a parent. So both questions, "which version?" and
"which licence?", need the same thing: the effective POM, built here by
following parents (local files first, then Maven Central).

Transitive dependencies follow Maven's rules: nearest declaration wins, the
root's dependencyManagement overrides versions at any depth, and exclusions,
optional and test/provided-scope transitives are dropped. Not modelled:
profiles, version ranges and non-default repositories.
"""

import logging
import os
import re
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from functools import lru_cache
from pathlib import Path
from xml.etree.ElementTree import Element

from obligo.core.license_normalize import UNRECOGNIZED_LICENSE, normalize
from obligo.paths import inside
from obligo.scanner.registry import LookupFailed, fetch, parse_xml

logger = logging.getLogger(__name__)

_CENTRAL = "https://repo1.maven.org/maven2"
_GOOGLE = "https://dl.google.com/dl/android/maven2"  # androidx is published only here
_POM_CACHE = Path.home() / ".obligo" / "pom-cache"  # released POMs never change
_COORDINATE_RE = re.compile(r"[A-Za-z0-9_][\w.+-]*")  # safe in a path and a URL
_PROPERTY_RE = re.compile(r"\$\{([^${}]+)\}")
_MAX_PARENTS = 12
_MAX_ARTIFACTS = 5000
_WORKERS = 24


@dataclass(frozen=True)
class Dependency:
    group: str
    artifact: str
    version: str | None = None
    scope: str = "compile"
    optional: bool = False
    is_bom: bool = False
    exclusions: frozenset[str] = frozenset()

    @property
    def key(self) -> str:
        return f"{self.group}:{self.artifact}"


@dataclass
class Pom:
    """One POM. After `_inherit`, the effective one."""

    group: str
    artifact: str
    version: str
    parent: tuple[str, str, str] | None = None
    parent_path: str | None = None
    properties: dict[str, str] = field(default_factory=dict)
    managed: list[Dependency] = field(default_factory=list)
    dependencies: list[Dependency] = field(default_factory=list)
    licenses: list[str] = field(default_factory=list)

    def interpolate(self, text: str | None) -> str | None:
        builtins = {"groupId": self.group, "artifactId": self.artifact, "version": self.version}
        if self.parent:
            builtins["parent.groupId"], _, builtins["parent.version"] = self.parent

        def value(match: re.Match) -> str:
            name = match.group(1)
            if name in self.properties:
                return self.properties[name]
            return builtins.get(re.sub(r"^(project|pom)\.", "", name), match.group(0))

        for _ in range(10):  # properties may refer to properties, even in a loop
            if not text or "${" not in text:
                return text
            text = _PROPERTY_RE.sub(value, text)[:500]
        return text

    def concrete(self, dep: Dependency) -> Dependency:
        return replace(
            dep,
            group=self.interpolate(dep.group) or "",
            artifact=self.interpolate(dep.artifact) or "",
            version=self.interpolate(dep.version),
            scope=self.interpolate(dep.scope) or "compile",
        )


def _text(element: Element, path: str) -> str | None:
    return (element.findtext(path) or "").strip() or None


def _dependency(element: Element, default_scope: str) -> Dependency:
    return Dependency(
        group=_text(element, "groupId") or "",
        artifact=_text(element, "artifactId") or "",
        version=_text(element, "version"),
        scope=_text(element, "scope") or default_scope,
        optional=_text(element, "optional") == "true",
        is_bom=_text(element, "scope") == "import",
        exclusions=frozenset(
            f"{_text(e, 'groupId') or '*'}:{_text(e, 'artifactId') or '*'}"
            for e in element.findall("exclusions/exclusion")
        ),
    )


def parse_pom(data: bytes) -> Pom:
    root = parse_xml(data)
    if root.tag != "project":
        raise ValueError(f"not a POM: root element is <{root.tag}>")
    parent = root.find("parent")
    parent_gav = parent_path = None
    if parent is not None:
        parent_gav = tuple(_text(parent, t) or "" for t in ("groupId", "artifactId", "version"))
        relative = parent.find("relativePath")
        parent_path = "../pom.xml" if relative is None else (relative.text or "").strip()
    licenses = []
    for element in root.findall("licenses/license"):
        name, url = _text(element, "name"), _text(element, "url")
        recognised = next(
            (s for s in (name, url) if s and normalize(s) != UNRECOGNIZED_LICENSE), None
        )
        if text := recognised or name or url:
            licenses.append(text)
    return Pom(
        group=_text(root, "groupId") or (parent_gav[0] if parent_gav else ""),
        artifact=_text(root, "artifactId") or "",
        version=_text(root, "version") or (parent_gav[2] if parent_gav else ""),
        parent=parent_gav,  # type: ignore[arg-type]
        parent_path=parent_path,
        properties={p.tag: (p.text or "").strip() for p in root.findall("properties/*")},
        # An empty scope here means "says nothing", so it cannot override.
        managed=[
            _dependency(d, "") for d in root.findall("dependencyManagement/dependencies/dependency")
        ],
        dependencies=[_dependency(d, "") for d in root.findall("dependencies/dependency")],
        licenses=licenses,
    )


def _fetch_pom(group: str, artifact: str, version: str) -> Pom | None:
    """A published POM. None if the coordinates are unusable or not found.
    LookupFailed if what came back is not a POM."""
    if not all(_COORDINATE_RE.fullmatch(c) for c in (group, artifact, version)):
        return None
    relative = f"{group.replace('.', '/')}/{artifact}/{version}/{artifact}-{version}.pom"
    cached = _POM_CACHE / relative
    try:
        return parse_pom(cached.read_bytes())
    except (OSError, ValueError):  # not cached, or cut short by a crash
        pass
    google = group.startswith(("androidx.", "com.android.", "com.google.android."))
    data = fetch(f"{_GOOGLE if google else _CENTRAL}/{relative}")
    if data is None:
        return None
    try:
        pom = parse_pom(data)
    except ValueError as exc:
        raise LookupFailed(f"{relative}: {exc}") from exc
    temporary = cached.with_suffix(f".{os.getpid()}-{threading.get_ident()}.tmp")
    try:
        cached.parent.mkdir(parents=True, exist_ok=True)
        temporary.write_bytes(data)
        temporary.replace(cached)  # atomic, like the licence cache
    except OSError:
        temporary.unlink(missing_ok=True)
    return pom


def _inherit(child: Pom, parent: Pom) -> Pom:
    return replace(
        child,
        properties={**parent.properties, **child.properties},
        managed=child.managed + parent.managed,
        dependencies=child.dependencies + parent.dependencies,
        licenses=child.licenses or parent.licenses,
    )


def _with_parents(pom: Pom, path: Path | None, root: Path | None, online: bool = True) -> Pom:
    """`pom` merged with its parent chain: files under `root` first, then the
    published parents when `online`."""
    current = pom
    for _ in range(_MAX_PARENTS):
        if current.parent is None:
            break
        parent, parent_file = None, None
        if path and root and current.parent_path:
            candidate = inside(root, path.parent, current.parent_path)
            if candidate and candidate.is_dir():
                candidate = inside(root, candidate, "pom.xml")
            if candidate and candidate.is_file():
                try:
                    local = parse_pom(candidate.read_bytes())
                except (OSError, ValueError):
                    local = None
                if local and local.artifact == current.parent[1]:
                    parent, parent_file = local, candidate
        if parent is None and online:
            group, artifact, version = (pom.interpolate(c) or "" for c in current.parent)
            parent = _fetch_pom(group, artifact, version)
            if parent is None and root:
                _warn_missing("parent", [f"{group}:{artifact}:{version}"])
        if parent is None:
            break
        pom = _inherit(pom, parent)
        current, path = parent, parent_file
    return pom


def _warn_missing(what: str, coordinates: list[str]) -> None:
    logger.warning(
        "Maven: %d %s POM(s) not found on Maven Central, so what they bring in was NOT scanned: %s",
        len(coordinates), what, ", ".join(coordinates[:5]) + (", ..." if coordinates[5:] else ""),
    )  # fmt: skip


def _managed_versions(pom: Pom, online: bool = True, depth: int = 0) -> dict[str, Dependency]:
    """Flattened dependencyManagement. First declaration wins, and direct
    entries beat imported BOMs."""
    table: dict[str, Dependency] = {}
    entries = [pom.concrete(d) for d in pom.managed]
    for dep in entries:
        if not dep.is_bom:
            table.setdefault(dep.key, dep)
    for dep in entries:
        if dep.is_bom and dep.version and online and depth < 6:
            bom = _published(dep.group, dep.artifact, dep.version)
            if bom is None and depth == 0:
                _warn_missing("BOM", [f"{dep.key}:{dep.version}"])
            elif bom:
                for key, managed in _managed_versions(bom, online, depth + 1).items():
                    table.setdefault(key, managed)
    return table


@lru_cache(maxsize=20_000)
def _published(group: str, artifact: str, version: str) -> Pom | None:
    """Effective POM of a published artifact, parents included."""
    pom = _fetch_pom(group, artifact, version)
    return _with_parents(pom, None, None) if pom else None


def _apply_managed(dep: Dependency, managed: dict[str, Dependency], override: bool) -> Dependency:
    rule = managed.get(dep.key)
    if rule is None:
        return replace(dep, scope=dep.scope or "compile")
    return replace(
        dep,
        version=(rule.version or dep.version) if override else (dep.version or rule.version),
        scope=dep.scope or rule.scope or "compile",
        exclusions=dep.exclusions | rule.exclusions,
    )


def _excluded(dep: Dependency, exclusions: frozenset[str]) -> bool:
    return bool(exclusions & {dep.key, f"{dep.group}:*", f"*:{dep.artifact}", "*:*"})


def resolve_pom(
    pom_file: Path, root: Path, online: bool, own_artifacts: frozenset[str] = frozenset()
) -> list[tuple[str, str | None, bool]]:
    """(group:artifact, version or None, test_only) for everything `pom_file`
    pulls in. Offline, only the direct dependencies whose versions are
    readable from local files get one."""
    pom = parse_pom(pom_file.read_bytes())
    pom = _with_parents(pom, pom_file.resolve(), root.resolve(), online)
    managed = _managed_versions(pom, online)

    direct = [_apply_managed(pom.concrete(d), managed, override=False) for d in pom.dependencies]
    found: dict[str, tuple[str | None, bool]] = {}
    unresolved: list[str] = []
    # Shipped dependencies first: whatever they reach is shipped, even if a
    # test dependency reaches it too.
    for test_only in (False, True):
        level = [d for d in direct if (d.scope == "test") == test_only]
        while level and len(found) < _MAX_ARTIFACTS:
            fresh = []
            for dep in level:
                if dep.key not in found and dep.key not in own_artifacts:
                    concrete = dep.version and _COORDINATE_RE.fullmatch(dep.version)
                    found[dep.key] = (dep.version if concrete else None, test_only)
                    if concrete and dep.scope != "system":  # a jar on disk has no POM
                        fresh.append(dep)
                    elif not concrete:
                        unresolved.append(f"{dep.key}:{dep.version or '?'}")
            if not online:
                break
            with ThreadPoolExecutor(_WORKERS) as pool:
                poms = list(pool.map(_try_published, fresh))
            level = []
            for dep, published in zip(fresh, poms, strict=True):
                if published is None:
                    unresolved.append(f"{dep.key}:{dep.version}")
                    continue
                own_managed = _own_managed(published)
                for raw in published.dependencies:
                    child = _apply_managed(published.concrete(raw), own_managed, override=False)
                    child = _apply_managed(child, managed, override=True)
                    if (
                        child.scope in ("compile", "runtime")
                        and not child.optional
                        and not _excluded(child, dep.exclusions)
                    ):
                        level.append(replace(child, exclusions=child.exclusions | dep.exclusions))
    if not online and found:
        logger.warning("%s: --offline, so transitive dependencies were NOT scanned", pom_file)
    elif unresolved:
        _warn_missing("dependency", unresolved)
    if len(found) >= _MAX_ARTIFACTS:
        logger.warning("%s: stopped after %d artifacts", pom_file, _MAX_ARTIFACTS)
    return [(key, version, test_only) for key, (version, test_only) in found.items()]


def _own_managed(pom: Pom) -> dict[str, Dependency]:
    # Building the table can mean fetching BOMs, so only when something needs it.
    if all(d.version and d.scope for d in pom.dependencies):
        return {}
    try:
        return _managed_versions(pom)
    except LookupFailed:
        return {}


def _try_published(dep: Dependency) -> Pom | None:
    try:
        return _published(dep.group, dep.artifact, dep.version or "")
    except LookupFailed as exc:
        logger.warning(
            "Could not fetch the POM of %s:%s (%s) - its own dependencies were NOT scanned",
            dep.key, dep.version, exc,
        )  # fmt: skip
        return None


def maven_license(name: str, version: str) -> str | None:
    """Declared licence of a published artifact, inherited from the nearest
    parent that has one. Maven defines several entries as the user's choice
    (https://maven.apache.org/pom.html#Licenses)."""
    group, _, artifact = name.partition(":")
    pom = _published(group, artifact, version)
    licenses = pom.licenses if pom else []
    if len(licenses) == 1:
        return licenses[0]
    return " OR ".join(f"({lic})" for lic in licenses) or None
