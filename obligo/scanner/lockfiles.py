"""
Static dependency readers: which packages, at which versions, from files that
are already on disk. Nothing here runs a package manager, touches the network
or executes anything from the scanned project.

Each parser returns `LockedPackage`s. Two flags matter downstream:

- `dev`: only needed to build or test, so never shipped to anyone. The
  evaluator judges these as internal use.
- `public`: came from the ecosystem's public registry. Private-registry, git
  and path dependencies are NOT looked up by name: a public package that
  happens to share the name would give a wrong licence, and the query would
  leak an internal package name.

The project's own packages (workspace members) are left out entirely.
"""

import json
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from importlib import metadata
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    import tomli as tomllib  # type: ignore[no-redef]

import yaml

from obligo.scanner.registry import npm_license_field, parse_xml, python_license

_YAML_LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)


@dataclass
class LockedPackage:
    name: str
    version: str | None
    raw_license: str | None = None
    dev: bool = False
    public: bool = True
    # Names this package depends on, for lockfiles that record the graph but
    # not which packages are dev-only. See mark_dev_only().
    requires: tuple[str, ...] = ()


def _dedupe(packages: Iterable[LockedPackage]) -> list[LockedPackage]:
    """One entry per name and version. Shipped anywhere means shipped."""
    seen: dict[tuple[str, str | None], LockedPackage] = {}
    for package in packages:
        first = seen.setdefault((package.name, package.version), package)
        first.dev = first.dev and package.dev
        first.raw_license = first.raw_license or package.raw_license
        if package is not first:
            first.requires += package.requires
    return list(seen.values())


def _reachable(roots: Iterable[str], edges: dict[str, list[str]]) -> set[str]:
    seen: set[str] = set()
    stack = list(roots)
    while stack:
        node = stack.pop()
        if node not in seen:
            seen.add(node)
            stack.extend(edges.get(node, ()))
    return seen


def mark_dev_only(packages: list[LockedPackage], runtime: set[str], everything: set[str]) -> None:
    """Flag packages reachable from the project's development dependencies but
    not from its runtime ones. By name, ignoring versions: if any version of a
    package is reachable at run time, all of them count as shipped."""
    edges: dict[str, list[str]] = {}
    for package in packages:
        edges.setdefault(package.name, []).extend(package.requires)
    shipped = _reachable(runtime, edges)
    dev_only = _reachable(everything - runtime, edges) - shipped
    for package in packages:
        package.dev = package.dev or package.name in dev_only


# --- npm -------------------------------------------------------------------

_NPM_HOSTS = ("https://registry.npmjs.org/", "https://registry.yarnpkg.com/")


def _is_public_npm(resolved: object) -> bool:
    return not isinstance(resolved, str) or resolved.startswith(_NPM_HOSTS)


def _parse_package_lock(path: Path) -> list[LockedPackage]:
    data = json.loads(path.read_text(encoding="utf-8"))
    packages = []
    if isinstance(data.get("packages"), dict):  # lockfileVersion 2/3
        for entry_path, info in data["packages"].items():
            # "" is the project, "packages/foo" a workspace member, and a
            # link points at one of those.
            if "node_modules/" not in entry_path or not isinstance(info, dict) or info.get("link"):
                continue
            packages.append(
                LockedPackage(
                    info.get("name") or entry_path.rsplit("node_modules/", 1)[-1],
                    info.get("version"),
                    npm_license_field(info),  # npm copies it from the manifest
                    dev=bool(info.get("dev") or info.get("devOptional")),
                    public=_is_public_npm(info.get("resolved")),
                )
            )
    else:  # lockfileVersion 1: nested "dependencies" tree
        stack = [data.get("dependencies") or {}]
        while stack:
            for name, info in stack.pop().items():
                if not isinstance(info, dict):
                    continue
                version = str(info.get("version") or "")
                if version.startswith("npm:"):  # alias: npm:real-name@1.2.3
                    name, _, version = version[4:].rpartition("@")
                packages.append(
                    LockedPackage(
                        name,
                        version or None,
                        dev=bool(info.get("dev")),
                        public=_is_public_npm(info.get("resolved")) and ":" not in version,
                    )
                )
                stack.append(info.get("dependencies") or {})
    return _dedupe(packages)


def _split_npm_spec(spec: str) -> tuple[str, str]:
    """ "@scope/pkg@npm:^1.0" -> ("@scope/pkg", "npm:^1.0")."""
    at = spec.find("@", 1)
    return (spec[:at], spec[at + 1 :]) if at > 0 else (spec, "")


def real_npm_name(name: str, spec: str) -> str:
    """An alias ("x": "npm:real-name@^1") installs real-name."""
    return _split_npm_spec(spec[4:])[0] if spec.startswith("npm:") and "@" in spec[5:] else name


_YARN_DEPENDENCY_RE = re.compile(r'^    "?([^"\s:]+)"?:? "?([^"]+)"?\s*$')
_YARN_FIELD_RE = re.compile(r'^  (version|resolved|resolution):? "?([^"\s]+)"?\s*$')


def _parse_yarn_lock(path: Path) -> list[LockedPackage]:
    """Classic (v1) and Berry (v2+). yarn.lock records no licences."""
    packages = []
    spec, block = "", ""
    fields: dict[str, str] = {}
    requires: list[str] = []

    def flush() -> None:
        if "version" not in fields or spec == "__metadata":
            return
        version = fields["version"]
        name, source = _split_npm_spec(fields.get("resolution") or spec)
        # "condition:" is a switch between two other entries, not a package.
        if source.startswith(("workspace:", "link:", "portal:", "condition:")):
            return
        if source.startswith("patch:"):  # patch:real-name@npm%3A1.2.3#...
            name, source = _split_npm_spec(source[len("patch:") :])
            source = source.replace("%3A", ":")
        elif "resolution" not in fields and source.startswith("npm:") and "@" in source[4:]:
            name = _split_npm_spec(source[4:])[0]  # classic alias
        public = _is_public_npm(fields.get("resolved")) and (
            "resolution" not in fields or source.startswith("npm:")
        )
        packages.append(LockedPackage(name, version, public=public, requires=tuple(requires)))

    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if line and line[0] not in " #" and line.rstrip().endswith(":"):
            flush()
            spec = line.rstrip()[:-1].split(",")[0].strip().strip('"')
            fields, requires, block = {}, [], ""
        elif match := _YARN_FIELD_RE.match(line):
            fields[match.group(1)] = match.group(2)
        elif re.match(r"  \S", line):
            block = line.strip().rstrip(":")
        elif block in ("dependencies", "optionalDependencies"):
            if match := _YARN_DEPENDENCY_RE.match(line):
                requires.append(real_npm_name(match.group(1), match.group(2)))
    flush()
    return _dedupe(packages)


def _parse_pnpm_lock(path: Path) -> list[LockedPackage]:
    data: dict = {}
    with path.open(encoding="utf-8") as handle:
        # pnpm 10+ writes a second YAML document for its own config packages.
        for document in yaml.load_all(handle, Loader=_YAML_LOADER):
            for key, value in (document or {}).items():
                if isinstance(value, dict) and isinstance(data.get(key), dict):
                    data[key] = {**data[key], **value}
                else:
                    data[key] = value
    entries = data.get("packages") or {}
    snapshots = data.get("snapshots") or entries  # v9 split the graph out

    def node(name: str, ref: object) -> str:
        ref = ref.get("version", "") if isinstance(ref, dict) else str(ref)
        for candidate in (f"{name}@{ref}", f"/{name}@{ref}", ref):
            if candidate in snapshots:
                return candidate
        return ""

    def targets(owner: dict, *sections: str) -> list[str]:
        return [node(n, r) for s in sections for n, r in (owner.get(s) or {}).items()]

    edges = {
        key: targets(info or {}, "dependencies", "optionalDependencies")
        for key, info in snapshots.items()
    }
    importers = data.get("importers") or {".": data}
    shipped = _reachable(
        (t for i in importers.values() for t in targets(i, "dependencies", "optionalDependencies")),
        edges,
    )
    shipped_ids = {key.lstrip("/").split("(", 1)[0] for key in shipped}

    packages = []
    for key, info in entries.items():
        # v5 "/@scope/pkg/1.2.3", v6 "/@scope/pkg@1.2.3(peer@x)", v9 without "/"
        entry = key.lstrip("/").split("(", 1)[0]
        name, version = _split_npm_spec(entry)
        if not version:
            name, _, version = entry.partition("_")[0].rpartition("/")
        if not name or not version or version.startswith(("file:", "link:")):
            continue
        resolution = (info or {}).get("resolution") or {}
        packages.append(
            LockedPackage(
                name,
                version,
                dev=bool(shipped_ids) and entry not in shipped_ids,
                public=_is_public_npm(resolution.get("tarball")) and "//" not in version,
            )
        )
    return _dedupe(packages)


def read_node_modules(project: Path) -> list[LockedPackage]:
    """Installed packages, from each package.json under node_modules. Symlinks
    are skipped: pnpm's lead to a real copy under .pnpm, npm's to workspace
    members."""
    packages = []
    stack = [project / "node_modules"]
    while stack:
        try:
            children = [c for c in stack.pop().iterdir() if c.is_dir() and not c.is_symlink()]
        except OSError:
            continue
        for child in children:
            if child.name == ".pnpm":
                stack.extend(c / "node_modules" for c in child.iterdir())
            elif child.name.startswith("@"):
                stack.append(child)
            elif not child.name.startswith("."):
                stack.append(child / "node_modules")
                try:
                    manifest = json.loads((child / "package.json").read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    continue
                if isinstance(manifest, dict) and manifest.get("name") and manifest.get("version"):
                    packages.append(
                        LockedPackage(
                            manifest["name"], str(manifest["version"]), npm_license_field(manifest)
                        )
                    )
    return _dedupe(packages)


# --- Python ----------------------------------------------------------------


def _parse_poetry_lock(path: Path) -> list[LockedPackage]:
    """poetry.lock and pdm.lock."""
    packages = []
    for entry in tomllib.loads(path.read_text(encoding="utf-8")).get("package") or []:
        if not entry.get("name"):
            continue
        source = entry.get("source") or {}
        if source.get("type") == "directory":
            continue
        groups = set(entry.get("groups") or ())
        packages.append(
            LockedPackage(
                entry["name"],
                entry.get("version"),
                dev=entry.get("category") == "dev"
                or bool(groups)
                and not groups & {"main", "default"},
                public=not source or source.get("type") == "pypi",
            )
        )
    return _dedupe(packages)


def _parse_uv_lock(path: Path) -> list[LockedPackage]:
    entries = tomllib.loads(path.read_text(encoding="utf-8")).get("package") or []
    local_kinds = ("editable", "virtual", "directory", "path")

    def is_local(entry: dict) -> bool:
        return any(kind in (entry.get("source") or {}) for kind in local_kinds)

    edges: dict[str, list[str]] = {}
    for entry in entries:
        extras = (entry.get("optional-dependencies") or {}).values()
        wanted = (entry.get("dependencies") or []) + [dep for extra in extras for dep in extra]
        edges.setdefault(entry["name"], []).extend(dep["name"] for dep in wanted)
    shipped = _reachable((e["name"] for e in entries if is_local(e)), edges)
    return _dedupe(
        LockedPackage(
            entry["name"],
            entry.get("version"),
            dev=entry["name"] not in shipped,
            public="pypi.org" in (entry.get("source") or {}).get("registry", "pypi.org"),
        )
        for entry in entries
        if not is_local(entry)
    )


def _parse_pipfile_lock(path: Path) -> list[LockedPackage]:
    data = json.loads(path.read_text(encoding="utf-8"))
    return _dedupe(
        LockedPackage(name, info["version"].lstrip("="), dev=section == "develop")
        for section in ("default", "develop")
        for name, info in (data.get(section) or {}).items()
        if isinstance(info.get("version"), str)
    )


_REQUIREMENT_RE = re.compile(
    r"^\s*([A-Za-z0-9][\w.-]*)\s*(?:\[[^\]]*\])?\s*(?:===?\s*([^\s;#,*]+)\s*(?:$|[;#\\]|--|\s))?"
)
_DEV_FILE_RE = re.compile(r"dev|test|lint|doc|build|ci|typing", re.I)


def _parse_requirements_txt(path: Path) -> list[LockedPackage]:
    """Exact pins keep their version. Anything looser is reported without one
    (so it surfaces as unknown) rather than silently dropped."""
    packages = []
    for line in path.read_text(encoding="utf-8-sig", errors="replace").splitlines():
        if line.lstrip().startswith(("#", "-", "--")) or "://" in line.split("#", 1)[0]:
            continue
        if match := _REQUIREMENT_RE.match(line):
            packages.append(
                LockedPackage(
                    match.group(1), match.group(2), dev=bool(_DEV_FILE_RE.search(path.stem))
                )
            )
    return _dedupe(packages)


def read_venv(project: Path) -> list[LockedPackage]:
    """Installed distributions, from *.dist-info metadata in .venv/ or venv/.
    Reads files only; the environment's interpreter is never started."""
    packages = []
    for name in (".venv", "venv"):
        for site in (
            *(project / name).glob("lib/python*/site-packages"),
            *(project / name).glob("Lib/site-packages"),
        ):
            for dist in metadata.distributions(path=[str(site)]):
                meta = dist.metadata
                if not meta or not meta.get("Name"):
                    continue
                raw = python_license(
                    {
                        "license_expression": meta.get("License-Expression"),
                        "classifiers": meta.get_all("Classifier") or [],
                        "license": meta.get("License"),
                    }
                )
                packages.append(LockedPackage(meta["Name"], meta.get("Version"), raw))
        if packages:
            break
    return _dedupe(packages)


# --- Go, Rust, Ruby, PHP, .NET, Gradle --------------------------------------

_GO_REQUIRE_RE = re.compile(r"^\s*(?:require\s+)?([^\s()]+)\s+(v\d\S*)")
_GO_REPLACE_RE = re.compile(r"^\s*(?:replace\s+)?(\S+)(?:\s+(v\S+))?\s+=>\s+(\S+)(?:\s+(v\S+))?")


def _parse_go_mod(path: Path) -> list[LockedPackage]:
    """go.mod lists the full pruned module graph since Go 1.17."""
    required: list[tuple[str, str]] = []
    replaced: dict[tuple[str, str | None], tuple[str, str | None]] = {}
    block = ""
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.split("//", 1)[0].rstrip()
        if opening := re.match(r"^(\w+)\s*\($", line):
            block = opening.group(1)
        elif line.strip() == ")":
            block = ""
        elif "=>" in line and (block == "replace" or line.startswith("replace ")):
            if m := _GO_REPLACE_RE.match(line):
                replaced[m.group(1), m.group(2)] = (m.group(3), m.group(4))
        elif block == "require" or line.startswith("require "):
            if m := _GO_REQUIRE_RE.match(line):
                required.append((m.group(1), m.group(2)))
    packages = []
    for name, version in required:
        target = replaced.get((name, version)) or replaced.get((name, None))
        if target is None:
            packages.append(LockedPackage(name, version))
        elif target[1]:  # "=> ./local/dir" has no version and is project code
            packages.append(LockedPackage(*target))
    return _dedupe(packages)


def _parse_cargo_lock(path: Path) -> list[LockedPackage]:
    return _dedupe(
        LockedPackage(
            entry["name"],
            entry.get("version"),
            public="crates.io-index" in entry["source"] or "index.crates.io" in entry["source"],
            # "name", "name version" or "name version (source)"
            requires=tuple(dep.split()[0] for dep in entry.get("dependencies") or []),
        )
        for entry in tomllib.loads(path.read_text(encoding="utf-8")).get("package") or []
        if entry.get("name") and entry.get("source")  # no source: workspace member
    )


_GEM_RE = re.compile(r"^ {4}([^\s(]+) \(([^)-]+)(?:-[^)]+)?\)$")  # "1.16.0-x86_64-linux"


def _parse_gemfile_lock(path: Path) -> list[LockedPackage]:
    packages = []
    section, remote = "", ""
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if line and not line.startswith(" "):
            section, remote = line.strip(), ""
        elif line.startswith("  remote:"):
            remote = line.split(":", 1)[1].strip()
        elif section in ("GEM", "GIT") and (match := _GEM_RE.match(line)):
            public = section == "GEM" and (not remote or "rubygems.org" in remote)
            packages.append(LockedPackage(match.group(1), match.group(2), public=public))
        elif section in ("GEM", "GIT") and packages and re.match(r"^ {6}\S", line):
            packages[-1].requires += (line.split()[0],)
    return _dedupe(packages)


_DEV_GROUPS = {"development", "dev", "test", "tests", "lint", "rubocop", "doc", "docs", "ci"}


def parse_gemfile(path: Path) -> tuple[set[str], set[str]] | None:
    """(runtime gems, all gems) named in a Gemfile, read as text: a Gemfile is
    Ruby code and is never executed. None when it pulls gems from elsewhere."""
    runtime: set[str] = set()
    everything: set[str] = set()
    blocks: list[set[str]] = []  # group names per open block, empty for others
    for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.split(" #", 1)[0].strip()
        if re.match(r"(gemspec|eval_gemfile)\b", line):
            return None
        if line == "end":
            blocks = blocks[:-1]
        elif re.search(r"\bdo(\s*\|[^|]*\|)?$", line) or re.match(r"(if|unless|case)\b", line):
            is_group = line.startswith("group")
            blocks.append(set(re.findall(r":(\w+)", line)) - {"optional"} if is_group else set())
        elif match := re.match(r"gem\s*\(?\s*['\"]([^'\"]+)['\"](.*)", line):
            inline = re.search(r":?groups?(?::|\s*=>)\s*(\[[^\]]*\]|:\w+)", match.group(2))
            groups = set().union(*blocks)
            if inline:
                groups |= set(re.findall(r":(\w+)", inline.group(1)))
            everything.add(match.group(1))
            if not groups or not groups <= _DEV_GROUPS:
                runtime.add(match.group(1))
    return runtime, everything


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
                    entry.get("name", "unknown"),
                    entry.get("version"),
                    # Composer documents several entries as "or".
                    " OR ".join(licenses) or None,
                    dev=section == "packages-dev",
                )
            )
    return _dedupe(packages)


def _parse_nuget_lock(path: Path) -> list[LockedPackage]:
    data = json.loads(path.read_text(encoding="utf-8"))
    return _dedupe(
        LockedPackage(name, info.get("resolved"))
        for framework in (data.get("dependencies") or {}).values()
        for name, info in framework.items()
        if info.get("type") != "Project"
    )


def _parse_csproj(path: Path) -> list[LockedPackage]:
    """Direct PackageReferences, with versions from the project file or the
    nearest Directory.Packages.props. Transitive packages need a
    packages.lock.json."""
    central: dict[str, str] = {}
    for parent in path.resolve().parents:
        props = parent / "Directory.Packages.props"
        if props.is_file():
            for item in parse_xml(props.read_bytes()).iter("PackageVersion"):
                central[(item.get("Include") or "").lower()] = item.get("Version") or ""
            break
    packages = []
    for item in parse_xml(path.read_bytes()).iter("PackageReference"):
        name = item.get("Include")
        if not name:
            continue
        version = item.get("Version") or item.findtext("Version") or central.get(name.lower())
        private = item.get("PrivateAssets") or item.findtext("PrivateAssets") or ""
        exact = version if version and re.fullmatch(r"\d[\w.+-]*", version) else None
        packages.append(LockedPackage(name, exact, dev=private.lower() == "all"))
    return _dedupe(packages)


def read_nuget_assets(project: Path) -> list[LockedPackage]:
    """The resolved graph `dotnet restore` leaves in obj/."""
    try:
        data = json.loads((project / "obj" / "project.assets.json").read_text(encoding="utf-8"))
        return [
            LockedPackage(*key.split("/", 1))
            for key, info in (data.get("libraries") or {}).items()
            if info.get("type") == "package" and "/" in key
        ]
    except (OSError, ValueError, AttributeError):
        return []


def _parse_packages_config(path: Path) -> list[LockedPackage]:
    return _dedupe(
        LockedPackage(
            item.get("id", ""), item.get("version"), dev=item.get("developmentDependency") == "true"
        )
        for item in parse_xml(path.read_bytes()).iter("package")
        if item.get("id")
    )


def _parse_gradle_lockfile(path: Path) -> list[LockedPackage]:
    """`group:artifact:version=compileClasspath,testRuntimeClasspath`"""
    packages = []
    for line in path.read_text(encoding="utf-8").splitlines():
        coordinates, _, configurations = line.partition("=")
        parts = coordinates.strip().split(":")
        if len(parts) == 3 and not line.startswith("#"):
            test_only = all("test" in c.lower() for c in configurations.split(","))
            packages.append(LockedPackage(f"{parts[0]}:{parts[1]}", parts[2], dev=test_only))
    return _dedupe(packages)


# --- Dispatch ---------------------------------------------------------------

Parser = Callable[[Path], list[LockedPackage]]

# Glob -> parser per ecosystem, best source first; the first glob that matches
# in a directory is used, and every file it matches is read.
LOCKFILES: dict[str, tuple[tuple[str, Parser], ...]] = {
    "npm": (
        ("package-lock.json", _parse_package_lock),
        ("npm-shrinkwrap.json", _parse_package_lock),
        ("pnpm-lock.yaml", _parse_pnpm_lock),
        ("yarn.lock", _parse_yarn_lock),
    ),
    "pip": (
        ("uv.lock", _parse_uv_lock),
        ("poetry.lock", _parse_poetry_lock),
        ("pdm.lock", _parse_poetry_lock),
        ("Pipfile.lock", _parse_pipfile_lock),
        ("requirements*.txt", _parse_requirements_txt),
    ),
    "go": (("go.mod", _parse_go_mod),),
    "cargo": (("Cargo.lock", _parse_cargo_lock),),
    "bundler": (("Gemfile.lock", _parse_gemfile_lock),),
    "composer": (("composer.lock", _parse_composer_lock),),
    "nuget": (
        ("packages.lock.json", _parse_nuget_lock),
        ("*.csproj", _parse_csproj),
        ("packages.config", _parse_packages_config),
    ),
    # pom.xml needs its parents to mean anything: see maven.resolve_pom.
    "maven": (("gradle.lockfile", _parse_gradle_lockfile),),
}

# Read when a directory has no lockfile: what is installed right there.
INSTALLED: dict[str, Parser] = {
    "npm": read_node_modules,
    "pip": read_venv,
    "nuget": read_nuget_assets,
}
INSTALLED_SOURCE = {"npm": "node_modules", "pip": ".venv", "nuget": "obj/project.assets.json"}
