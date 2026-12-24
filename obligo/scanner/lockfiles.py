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

The project's own packages (workspace members, local directories) are left out
entirely. Anything else a parser cannot make sense of is logged as a warning,
which ends up in the report and fails `--strict`: a line skipped in silence
would look exactly like a line with nothing wrong.
"""

import codecs
import json
import logging
import os
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from fnmatch import fnmatchcase
from importlib import metadata
from pathlib import Path
from urllib.parse import unquote, urlsplit

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    import tomli as tomllib  # type: ignore[no-redef]

import yaml

from obligo.paths import inside, is_link, is_real_file, subfolders
from obligo.scanner.registry import npm_license_field, parse_xml, python_license

logger = logging.getLogger(__name__)

_YAML_LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)

_BOMS = (
    (codecs.BOM_UTF8, "utf-8-sig"),
    (codecs.BOM_UTF32_LE, "utf-32"),  # before UTF-16, whose BOM it starts with
    (codecs.BOM_UTF32_BE, "utf-32"),
    (codecs.BOM_UTF16_LE, "utf-16"),
    (codecs.BOM_UTF16_BE, "utf-16"),
)


def read_text(path: Path) -> str:
    """UTF-8 unless a byte order mark says otherwise. PowerShell's
    `pip freeze > requirements.txt` writes UTF-16."""
    data = path.read_bytes()
    encoding = next((name for bom, name in _BOMS if data.startswith(bom)), "utf-8")
    text = data.decode(encoding, errors="replace")
    if "\0" in text:
        raise ValueError("not a UTF-8 text file")
    return text


def _not_understood(path: Path, lines: list[str]) -> None:
    if lines:
        shown = "; ".join(repr(line.strip()[:80]) for line in lines[:3])
        logger.warning(
            "%s: %d line(s) not understood, packages in them were NOT scanned: %s",
            path, len(lines), shown + ("; ..." if len(lines) > 3 else ""),
        )  # fmt: skip


def _config_files(directory: Path, root: Path, *names: str) -> list[Path]:
    """Files called one of `names` in `directory` and its parents up to `root`."""
    found = []
    for folder in (directory, *directory.parents):
        files = [inside(root, folder, n) for n in names]
        found += [file for file in files if file and file.is_file()]
        if folder == root:
            break
    return found


@dataclass
class LockedPackage:
    name: str
    version: str | None
    raw_license: str | None = None
    dev: bool = False
    # Whether it came from the public registry. None: the file does not say,
    # see private_by_config().
    public: bool | None = None
    # Names this package depends on, for lockfiles that record the graph but
    # not which packages are dev-only. See mark_dev_only().
    requires: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        # The file may say `"version": 1`.
        self.name = str(self.name)
        self.version = None if self.version is None else str(self.version)


def _dedupe(packages: Iterable[LockedPackage]) -> list[LockedPackage]:
    """One entry per name and version. Shipped anywhere means shipped."""
    seen: dict[tuple[str, str | None], LockedPackage] = {}
    for package in packages:
        first = seen.setdefault((package.name, package.version), package)
        first.dev = first.dev and package.dev
        if package.public is not None:
            first.public = package.public and first.public is not False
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

_NPM_HOSTS = {"registry.npmjs.org", "registry.yarnpkg.com", "registry.npmmirror.com"}


def _is_public(url: str, hosts: set[str]) -> bool:
    """OBLIGO_PUBLIC_HOSTS: servers the user knows to have public packages only."""
    host = _host(url)
    # A URL with no host (a path, "${INDEX}") says nothing, so it is not public.
    extra = os.environ.get("OBLIGO_PUBLIC_HOSTS", "").lower().split(",")
    return bool(host) and (host in hosts or host in extra)


def _host(url: str) -> str:
    try:
        return urlsplit(url).hostname or ""
    except ValueError:
        return ""


def _is_public_npm(resolved: object) -> bool | None:
    return _is_public(resolved, _NPM_HOSTS) if isinstance(resolved, str) else None


def _parse_package_lock(path: Path) -> list[LockedPackage]:
    data = json.loads(read_text(path))
    packages = []
    if isinstance(data.get("packages"), dict):  # lockfileVersion 2/3
        for entry_path, info in data["packages"].items():
            # "" is the project, "packages/foo" a workspace member, and a
            # link points at one of those.
            if "node_modules/" not in entry_path or info.get("link"):
                continue
            packages.append(
                LockedPackage(
                    info.get("name") or entry_path.rsplit("node_modules/", 1)[-1],
                    info.get("version"),
                    npm_license_field(info),  # npm copies it from the manifest
                    # "devOptional" is a dev dependency AND an optional one
                    # of something shipped, so it is shipped.
                    dev=bool(info.get("dev")),
                    public=_is_public_npm(info.get("resolved")),
                )
            )
    else:  # lockfileVersion 1: nested "dependencies" tree
        stack = [data.get("dependencies") or {}]
        while stack:
            for name, info in stack.pop().items():
                version = str(info.get("version") or "")
                if version.startswith("npm:"):  # alias: npm:real-name@1.2.3
                    name, _, version = version[4:].rpartition("@")
                packages.append(
                    LockedPackage(
                        name,
                        version or None,
                        dev=bool(info.get("dev")),
                        public=False if ":" in version else _is_public_npm(info.get("resolved")),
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

    strange = []

    def flush() -> None:
        if spec in ("", "__metadata"):
            return
        if "version" not in fields:
            strange.append(spec)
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
        public = _is_public_npm(fields.get("resolved"))
        if "resolution" in fields and (not source.startswith("npm:") or "__archiveUrl" in source):
            public = False
        packages.append(LockedPackage(name, version, public=public, requires=tuple(requires)))

    for line in read_text(path).splitlines():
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
    _not_understood(path, strange)
    return _dedupe(packages)


def _parse_pnpm_lock(path: Path) -> list[LockedPackage]:
    data: dict = {}
    # pnpm 10+ writes a second YAML document for its own config packages.
    for document in yaml.load_all(read_text(path), Loader=_YAML_LOADER):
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
    strange = []
    for key, info in entries.items():
        # v5 "/@scope/pkg/1.2.3", v6 "/@scope/pkg@1.2.3(peer@x)", v9 without "/"
        entry = key.lstrip("/").split("(", 1)[0]
        name, version = _split_npm_spec(entry)
        if not version:
            name, _, version = entry.partition("_")[0].rpartition("/")
        info = info or {}
        resolution = info.get("resolution") or {}
        if resolution.get("type") == "directory" or version.startswith("link:"):
            continue  # code of this repository
        # Git and tarball packages have an address for a key and say their
        # name inside.
        name, version = info.get("name") or name, info.get("version") or version
        if not name or not version:
            strange.append(key)
            continue
        packages.append(
            LockedPackage(
                name,
                version,
                dev=bool(shipped_ids) and entry not in shipped_ids,
                public=False
                if "repo" in resolution or ":" in entry
                else _is_public_npm(resolution.get("tarball")),
            )
        )
    _not_understood(path, strange)
    return _dedupe(packages)


def read_node_modules(project: Path) -> list[LockedPackage]:
    """Installed packages, from each package.json under node_modules. Symlinks
    are skipped: pnpm's lead to a real copy under .pnpm, npm's to workspace
    members."""
    packages = []
    own_lock = project / "node_modules" / ".package-lock.json"
    try:  # npm keeps the lockfile of what it installed here
        safe = not is_link(own_lock.parent) and is_real_file(own_lock)
        installed = _parse_package_lock(own_lock) if safe else []
    except (OSError, ValueError, AttributeError):
        installed = []
    public = {(p.name, p.version): p.public for p in installed}
    stack = [project / "node_modules"]
    while stack:
        folder = stack.pop()
        if is_link(folder):
            continue
        for child in subfolders(folder):
            if child.name == ".pnpm":
                stack.extend(c / "node_modules" for c in subfolders(child))
            elif child.name.startswith("@"):
                stack.append(child)
            elif not child.name.startswith("."):
                stack.append(child / "node_modules")
                if is_link(child / "package.json"):
                    continue
                try:
                    manifest = json.loads((child / "package.json").read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    continue
                if isinstance(manifest, dict) and manifest.get("name") and manifest.get("version"):
                    package = LockedPackage(
                        manifest["name"], manifest["version"], npm_license_field(manifest)
                    )
                    package.public = public.get((package.name, package.version))
                    packages.append(package)
    return _dedupe(packages)


# --- Python ----------------------------------------------------------------


def _parse_poetry_lock(path: Path) -> list[LockedPackage]:
    """poetry.lock and pdm.lock."""
    packages = []
    for entry in tomllib.loads(read_text(path)).get("package") or []:
        if not entry.get("name"):
            continue
        source = entry.get("source") or {}  # Poetry
        if source.get("type") == "directory" or "path" in entry:
            continue
        groups = set(entry.get("groups") or ())
        packages.append(
            LockedPackage(
                entry["name"],
                entry.get("version"),
                dev=entry.get("category") == "dev"
                or bool(groups)
                and not groups & {"main", "default"},
                # Poetry records every source but PyPI. PDM records git and
                # URL packages here, but not which index a name came from.
                public=False
                if any(key in entry for key in ("git", "hg", "svn", "bzr", "url"))
                else None
                if path.name == "pdm.lock"
                else not source or source.get("type") == "pypi",
            )
        )
    return _dedupe(packages)


def _is_public_uv(source: dict | None) -> bool | None:
    """{registry = "https://pypi.org/simple"}, {git = "..."}, {url = "..."}"""
    return _is_public(str(source.get("registry")), _PYPI_HOSTS) if source else None


def _parse_uv_lock(path: Path) -> list[LockedPackage]:
    entries = tomllib.loads(read_text(path)).get("package") or []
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
            public=_is_public_uv(entry.get("source")),
        )
        for entry in entries
        if not is_local(entry)
    )


def _parse_pipfile_lock(path: Path) -> list[LockedPackage]:
    data = json.loads(read_text(path))
    sources = (data.get("_meta") or {}).get("sources") or []
    is_public = {s.get("name"): _is_public(str(s.get("url")), _PYPI_HOSTS) for s in sources}
    packages = []
    for section in ("default", "develop"):
        for name, info in (data.get(section) or {}).items():
            if info.get("path") and info.get("editable"):
                continue  # code of this repository
            version = info.get("version")
            # Without an "index" any of the sources may have been used.
            public = is_public.get(info.get("index"), all(is_public.values()))
            packages.append(
                LockedPackage(
                    name,
                    version.lstrip("=") if isinstance(version, str) else None,
                    dev=section == "develop",
                    public=public and version is not None,
                )
            )
    return _dedupe(packages)


_REQUIREMENT_RE = re.compile(
    r"([A-Za-z0-9](?:[\w.-]*[A-Za-z0-9])?)\s*(?:\[[^\]]*\])?\s*(?=$|[=<>!~;@(])(.*)"
)
_PIN_RE = re.compile(r"\(?\s*===?\s*([^\s;,*)]+)\s*\)?\s*(?:;|$)")
_PATH_RE = re.compile(r"\.{1,2}(?:[/\\]|$)|/|[A-Za-z]:\\|\S+\.(?:whl|zip|tar\.gz)$")
_ARCHIVE_RE = re.compile(r"([A-Za-z0-9][\w.]*?)-(\d[^-]*)(?:-.*\.whl|\.tar\.\w+|\.tgz|\.zip)$")
_DEV_WORDS = {
    "dev", "develop", "development", "test", "tests", "testing", "lint", "linting", "doc", "docs",
    "build", "ci", "typing", "mypy",
}  # fmt: skip
_PYPI_HOSTS = {
    "pypi.org", "pypi.python.org", "files.pythonhosted.org", "test.pypi.org",
    # Vendors' and piwheels' builds, and mirrors run for the general public.
    "download.pytorch.org", "pypi.nvidia.com", "www.piwheels.org", "pypi.tuna.tsinghua.edu.cn",
    "mirrors.aliyun.com", "mirrors.cloud.tencent.com", "pypi.mirrors.ustc.edu.cn",
    "pypi.doubanio.com",
}  # fmt: skip
_INDEX_OPTIONS = ("-i", "--index-url", "--extra-index-url", "-f", "--find-links")
# Options that change how pip installs, not what.
_OTHER_OPTIONS = (
    "--no-index", "--no-binary", "--only-binary", "--prefer-binary", "--pre", "--trusted-host",
    "--require-hashes", "--use-feature", "--hash", "--config-settings", "--global-option",
    "--install-option",
)  # fmt: skip


def _is_dev_file(path: Path) -> bool:
    """Whole words only: requirements-docker.txt is not about documentation."""
    return bool(_DEV_WORDS & set(re.split(r"[-_. ]", path.stem.lower())))


def _option(line: str) -> tuple[str, str]:
    """ "-rbase.txt", "-r base.txt", "--requirement=base.txt" -> (option, value)."""
    if not line.startswith("--"):
        return line[:2], line[2:].strip()
    option, _, value = line.replace("=", " ", 1).partition(" ")
    return option, value.strip()


def _direct_reference(target: str, name: str | None = None) -> LockedPackage | None:
    """A git, archive or local requirement. None for a directory, which is
    code of this repository."""
    address, _, fragment = target.partition("#")
    path = unquote(urlsplit(address).path if "://" in address else address)
    file_name = path.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
    archive = _ARCHIVE_RE.match(file_name)
    egg = re.search(r"\begg=([\w.-]+)", fragment)
    if "://" not in address and not archive:
        return None
    if archive and not address.startswith("git+"):
        return LockedPackage(name or archive.group(1), archive.group(2), public=False)
    repository = re.sub(r"(\.git)?(@.*)?$", "", file_name)
    return LockedPackage(name or (egg and egg.group(1)) or repository, None, public=False)


def _parse_requirements_txt(path: Path, root: Path | None = None) -> list[LockedPackage]:
    """Exact pins keep their version. Anything looser is reported without one
    (so it surfaces as unknown) rather than silently dropped. `-r` and `-c`
    files are followed, but never out of `root`: the checkout is untrusted."""
    packages: list[LockedPackage] = []
    pins: dict[str, str | None] = {}
    seen: set[Path] = set()
    root = root or path.parent

    def read(file: Path, constraints: bool) -> None:
        if file in seen:
            return
        seen.add(file)
        strange = []
        for raw_line in re.sub(r"\\\r?\n", " ", read_text(file)).splitlines():
            line = re.sub(r"(^|\s)#.*$", "", raw_line).strip()
            # What follows a requirement on its line are options such as --hash.
            requirement = re.split(r"\s--?[a-z]", line, maxsplit=1)[0].strip()
            if not line:
                continue
            if line.startswith("-"):
                option, value = _option(line)
                if option in ("-r", "--requirement", "-c", "--constraint"):
                    target = None if "://" in value else inside(root, file.parent, value)
                    if target is None:
                        logger.warning(
                            "%s: %s is outside the scanned directory and was NOT read", file, value
                        )
                    elif not target.is_file():
                        logger.warning("%s: %s does not exist", file, value)
                    else:
                        read(target, constraints or option in ("-c", "--constraint"))
                elif option in ("-e", "--editable"):
                    if package := _direct_reference(value.split(";", 1)[0].strip()):
                        packages.append(package)
                elif option not in (*_INDEX_OPTIONS, *_OTHER_OPTIONS):
                    strange.append(raw_line)
            elif match := _REQUIREMENT_RE.fullmatch(requirement):
                name, rest = match.groups()
                if rest.startswith("@"):
                    target = rest[1:].split(" ;", 1)[0].strip()
                    package = _direct_reference(target, name)
                    if package and not constraints:
                        packages.append(package)
                    continue
                pin = _PIN_RE.match(rest)
                if constraints:
                    pins[_python_key(name)] = pin and pin.group(1)
                else:
                    packages.append(LockedPackage(name, pin and pin.group(1)))
            elif "://" in line or _PATH_RE.match(requirement):
                if package := _direct_reference(requirement.split(" ;", 1)[0].strip()):
                    packages.append(package)
            else:
                strange.append(raw_line)
        _not_understood(file, strange)

    read(inside(root, path) or path, constraints=False)
    for package in packages:
        package.dev = _is_dev_file(path)
        package.version = package.version or pins.get(_python_key(package.name))
    return _dedupe(packages)


def _python_key(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _descend(folder: Path, *patterns: str) -> list[Path]:
    """glob("/".join(patterns)) for directories, without following links."""
    folders = [folder]
    for pattern in patterns:
        folders = [c for f in folders for c in subfolders(f) if fnmatchcase(c.name, pattern)]
    return folders


def _has_linked_metadata(site: Path) -> bool:
    files = ("METADATA", "PKG-INFO", "EGG-INFO", "direct_url.json")
    return any(
        is_link(entry) or any(is_link(entry / name) for name in files)
        for entry in site.iterdir()
        if entry.name.endswith((".dist-info", ".egg-info", ".egg"))
    )


def read_venv(project: Path) -> list[LockedPackage]:
    """Installed distributions, from *.dist-info metadata in .venv/ or venv/.
    Reads files only; the environment's interpreter is never started."""
    packages = []
    for name in (".venv", "venv"):
        for site in (
            *_descend(project, name, "[lL]ib", "python*", "site-packages"),
            *_descend(project, name, "[lL]ib", "site-packages"),
        ):
            if _has_linked_metadata(site):
                logger.warning("%s contains links and was NOT scanned", site)
                continue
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
                # Written for git, URL and local installs (PEP 610).
                public = False if dist.read_text("direct_url.json") else None
                packages.append(
                    LockedPackage(meta["Name"], meta.get("Version"), raw, public=public)
                )
        if packages:
            break
    return _dedupe(packages)


# --- Go, Rust, Ruby, PHP, .NET, Gradle --------------------------------------

_GO_REQUIRE_RE = re.compile(r"^\s*(?:require\s+)?([^\s()]+)\s+(v\d\S*)")
_GO_REPLACE_RE = re.compile(r"^\s*(?:replace\s+)?(\S+)(?:\s+(v\S+))?\s+=>\s+(\S+)(?:\s+(v\S+))?")


def _is_goprivate(module: str) -> bool:
    """go.mod does not say which modules are private; only the environment
    variables Go itself uses for that do."""
    for variable in ("GOPRIVATE", "GONOPROXY"):
        for pattern in filter(None, os.environ.get(variable, "").split(",")):
            prefix = "/".join(module.split("/")[: pattern.count("/") + 1])
            if fnmatchcase(prefix, pattern):
                return True
    return False


def _parse_go_mod(path: Path) -> list[LockedPackage]:
    """go.mod lists the full pruned module graph since Go 1.17."""
    required: list[tuple[str, str]] = []
    replaced: dict[tuple[str, str | None], tuple[str, str | None]] = {}
    block = ""
    strange = []
    for raw_line in read_text(path).splitlines():
        line = raw_line.split("//", 1)[0].replace('"', "").rstrip()
        if opening := re.match(r"^(\w+)\s*\($", line):
            block = opening.group(1)
        elif line.strip() == ")":
            block = ""
        elif "=>" in line and (block == "replace" or line.startswith("replace ")):
            if m := _GO_REPLACE_RE.match(line):
                replaced[m.group(1), m.group(2)] = (m.group(3), m.group(4))
            else:
                strange.append(line)
        elif block == "require" or line.startswith("require "):
            if m := _GO_REQUIRE_RE.match(line):
                required.append((m.group(1), m.group(2)))
            elif line.strip():
                strange.append(line)
    _not_understood(path, strange)
    packages = []
    for name, version in required:
        target = replaced.get((name, version)) or replaced.get((name, None))
        if target is None:
            packages.append(LockedPackage(name, version, public=not _is_goprivate(name)))
        elif target[1]:  # "=> ./local/dir" has no version and is project code
            packages.append(LockedPackage(*target, public=not _is_goprivate(target[0])))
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
        for entry in tomllib.loads(read_text(path)).get("package") or []
        if entry.get("name") and entry.get("source")  # no source: workspace member
    )


_RUBYGEMS_HOSTS = {"rubygems.org", "index.rubygems.org"}
_GEM_SECTIONS = ("GEM", "GIT", "PLUGIN SOURCE")  # PATH is code of this repository
_GEM_RE = re.compile(r"^ {4}([^\s(]+) \(([^)-]+)(?:-[^)]+)?\)$")  # "1.16.0-x86_64-linux"


def _parse_gemfile_lock(path: Path) -> list[LockedPackage]:
    packages = []
    strange = []
    section, public = "", True
    for line in read_text(path).splitlines():
        if line and not line.startswith(" "):
            section, public = line.strip(), line.strip() == "GEM"
        elif line.startswith("  remote:"):
            # One GEM section can list several servers for the same gems.
            public = public and _is_public(line.split(":", 1)[1].strip(), _RUBYGEMS_HOSTS)
        elif section in _GEM_SECTIONS and (match := _GEM_RE.match(line)):
            packages.append(LockedPackage(match.group(1), match.group(2), public=public))
        elif section in _GEM_SECTIONS and packages and re.match(r"^ {6}\S", line):
            packages[-1].requires += (line.split()[0],)
        elif section in _GEM_SECTIONS and re.match(r"^ {4}\S", line):
            strange.append(line)
    _not_understood(path, strange)
    return _dedupe(packages)


_DEV_GROUPS = {"development", "dev", "test", "tests", "lint", "rubocop", "doc", "docs", "ci"}


def parse_gemfile(path: Path) -> tuple[set[str], set[str]] | None:
    """(runtime gems, all gems) named in a Gemfile, read as text: a Gemfile is
    Ruby code and is never executed. None when it pulls gems from elsewhere."""
    runtime: set[str] = set()
    everything: set[str] = set()
    blocks: list[set[str]] = []  # group names per open block, empty for others
    for raw_line in read_text(path).splitlines():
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
    data = json.loads(read_text(path))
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


_NUGET_HOSTS = {"api.nuget.org", "www.nuget.org", "nuget.org"}


def _parse_nuget_lock(path: Path) -> list[LockedPackage]:
    data = json.loads(read_text(path))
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
    references = list(parse_xml(path.read_bytes()).iter("PackageReference"))
    # MSBuild imports the nearest file of each name.
    for shared in ("Directory.Packages.props", "Directory.Build.props", "Directory.Build.targets"):
        folders = path.resolve().parents  # the caller made sure `path` stays in the project
        file = next((p / shared for p in folders if is_real_file(p / shared)), None)
        if file is None:
            continue
        tree = parse_xml(file.read_bytes())
        references += [*tree.iter("PackageReference"), *tree.iter("GlobalPackageReference")]
        for item in tree.iter("PackageVersion"):
            central[(item.get("Include") or "").lower()] = item.get("Version") or ""
    packages = []
    for item in references:
        private = item.get("PrivateAssets") or item.findtext("PrivateAssets") or ""
        is_tool = private.lower() == "all" or item.tag == "GlobalPackageReference"
        for name in filter(None, (item.get("Include") or "").replace(" ", "").split(";")):
            version = item.get("Version") or item.findtext("Version") or central.get(name.lower())
            exact = version if version and re.fullmatch(r"\d[\w.+-]*", version) else None
            packages.append(LockedPackage(name, exact, dev=is_tool))
    return _dedupe(packages)


def read_nuget_assets(project: Path) -> list[LockedPackage]:
    """The resolved graph `dotnet restore` leaves in obj/."""
    if is_link(project / "obj") or is_link(project / "obj" / "project.assets.json"):
        return []
    try:
        data = json.loads((project / "obj" / "project.assets.json").read_text(encoding="utf-8"))
        restore = (data.get("project") or {}).get("restore") or {}
        sources = list(restore.get("sources") or {})
        public = all(_is_public(url, _NUGET_HOSTS) for url in sources) if sources else None
        return [
            LockedPackage(*key.split("/", 1), public=public)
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
    strange: list[str] = []
    for line in read_text(path).splitlines():
        coordinates, _, configurations = line.partition("=")
        parts = coordinates.strip().split(":")
        if not line.strip() or line.startswith(("#", "empty=")):
            continue
        if len(parts) != 3:
            strange.append(line)
        else:
            test_only = all("test" in c.lower() for c in configurations.split(","))
            packages.append(LockedPackage(f"{parts[0]}:{parts[1]}", parts[2], dev=test_only))
    _not_understood(path, strange)
    return _dedupe(packages)


# --- Private registries named in configuration files -------------------------


def private_by_config(eco: str, directory: Path, root: Path) -> Callable[[str], bool]:
    """Whether a package name may belong to a private registry, for lockfiles
    that do not say where a package came from. Only configuration inside the
    scanned tree counts; ~/.npmrc or a proxy set up elsewhere is invisible."""
    if eco == "npm":
        return _private_npm(directory, root)
    if eco == "pip":
        return _private_python(directory, root)
    if eco == "nuget":
        return _private_nuget(directory, root)
    return lambda name: False


def _private_npm(directory: Path, root: Path) -> Callable[[str], bool]:
    servers: dict[str, str] = {}  # scope ("" for everything else) -> URL, nearest file wins
    setting = re.compile(r"""^\s*"?(?:(@[^:\s"]+):)?registry"?\s*[= ]\s*"?([^"\s]+)""", re.M)
    for file in reversed(_config_files(directory, root, ".npmrc", ".yarnrc")):
        for scope, url in setting.findall(read_text(file)):
            servers[scope] = url
    for file in reversed(_config_files(directory, root, ".yarnrc.yml")):
        data = yaml.load(read_text(file), Loader=_YAML_LOADER) or {}
        scopes = {f"@{name}": info or {} for name, info in (data.get("npmScopes") or {}).items()}
        for scope, info in {"": data, **scopes}.items():
            if info.get("npmRegistryServer"):
                servers[scope] = str(info["npmRegistryServer"])

    def is_private(name: str) -> bool:
        scope = name.split("/", 1)[0] if name.startswith("@") else ""
        url = servers.get(scope) or servers.get("")
        return url is not None and not _is_public(url, _NPM_HOSTS)

    return is_private


def _private_python(directory: Path, root: Path) -> Callable[[str], bool]:
    """pip asks every index for every name, and a file with an index can be
    installed together with any other. So one private index makes every name
    suspect. A directory of archives in the checkout can be listed instead."""
    local: set[str] = set()
    for base, url in _python_indexes(directory, root):
        if _is_public(url, _PYPI_HOSTS):
            continue
        folders = (
            [inside(root, b, url) for b in {base, directory, root}] if "://" not in url else []
        )
        folders = [f for f in folders if f and f.is_dir()]
        if not folders:
            return lambda name: True
        for file in (name for folder in folders for name in os.listdir(folder)):
            # "a-b-1.0.tar.gz" could be a, a-b or a-b-1.0: take them all.
            parts = file.split("-")
            local |= {_python_key("-".join(parts[:n])) for n in range(1, len(parts) + 1)}
    return lambda name: _python_key(name) in local


def _python_indexes(directory: Path, root: Path) -> list[tuple[Path, str]]:
    """(directory a relative path starts from, index URL or path)"""
    urls = []
    folders = [directory, directory.parent, directory / "requirements"]
    options = re.compile(r"^\s*(?:-i|--(?:extra-)?index-url|-f|--find-links)[ =]\s*(\S+)", re.M)
    for folder in folders if directory != root else folders[::2]:
        for file in folder.glob("*requirements*.txt" if folder.name != "requirements" else "*.txt"):
            if safe := inside(root, file):
                urls += [(folder, url) for url in options.findall(read_text(safe))]
    settings = re.compile(r"^\s*(?:(?:extra-)?index-url|find-links)\s*=\s*(.+(?:\n\s+\S.*)*)", re.M)
    for file in _config_files(directory, root, "pip.conf", "pip.ini"):
        urls += [(file.parent, u) for u in " ".join(settings.findall(read_text(file))).split()]
    for file in _config_files(directory, root, "pyproject.toml", "uv.toml", "Pipfile"):
        data = tomllib.loads(read_text(file))
        tool = data.get("tool") or {}
        uv = data if file.name == "uv.toml" else tool.get("uv") or {}
        sources = [*(uv.get("index") or []), *((tool.get("pdm") or {}).get("source") or [])]
        sources += (tool.get("poetry") or {}).get("source") or []
        sources += data.get("source") or [] if file.name == "Pipfile" else []
        # Poetry's built-in source has a name but no URL.
        found = [str(i["url"]) for i in sources if i.get("url")]
        for section in (uv, uv.get("pip") or {}):
            found += filter(None, [section.get("index-url"), *section.get("extra-index-url", [])])
            found += section.get("find-links") or []
        urls += [(file.parent, url) for url in found]
    return urls


def _private_nuget(directory: Path, root: Path) -> Callable[[str], bool]:
    private_sources: set[str] = set()
    mapping: list[tuple[str, str]] = []  # (pattern, source name)
    for file in _config_files(directory, root, "nuget.config", "NuGet.config", "NuGet.Config"):
        tree = parse_xml(file.read_bytes())
        for item in tree.findall("./packageSources/add"):
            if not _is_public(item.get("value") or "", _NUGET_HOSTS):
                private_sources.add((item.get("key") or "").lower())
        for source in tree.findall("./packageSourceMapping/packageSource"):
            for pattern in source.findall("package"):
                entry = (pattern.get("pattern") or "").lower(), (source.get("key") or "").lower()
                mapping.append(entry)

    def is_private(name: str) -> bool:
        matches = [
            (len(pattern), source)
            for pattern, source in mapping
            if name.lower() == pattern
            or (pattern.endswith("*") and name.lower().startswith(pattern[:-1]))
        ]
        if not matches:
            return bool(private_sources)
        longest = max(matches)[0]
        return any(source in private_sources for size, source in matches if size == longest)

    return is_private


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
        ("*requirements*.txt", _parse_requirements_txt),
        ("*.txt", _parse_requirements_txt),  # only in a directory called requirements/
    ),
    "go": (("go.mod", _parse_go_mod),),
    "cargo": (("Cargo.lock", _parse_cargo_lock),),
    "bundler": (("Gemfile.lock", _parse_gemfile_lock),),
    "composer": (("composer.lock", _parse_composer_lock),),
    "nuget": (
        ("packages.lock.json", _parse_nuget_lock),
        ("*.[cfv][sb]proj", _parse_csproj),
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
