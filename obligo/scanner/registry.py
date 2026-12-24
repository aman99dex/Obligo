"""
Licence lookup for packages whose name and version are known but whose licence
is not: public package registries first, then deps.dev (which also reads the
LICENSE file in the source, so it covers packages with empty metadata and is
the only source for Go and Rust).

Three outcomes are kept apart because they mean different things later:
a licence string, None ("the registry answered and declares none"), and
LookupFailed ("could not find out"). Only the first two are cached. Caching a
rate-limited reply as "no licence" once poisoned every later scan.
"""

import gzip
import http.client
import io
import json
import logging
import os
import re
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
import zlib
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from xml.etree import ElementTree
from xml.parsers import expat

from obligo import __version__
from obligo.core.license_normalize import UNRECOGNIZED_LICENSE, normalize
from obligo.core.license_text import identify_license_text

logger = logging.getLogger(__name__)

_TIMEOUT = int(os.environ.get("OBLIGO_REGISTRY_TIMEOUT", "10"))
_WORKERS = int(os.environ.get("OBLIGO_REGISTRY_WORKERS", "24"))
_RETRIES = 3
_MAX_RESPONSE_BYTES = 20 * 1024 * 1024

_CACHE_PATH = Path.home() / ".obligo" / "registry-cache.json"
_TTL_DAYS = 90
_TTL_DAYS_NONE = 7  # "declares no licence" is worth re-checking sooner
_MAX_CACHE_ENTRIES = 100_000


class LookupFailed(Exception):
    """The registry could not be asked (network, rate limit, server error)."""


def fetch(url: str) -> bytes | None:
    """GET `url`. None means 404/410; anything else unusable raises LookupFailed."""
    request = urllib.request.Request(url, headers={"User-Agent": f"obligo/{__version__}"})
    for attempt in range(_RETRIES):
        delay = 2.0**attempt
        try:
            with urllib.request.urlopen(request, timeout=_TIMEOUT) as response:
                data = response.read(_MAX_RESPONSE_BYTES + 1)
            if len(data) > _MAX_RESPONSE_BYTES:
                raise LookupFailed(f"{url}: response too large")
            return data
        except urllib.error.HTTPError as exc:
            if exc.code in (404, 410):
                return None
            if exc.code != 429 and exc.code < 500:
                raise LookupFailed(f"{url}: HTTP {exc.code}") from exc
            retry_after = exc.headers.get("Retry-After", "") if exc.headers else ""
            if retry_after.isdigit():
                delay = min(float(retry_after), 15.0)
            error: Exception = exc
        except (http.client.HTTPException, OSError) as exc:  # URLError is an OSError
            error = exc
        if attempt < _RETRIES - 1:
            time.sleep(delay)
    raise LookupFailed(f"{url}: {error}")


def fetch_json(url: str) -> dict | None:
    data = fetch(url)
    if data is None:
        return None
    try:
        parsed = json.loads(data.decode("utf-8", errors="replace"))
    except (ValueError, RecursionError) as exc:
        raise LookupFailed(f"{url}: not JSON") from exc
    return parsed if isinstance(parsed, dict) else None


def parse_xml(data: bytes) -> ElementTree.Element:
    """Parse untrusted XML (POMs, csproj, nuspec) with namespaces stripped.

    Entity-expansion bombs and external entities both need a DTD, and no
    build file needs one, so any DOCTYPE is refused before the tree is built.
    """

    def refuse(*_args):
        raise ValueError("DOCTYPE is not allowed")

    checker = expat.ParserCreate()
    checker.StartDoctypeDeclHandler = refuse
    try:
        checker.Parse(data, True)
        root = ElementTree.fromstring(data)
    except (expat.ExpatError, ElementTree.ParseError) as exc:
        raise ValueError(f"malformed XML: {exc}") from exc
    for element in root.iter():
        if isinstance(element.tag, str):
            element.tag = element.tag.rsplit("}", 1)[-1]
    return root


def _quote(text: str) -> str:
    return urllib.parse.quote(text, safe="")


_DEPS_DEV_SYSTEMS = {
    "npm": "npm",
    "pip": "pypi",
    "cargo": "cargo",
    "go": "go",
    "maven": "maven",
    "nuget": "nuget",
}


def _deps_dev_license(ecosystem: str, name: str, version: str) -> str | None:
    data = fetch_json(
        f"https://api.deps.dev/v3/systems/{_DEPS_DEV_SYSTEMS[ecosystem]}"
        f"/packages/{_quote(name)}/versions/{_quote(version)}"
    )
    # Several entries mean several licence files were found: all apply.
    licenses = [lic for lic in (data or {}).get("licenses") or [] if isinstance(lic, str)]
    if len(licenses) == 1:
        return licenses[0]
    return " AND ".join(f"({lic})" for lic in licenses) or None


def _npm_license(name: str, version: str) -> str | None:
    data = fetch_json(f"https://registry.npmjs.org/{_quote(name)}/{_quote(version)}")
    declared = npm_license_field(data or {})
    if data is None or (declared and normalize(declared) != UNRECOGNIZED_LICENSE):
        return declared
    # "SEE LICENSE IN ..." or nothing at all: look into the package.
    archive_url = str((data.get("dist") or {}).get("tarball"))
    if not archive_url.startswith("https://registry.npmjs.org/"):
        return declared
    return identify_license_text(_read_tgz_license(fetch(archive_url) or b"")) or declared


_MAX_UNPACKED_BYTES = 20 * 1024 * 1024
_LICENSE_FILE_RE = re.compile(r"[^/]+/(licen[sc]e|copying)([.-](md|txt|markdown|mit))?", re.I)


def _read_tgz_license(archive: bytes) -> str:
    """Text of the top-level licence file in an npm package. "" when there is
    none or more than one, since then no single file is the answer."""
    texts = []
    try:
        # Unpacked up to a limit first, so a compression bomb stays small.
        data = gzip.GzipFile(fileobj=io.BytesIO(archive)).read(_MAX_UNPACKED_BYTES)
        with tarfile.open(fileobj=io.BytesIO(data)) as package:
            for member in package:
                if member.isfile() and _LICENSE_FILE_RE.fullmatch(member.name):
                    content = package.extractfile(member)
                    texts.append(content.read(200_000) if content else b"")
    except (tarfile.TarError, OSError, EOFError, zlib.error):
        return ""
    return texts[0].decode("utf-8-sig", errors="replace") if len(texts) == 1 else ""


def npm_license_field(manifest: dict) -> str | None:
    """`license` (string or legacy object) or legacy `licenses` list."""
    entries = manifest.get("license") or manifest.get("licenses")
    if not isinstance(entries, list):
        entries = [entries]
    names = [e.get("type") if isinstance(e, dict) else e for e in entries]
    return " OR ".join(n for n in names if isinstance(n, str) and n) or None


# Classifiers that name no particular licence.
_EMPTY_CLASSIFIERS = {"OSI Approved", "DFSG approved"}
# Classifiers that name a family but not a version or variant.
_VAGUE_CLASSIFIERS = {
    "BSD License",
    "GNU General Public License (GPL)",
    "GNU Library or Lesser General Public License (LGPL)",
    "Apache Software License",
}


def python_license(info: dict) -> str | None:
    """Best licence statement in Python core metadata. `info` has the PyPI
    JSON keys license_expression / classifiers / license."""
    if info.get("license_expression"):  # PEP 639, an SPDX expression
        return info["license_expression"]
    classifiers = [
        c.rsplit("::", 1)[-1].strip()
        for c in info.get("classifiers") or []
        if c.startswith("License ::")
    ]
    classifiers = [c for c in classifiers if c not in _EMPTY_CLASSIFIERS]
    # The free-text field is often the whole licence text; its first line is
    # then the title.
    lines = (info.get("license") or "").strip().splitlines()
    field = lines[0].strip() if lines and len(lines[0]) < 120 else None
    field_is_usable = field and normalize(field) != UNRECOGNIZED_LICENSE
    if field_is_usable and (
        not classifiers or set(classifiers) <= _VAGUE_CLASSIFIERS or " AND " in field.upper()
    ):
        return field
    return "; ".join(classifiers) or field


def _pypi_license(name: str, version: str) -> str | None:
    data = fetch_json(f"https://pypi.org/pypi/{_quote(name)}/{_quote(version)}/json")
    return python_license((data or {}).get("info") or {})


def _rubygems_license(name: str, version: str) -> str | None:
    data = fetch_json(
        f"https://rubygems.org/api/v2/rubygems/{_quote(name)}/versions/{_quote(version)}.json"
    )
    return " OR ".join((data or {}).get("licenses") or []) or None


def _nuget_license(name: str, version: str) -> str | None:
    key, ver = _quote(name.lower()), _quote(version.lower())
    base = f"https://api.nuget.org/v3-flatcontainer/{key}/{ver}/{key}"
    data = fetch(f"{base}.nuspec")
    if data is None:
        return None
    try:
        root = parse_xml(data)
    except ValueError as exc:  # a proxy's login page, not a nuspec
        raise LookupFailed(f"{base}.nuspec: {exc}") from exc
    declared = root.find("./metadata/license")
    if declared is not None and declared.get("type") == "expression":
        return declared.text
    if declared is not None and declared.text:
        archive = fetch(f"{base}.{ver}.nupkg")
        text = _read_zip_member(archive or b"", declared.text.replace("\\", "/"))
        return identify_license_text(text) or f"see {declared.text} in the package"
    url = root.findtext("./metadata/licenseUrl") or ""
    # The address is the package author's, so only this one host is contacted.
    if match := _GITHUB_FILE_RE.fullmatch(url):
        text = fetch(f"https://raw.githubusercontent.com/{match[1]}/{match[2]}") or b""
        return identify_license_text(text.decode("utf-8-sig", errors="replace")) or url
    return url or None


_GITHUB_FILE_RE = re.compile(
    r"https?://(?:www\.)?(?:github\.com|raw\.githubusercontent\.com)"
    r"/([\w.-]+/[\w.-]+)/(?:blob/|raw/)?([\w./-]+)"
)


def _read_zip_member(archive: bytes, name: str) -> str:
    """Text of one small file in a zip, or "" if it is missing or suspicious."""
    try:
        with zipfile.ZipFile(io.BytesIO(archive)) as package:
            if package.getinfo(name).file_size > 200_000:
                return ""
            return package.read(name).decode("utf-8-sig", errors="replace")
    except (KeyError, ValueError, OSError, RuntimeError, zipfile.BadZipFile, zlib.error):
        return ""


def _maven_license(name: str, version: str) -> str | None:
    from obligo.scanner.maven import maven_license

    return maven_license(name, version)


_LOOKUPS: dict[str, Callable[[str, str], str | None]] = {
    "npm": _npm_license,
    "pip": _pypi_license,
    "bundler": _rubygems_license,
    "nuget": _nuget_license,
    "maven": _maven_license,
}
SUPPORTED = set(_LOOKUPS) | set(_DEPS_DEV_SYSTEMS)


def lookup_license(ecosystem: str, name: str, version: str) -> str | None:
    """Primary registry, then deps.dev when that is silent or unintelligible.
    Raises unless the answer is one both would still give tomorrow: a vague
    answer from one of them while the other is down must not be cached."""
    raw, failure = None, None
    if primary := _LOOKUPS.get(ecosystem):
        try:
            raw = primary(name, version)
        except LookupFailed as exc:
            failure = exc
        if raw and UNRECOGNIZED_LICENSE not in normalize(raw):
            return raw
    if ecosystem in _DEPS_DEV_SYSTEMS:
        try:
            detected = _deps_dev_license(ecosystem, name, version)
        except LookupFailed as exc:
            failure = failure or exc
        else:
            if detected and normalize(detected) != UNRECOGNIZED_LICENSE:
                return detected
            raw = raw or detected
    if failure:
        raise failure
    return raw


def _load_cache() -> dict[str, list]:
    try:
        data = json.loads(_CACHE_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    today = int(time.time() // 86400)
    # Entries are [licence or null, day]. Anything else is a pre-0.6 cache,
    # which may hold failures recorded as answers, so it is dropped.
    return {
        key: entry
        for key, entry in (data.items() if isinstance(data, dict) else ())
        if isinstance(entry, list)
        and len(entry) == 2
        and isinstance(entry[1], int)
        and today - entry[1] < (_TTL_DAYS if entry[0] else _TTL_DAYS_NONE)
    }


def _save_cache(cache: dict[str, list]) -> None:
    if len(cache) > _MAX_CACHE_ENTRIES:
        newest = sorted(cache.items(), key=lambda item: item[1][1], reverse=True)
        cache = dict(newest[:_MAX_CACHE_ENTRIES])
    temporary = _CACHE_PATH.with_suffix(f".{os.getpid()}.tmp")
    try:
        _CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
        temporary.write_text(json.dumps(cache, sort_keys=True), encoding="utf-8")
        temporary.replace(_CACHE_PATH)  # atomic: parallel scans never see half a file
    except OSError:
        temporary.unlink(missing_ok=True)


def resolve_licenses(
    wanted: set[tuple[str, str, str]],
) -> tuple[dict[tuple[str, str, str], str | None], set[tuple[str, str, str]]]:
    """Look up many (ecosystem, name, version) at once.

    Returns (answers, failed). An answer of None means the registry replied
    and declares no licence."""
    cache = _load_cache()
    today = int(time.time() // 86400)
    answers: dict[tuple[str, str, str], str | None] = {}
    missing = []
    for key in sorted(wanted):
        entry = cache.get("{}:{}@{}".format(*key))
        if entry is not None:
            answers[key] = entry[0]
        elif key[0] in SUPPORTED:
            missing.append(key)

    failed: set[tuple[str, str, str]] = set()

    def ask(key: tuple[str, str, str]) -> tuple[bool, str | None]:
        try:
            return True, lookup_license(*key)
        except LookupFailed as exc:
            logger.debug("%s", exc)
            return False, None

    if missing:
        with ThreadPoolExecutor(max_workers=_WORKERS) as pool:
            for key, (ok, raw) in zip(missing, pool.map(ask, missing), strict=True):
                if ok:
                    answers[key] = raw
                    cache["{}:{}@{}".format(*key)] = [raw, today]
                else:
                    failed.add(key)
        _save_cache(cache)
    return answers, failed
