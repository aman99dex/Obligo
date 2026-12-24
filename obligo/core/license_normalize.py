"""
Normalizes the licence strings found in package metadata, registries and
syft output into canonical ids matching those used in the license_db rules. Never
raises and never returns None.

Two distinct "we don't have a real license id" outcomes, on purpose:
- "NO-LICENSE-FOUND": no license was ever declared (raw value is None/empty,
  or one of the specific tokens tools use to mean exactly that, e.g.
  pip-licenses' literal "UNKNOWN"). Legally this is arguably the bigger
  exposure of the two — no license granted typically means no usage rights
  granted at all — so it gets its own rule in license_db/rules/no_license.yaml
  with context-driven severity, instead of disappearing into a generic
  low-priority bucket.
- "UNRECOGNIZED-LICENSE": something WAS declared, but normalize() doesn't
  recognize it (garbled text, an unmodeled license). Handled generically in
  evaluator.py under the "unknown" severity. Deliberately not the bare word
  "unknown" as its own canonical id — see UNRECOGNIZED_LICENSE below.
"""

import re
from functools import lru_cache
from pathlib import Path

_ALIASES = {
    "mit": "MIT",
    "mit license": "MIT",
    "apache 2.0": "Apache-2.0",
    "apache-2.0": "Apache-2.0",
    "apache license 2.0": "Apache-2.0",
    "apache license, version 2.0": "Apache-2.0",
    "apache software license": "Apache-2.0",
    "asl 2.0": "Apache-2.0",
    "bsd": "BSD-3-Clause",
    "bsd-3-clause": "BSD-3-Clause",
    "bsd 3-clause": "BSD-3-Clause",
    "3-clause bsd license": "BSD-3-Clause",
    "new bsd license": "BSD-3-Clause",
    "bsd license": "BSD-3-Clause",
    "mit-cmu": "MIT-CMU",
    "bsd-2-clause": "BSD-2-Clause",
    "bsd 2-clause": "BSD-2-Clause",
    "simplified bsd license": "BSD-2-Clause",
    "isc": "ISC",
    "isc license": "ISC",
    "isc license (iscl)": "ISC",
    "cc0-1.0": "CC0-1.0",
    "cc0 1.0 universal": "CC0-1.0",
    "public domain": "CC0-1.0",
    "unlicense": "Unlicense",
    "the unlicense": "Unlicense",
    "the unlicense (unlicense)": "Unlicense",
    "0bsd": "0BSD",
    "bsd zero clause license": "0BSD",
    "gpl-2.0": "GPL-2.0",
    "gpl-2.0-only": "GPL-2.0",
    "gpl-2.0-or-later": "GPL-2.0",
    "gplv2": "GPL-2.0",
    "gpl v2": "GPL-2.0",
    "gnu general public license v2.0": "GPL-2.0",
    "gnu general public license v2 (gplv2)": "GPL-2.0",
    "gnu general public license v2": "GPL-2.0",
    # Older-style PyPI classifier text with no version — GPL-2.0 is the
    # conservative/historical default for this exact unversioned classifier
    # string (e.g. mysql-connector-python).
    "gnu general public license (gpl)": "GPL-2.0",
    "gpl-3.0": "GPL-3.0",
    "gpl-3.0-only": "GPL-3.0",
    "gpl-3.0-or-later": "GPL-3.0",
    "gplv3": "GPL-3.0",
    "gpl v3": "GPL-3.0",
    "gnu general public license v3.0": "GPL-3.0",
    "gnu general public license v3 (gplv3)": "GPL-3.0",
    "gnu general public license v3": "GPL-3.0",
    "agpl-3.0": "AGPL-3.0",
    "agpl-3.0-only": "AGPL-3.0",
    "agpl-3.0-or-later": "AGPL-3.0",
    "agplv3": "AGPL-3.0",
    "gnu affero general public license v3.0": "AGPL-3.0",
    "gnu affero general public license v3 (agplv3)": "AGPL-3.0",
    "gnu affero general public license v3": "AGPL-3.0",
    "lgpl-2.1": "LGPL-2.1",
    "lgpl-2.1-only": "LGPL-2.1",
    "lgpl-2.1-or-later": "LGPL-2.1",
    "lgplv2.1": "LGPL-2.1",
    "gnu lesser general public license v2 (lgplv2)": "LGPL-2.1",
    "gnu lesser general public license v2": "LGPL-2.1",
    "lgpl-3.0": "LGPL-3.0",
    "lgpl-3.0-only": "LGPL-3.0",
    "lgpl-3.0-or-later": "LGPL-3.0",
    "lgplv3": "LGPL-3.0",
    "gnu lesser general public license v3 (lgplv3)": "LGPL-3.0",
    "gnu lesser general public license v3": "LGPL-3.0",
    "mpl-2.0": "MPL-2.0",
    "mozilla public license 2.0": "MPL-2.0",
    "mozilla public license 2.0 (mpl 2.0)": "MPL-2.0",
    "python software foundation license": "PSF-2.0",
    "psf-2.0": "PSF-2.0",
    "sustainable use license": "SUL-1.0",
    "sul-1.0": "SUL-1.0",
    "sul": "SUL-1.0",
    "business source license": "BUSL-1.1",
    "business source license 1.1": "BUSL-1.1",
    "bsl-1.1": "BUSL-1.1",
    "bsl": "BUSL-1.1",
    "busl-1.1": "BUSL-1.1",
    "sspl-1.0": "SSPL-1.0",
    "server side public license": "SSPL-1.0",
    "server side public license, v 1": "SSPL-1.0",
    "commons clause": "Commons-Clause",
    "elastic-2.0": "Elastic-2.0",
    "elastic license 2.0": "Elastic-2.0",
    "elv2": "Elastic-2.0",
    # --- Weak/strong copyleft beyond the GPL family ---
    "epl-1.0": "EPL-1.0",
    "eclipse public license 1.0": "EPL-1.0",
    "eclipse public license - v 1.0": "EPL-1.0",
    "eclipse public license v1.0": "EPL-1.0",
    "epl-2.0": "EPL-2.0",
    "eclipse public license 2.0": "EPL-2.0",
    "eclipse public license - v 2.0": "EPL-2.0",
    "eclipse public license v2.0": "EPL-2.0",
    "eclipse public license 2.0 (epl-2.0)": "EPL-2.0",
    "cddl": "CDDL-1.0",
    "cddl-1.0": "CDDL-1.0",
    "cddl-1.1": "CDDL-1.0",
    "common development and distribution license": "CDDL-1.0",
    "common development and distribution license 1.0 (cddl-1.0)": "CDDL-1.0",
    "eupl-1.2": "EUPL-1.2",
    "european union public licence 1.2": "EUPL-1.2",
    "european union public licence 1.2 (eupl 1.2)": "EUPL-1.2",
    "ms-rl": "MS-RL",
    "microsoft reciprocal license": "MS-RL",
    "osl-3.0": "OSL-3.0",
    "open software license 3.0": "OSL-3.0",
    "open software license 3.0 (osl-3.0)": "OSL-3.0",
    "lgpl-2.0": "LGPL-2.0",
    "lgpl-2.0-only": "LGPL-2.0",
    "lgpl-2.0-or-later": "LGPL-2.0",
    "gnu library general public license v2.0": "LGPL-2.0",
    "mpl-1.1": "MPL-1.1",
    "mozilla public license 1.1": "MPL-1.1",
    "mozilla public license 1.1 (mpl 1.1)": "MPL-1.1",
    "cc-by-sa-4.0": "CC-BY-SA-4.0",
    "cc by-sa 4.0": "CC-BY-SA-4.0",
    "creative commons attribution-sharealike 4.0": "CC-BY-SA-4.0",
    "creative commons attribution share alike 4.0": "CC-BY-SA-4.0",
    # --- Additional permissive ---
    "zlib": "Zlib",
    "zlib license": "Zlib",
    "zlib/libpng license": "Zlib",
    "python-2.0": "Python-2.0",
    "python license": "Python-2.0",
    "artistic-2.0": "Artistic-2.0",
    "artistic license 2.0": "Artistic-2.0",
    "artistic license": "Artistic-2.0",
    "ms-pl": "MS-PL",
    "microsoft public license": "MS-PL",
    "blueoak-1.0.0": "BlueOak-1.0.0",
    "blue oak model license 1.0.0": "BlueOak-1.0.0",
    "blue oak model license": "BlueOak-1.0.0",
    "wtfpl": "WTFPL",
    "ofl-1.1": "OFL-1.1",
    "sil open font license 1.1": "OFL-1.1",
    "sil open font license 1.1 (ofl-1.1)": "OFL-1.1",
    "open font license": "OFL-1.1",
    "cc-by-4.0": "CC-BY-4.0",
    "cc by 4.0": "CC-BY-4.0",
    "creative commons attribution 4.0": "CC-BY-4.0",
    "creative commons attribution 4.0 international": "CC-BY-4.0",
    # X11's terms are the MIT license plus a no-endorsement sentence; in
    # package metadata "X11" is used interchangeably with MIT.
    "x11": "MIT",
    "x11 license": "MIT",
    # Boost Software License — the exact SPDX id "BSL-1.0" is Boost (safe),
    # while the bare "bsl" abbreviation stays mapped to Business Source
    # (the riskier reading; misreading Boost as BUSL-1.1 over-flags, whereas
    # misreading Business Source as Boost silently passes a commercial
    # restriction).
    "bsl-1.0": "BSL-1.0",
    "boost software license": "BSL-1.0",
    "boost software license 1.0": "BSL-1.0",
    "boost software license 1.0 (bsl-1.0)": "BSL-1.0",
    "apache-1.1": "Apache-1.1",
    "apache software license 1.1": "Apache-1.1",
    "apache license 1.1": "Apache-1.1",
    # --- Restrictive / non-free ---
    "cc-by-nc-4.0": "CC-BY-NC-4.0",
    "cc by-nc 4.0": "CC-BY-NC-4.0",
    "cc-by-nc": "CC-BY-NC-4.0",
    "creative commons attribution-noncommercial 4.0": "CC-BY-NC-4.0",
    "creative commons attribution non commercial 4.0": "CC-BY-NC-4.0",
    "polyform-noncommercial-1.0.0": "PolyForm-Noncommercial-1.0.0",
    "polyform noncommercial license 1.0.0": "PolyForm-Noncommercial-1.0.0",
    "polyform noncommercial": "PolyForm-Noncommercial-1.0.0",
    "json": "JSON",
    "json license": "JSON",
    "the json license": "JSON",
    # --- Seen in real registries, not covered by SPDX ids or names ---
    "gpl": "GPL-2.0",
    "gpl-1.0-or-later": "GPL-2.0",
    "gplv2 with linking exception": "GPL-2.0-with-classpath-exception",
    "lgpl": "LGPL-2.1",
    "lgplv2": "LGPL-2.1",
    "gnu lesser general public license": "LGPL-2.1",
    "gnu library or lesser general public license (lgpl)": "LGPL-2.1",
    "mpl": "MPL-2.0",
    "sspl": "SSPL-1.0",
    "server side public license (sspl)": "SSPL-1.0",
    "apache": "Apache-2.0",
    "apache software license - version 2.0": "Apache-2.0",
    "asf 2.0": "Apache-2.0",
    "bouncy castle licence": "MIT",
    "eclipse distribution license v. 1.0": "BSD-3-Clause",
    "edl 1.0": "BSD-3-Clause",
    "bsd-3-clause license": "BSD-3-Clause",
    "revised bsd license": "BSD-3-Clause",
    "modified bsd license": "BSD-3-Clause",
    "freebsd license": "BSD-2-Clause",
    "eupl": "EUPL-1.2",
    "ruby": "Ruby",
    "psf": "PSF-2.0",
    "expat": "MIT",
    "lgpl-2": "LGPL-2.0",
    "gpl-1": "GPL-2.0",
    "openfont-1.1": "OFL-1.1",
    "unicode/icu license": "ICU",
    "the w3c software license": "W3C",
    "eclipse public license (epl) 2.0": "EPL-2.0",
    # CDDL and GPL-with-Classpath-exception as an either/or choice: the
    # standard GlassFish/Jakarta EE dual licence, spelled several ways.
    "cddl + gplv2 with classpath exception": "CDDL-1.0 OR GPL-2.0-with-classpath-exception",
    "cddl/gplv2+ce": "CDDL-1.0 OR GPL-2.0-with-classpath-exception",
    "dual license consisting of the cddl v1.1 and gpl v2": "CDDL-1.0 OR GPL-2.0-with-classpath-exception",
    "gpl2 w/ cpe": "GPL-2.0-with-classpath-exception",
    # --- Source-available licences with no SPDX id ---
    "licenseref-n8n-sustainable-use": "SUL-1.0",
    "rsalv2": "RSALv2",
    "redis source available license 2.0": "RSALv2",
    "redis source available license v2": "RSALv2",
    "elastic license": "Elastic-1.0",
    "elastic license 1.0": "Elastic-1.0",
    "cockroachdb software license": "CockroachDB-Software-License",
    "functional source license": "FSL-1.1-ALv2",
    "fsl-1.1-apache-2.0": "FSL-1.1-ALv2",
    "fsl-1.0-apache-2.0": "FSL-1.0-ALv2",
    "fsl-1.0-alv2": "FSL-1.0-ALv2",
}

# Every canonical id must also resolve to itself, so that
# normalize(normalize(x)) == normalize(x).
_ALIASES.update({v.lower(): v for v in set(_ALIASES.values()) if " OR " not in v})


# Distinct from NO_LICENSE_FOUND: something WAS declared, normalize()
# just doesn't recognize it. Deliberately NOT the bare string "unknown" —
# that string is also one of the tokens tools use to mean "no license
# found" (see _NO_LICENSE_TOKENS below), and reusing it here would make
# normalize(normalize(x)) unstable for any x that resolves to this
# bucket (it would get promoted to NO_LICENSE_FOUND on a second pass).
UNRECOGNIZED_LICENSE = "UNRECOGNIZED-LICENSE"
NO_LICENSE_FOUND = "NO-LICENSE-FOUND"

# Tokens the underlying tools themselves use to mean "no license was found"
# (not a real license name) — license-checker omits the field entirely
# (raw=None), but pip-licenses/go-licenses/license_finder emit one of these
# literal strings instead. Checked case-insensitively via _clean, before the
# alias table, so they never get a chance to fall through to plain "unknown".
_NO_LICENSE_TOKENS = {"unknown", "none", "unlicensed", "not specified", "n/a", "no-license-found"}

# "or later" is a version suffix, not an SPDX OR. PyPI's classifier form
# repeats the short name afterwards: "GNU GPL v2 or later (GPLv2+)".
_OR_LATER_RE = re.compile(r"\s+or\s+(?:any\s+)?(?:later|newer)(?:\s+versions?)?(?:\s*\([^()]*\))?")

# SPDX exceptions that only LOOSEN the base license (grant extra permission,
# typically around linking) — for these, the base license's obligations are
# the ones that matter and the exception can be dropped. Kept as an explicit
# allowlist because the WITH grammar is also used for RESTRICTIVE riders
# (Commons Clause), where dropping the rider silently converts a
# sale-restricted license into a permissive one. Lowercase, as compared
# post-_clean().
_LOOSENING_EXCEPTIONS = {
    "autoconf-exception-2.0",
    "autoconf-exception-3.0",
    "autoconf-exception-generic",
    "bison-exception-2.2",
    "bootloader-exception",
    "classpath-exception-2.0",
    "classpath exception",
    "classpath exception 2.0",
    "cygwin-exception-2.0",
    "font-exception-2.0",
    "gcc-exception-2.0",
    "gcc-exception-3.1",
    "gpl-3.0-linking-exception",
    "gpl-3.0-linking-source-exception",
    "lgpl-3.0-linking-exception",
    "libtool-exception",
    "linking exception",
    "linux-syscall-note",
    "llvm-exception",
    "mif-exception",
    "ocaml-lgpl-linking-exception",
    "openjdk-assembly-exception-1.0",
    "openvpn-openssl-exception",
    "qt-gpl-exception-1.0",
    "qt-lgpl-exception-1.1",
    "u-boot-exception-2.0",
    "universal-foss-exception-1.0",
    "universal foss exception, v1.0",
    "wxwindows-exception-3.1",
}


# The subset that lifts the "your program must be GPL too" consequence of
# linking. Dropping these would turn every GPL-with-Classpath jar into a false
# critical, so they map to SPDX's combined ids, which have their own rule.
_CLASSPATH = "classpath-exception"
_GCC = "GCC-exception"
_LINKING_EXCEPTIONS = {
    "classpath-exception-2.0": _CLASSPATH,
    "classpath exception": _CLASSPATH,
    "classpath exception 2.0": _CLASSPATH,
    "gnu classpath exception": _CLASSPATH,
    "linking exception": _CLASSPATH,
    "openjdk-assembly-exception-1.0": _CLASSPATH,
    "gcc-exception-2.0": _GCC,
    "gcc-exception-3.1": _GCC,
    "gpl-3.0-linking-exception": _GCC,
    "gpl-3.0-linking-source-exception": _GCC,
}


def _load_spdx() -> list[list[str]]:
    lines = (Path(__file__).parent / "spdx_licenses.tsv").read_text(encoding="utf-8").splitlines()
    return [line.split("\t") for line in lines if not line.startswith("#")]


_SPDX = {row[0]: row[1] for row in _load_spdx()}
SPDX_IDS = frozenset(_SPDX)
# CycloneDX 1.5 validates `license.id` against the SPDX list of its day.
CYCLONEDX_IDS = frozenset(row[0] for row in _load_spdx() if len(row) == 2)
_SPDX_BY_LOWER = {spdx_id.lower(): spdx_id for spdx_id in _SPDX}

# Words that carry no information when telling licences apart. Dropping them
# makes "The Apache Software License, Version 2.0", "Apache License 2.0" and
# "apache-2.0" the same key without listing every spelling by hand.
_NOISE = {"the", "license", "licence", "licenses", "version", "v", "software", "public", "gnu"}
_FAMILIES = [
    (re.compile(r"(?:lesser|library) general public licen[sc]e"), "lgpl"),
    (re.compile(r"affero general public licen[sc]e"), "agpl"),
    (re.compile(r"general public licen[sc]e"), "gpl"),
    (re.compile(r"gpl[- ]?v?\.?(?=\d)"), "gpl "),
]


def _squash(text: str) -> str:
    """ "" when the text has letters the comparison would drop: "MIT(non-commercial)"
    in Chinese is not MIT."""
    text = text.lower()
    if any(ord(char) > 127 and char.isalnum() for char in text):
        return ""
    for pattern, short in _FAMILIES:
        text = pattern.sub(short, text)
    words: list[str] = []
    for word in re.findall(r"[a-z]+|\d+(?:\.\d+)*", text):
        word = re.sub(r"(\.0)+$", "", word)
        if word not in _NOISE and word not in words:
            words.append(word)
    return " ".join(words)


def _build_squashed() -> dict[str, str]:
    table: dict[str, str] = {}
    ambiguous = set()
    entries = [(raw, target) for raw, target in _ALIASES.items()]
    entries += [(name, _ALIASES.get(i.lower(), i)) for i, name in _SPDX.items()]
    for raw, target in entries:
        key = _squash(raw)
        if table.setdefault(key, target) != target:
            ambiguous.add(key)
    # A key two different licences share identifies neither. Hand-written
    # aliases still win because they are looked up verbatim first.
    return {k: v for k, v in table.items() if k and k not in ambiguous}


_SQUASHED = _build_squashed()

# Licence URLs, as found in NuGet nuspecs and Maven POMs.
_URL_RE = re.compile(r"^https?://(?:www\.)?(\S+?)/?$")
_URL_PATTERNS = [
    (re.compile(r"(?:opensource|spdx)\.org/licenses?/(?:license/)?([\w.+-]+?)(?:-license)?(?:\.(?:php|html|txt))?$"), None),
    (re.compile(r"licenses\.nuget\.org/([\w.+-]+)$"), None),
    (re.compile(r"apache\.org/licenses/license-2\.0"), "Apache-2.0"),
    (re.compile(r"gnu\.org/licenses/(?:old-licenses/)?((?:l|a)?gpl-[\d.]+)"), None),
    (re.compile(r"(?:mozilla\.org/)(?:en-us/)?mpl/2\.0"), "MPL-2.0"),
    (re.compile(r"eclipse\.org/legal/epl-v?-?1"), "EPL-1.0"),
    (re.compile(r"eclipse\.org/(?:legal/epl-v?-?2|org/documents/epl-2)"), "EPL-2.0"),
    (re.compile(r"creativecommons\.org/publicdomain/zero/1\.0"), "CC0-1.0"),
    (re.compile(r"go\.microsoft\.com/fwlink/\?linkid=329770"), "LicenseRef-Microsoft-DotNet-Library"),
]  # fmt: skip


def _lookup(text: str) -> str | None:
    """Resolve one licence name (no operators) to a canonical id."""
    # The rules treat "-only" and "-or-later" alike, so both share one id.
    unsuffixed = re.sub(r"(-or-later|-only|\+)$", "", text).strip()
    for table, key in (
        (_ALIASES, text),
        (_ALIASES, unsuffixed),
        (_SPDX_BY_LOWER, text),
        (_SPDX_BY_LOWER, unsuffixed),
        (_SQUASHED, _squash(unsuffixed)),
    ):
        if hit := table.get(key):
            return hit
    if url := _URL_RE.match(text):
        for pattern, target in _URL_PATTERNS:
            if m := pattern.search(url.group(1)):
                return target or _lookup(m.group(1))
    return None


def _clean(text: str) -> str:
    text = re.sub(r"\s+", " ", text.strip().lower())
    text = re.sub(r"\s*\(https?://[^)]*\)", "", text)  # "MIT (http://...)"
    text = re.sub(r"[.,;\s]+$", "", text)
    return _OR_LATER_RE.sub("", text)


def _split_top_level(text: str, sep: str) -> list[str]:
    """Split on `sep`, ignoring occurrences inside parentheses."""
    parts, depth, start, i = [], 0, 0, 0
    while i < len(text):
        if text[i] == "(":
            depth += 1
        elif text[i] == ")":
            depth = max(0, depth - 1)
        elif depth == 0 and text.startswith(sep, i):
            parts.append(text[start:i])
            i += len(sep)
            start = i
            continue
        i += 1
    parts.append(text[start:])
    return [p.strip() for p in parts if p.strip()]


def _unwrap(text: str) -> str:
    """Drop parentheses that enclose the whole expression."""
    while text.startswith("(") and text.endswith(")"):
        depth = 0
        for i, char in enumerate(text):  # noqa: B007 - i is read after the loop
            depth += (char == "(") - (char == ")")
            if depth == 0:
                break
        if i != len(text) - 1:
            break
        text = text[1:-1].strip()
    return text


# Distro packages can declare long ANDs of ORs, and the number of ways to
# satisfy one multiplies. Past this the expression goes to manual review.
_MAX_BRANCHES = 128
_MAX_DEPTH = 20

# (separator, is_choice), loosest-binding first. AND binds tighter than OR in
# SPDX. "; " is how pip-style tools join trove classifiers and overwhelmingly
# means a choice.
_OPERATORS = ((";", True), (" or ", True), (" and ", False))
# Separators that also occur inside licence names, so a split only counts when
# every part resolves. "/" is Cargo's pre-SPDX "or"; "," is ambiguous and read
# as the stricter "all apply".
_WEAK_OPERATORS = (("/", True), (",", False))

_Branches = list[tuple[str, ...]]  # any branch may be elected; all its ids apply
_UNRECOGNIZED: _Branches = [(UNRECOGNIZED_LICENSE,)]


def _parse(text: str, depth: int = 0) -> _Branches:
    text = _unwrap(text.strip())
    if text in _NO_LICENSE_TOKENS:
        return [(NO_LICENSE_FOUND,)]
    if text == UNRECOGNIZED_LICENSE.lower() or depth > _MAX_DEPTH:
        return _UNRECOGNIZED
    known = _lookup(text)
    if known:
        return [tuple(branch.split(" AND ")) for branch in known.split(" OR ")]
    if text.startswith(("http://", "https://")):
        # opensource.org/licenses/<id> and spdx.org/licenses/<id>[.html]
        match = re.fullmatch(
            r"https?://(?:www\.)?(?:opensource|spdx)\.org/licenses?/([\w.-]+)", text
        )
        return _parse(match[1].removesuffix(".html"), depth + 1) if match else _UNRECOGNIZED

    for sep, is_choice in _OPERATORS:
        parts = _split_top_level(text, sep)
        if len(parts) > 1:
            return _combine([_parse(part, depth + 1) for part in parts], is_choice)

    base_text, has_with, exception = text.partition(" with ")
    if has_with:
        # Most SPDX exceptions only loosen the base licence, but the same
        # grammar carries riders that ADD restrictions ("Apache-2.0 WITH
        # Commons-Clause"). Only allowlisted exceptions drop to the base.
        exception = exception.strip().removeprefix("the ")
        base = _parse(base_text, depth + 1)
        if exception in _LINKING_EXCEPTIONS and base in ([("GPL-2.0",)], [("GPL-3.0",)]):
            return [(f"{base[0][0]}-with-{_LINKING_EXCEPTIONS[exception]}",)]
        if exception in _LOOSENING_EXCEPTIONS:
            return base
        rider = _ALIASES.get(exception)
        if rider and " " not in rider:
            if base == _UNRECOGNIZED:
                return [(rider,)]
            return [branch + (rider,) for branch in base]
        return _UNRECOGNIZED

    for sep, is_choice in _WEAK_OPERATORS:
        parts = _split_top_level(text, sep)
        if len(parts) > 1:
            parsed = [_parse(part, depth + 1) for part in parts]
            if not any(UNRECOGNIZED_LICENSE in b for branches in parsed for b in branches):
                return _combine(parsed, is_choice)
    return _UNRECOGNIZED


def _combine(parsed: list[_Branches], is_choice: bool) -> _Branches:
    if is_choice:
        return _minimal([branch for branches in parsed for branch in branches])
    combined: _Branches = [()]
    for branches in parsed:
        combined = _minimal([a + b for a in combined for b in branches])
        if len(combined) > _MAX_BRANCHES:
            return _UNRECOGNIZED
    return combined


def _minimal(branches: _Branches) -> _Branches:
    """Deduplicate ids and drop branches that only add to another branch."""
    unique = list(dict.fromkeys(tuple(dict.fromkeys(b)) for b in branches))
    if len(unique) > _MAX_BRANCHES * 8:
        return unique
    sets = [set(b) for b in unique]
    return [b for b, s in zip(unique, sets, strict=True) if not any(o < s for o in sets)]


@lru_cache(maxsize=4096)
def normalize(raw: str | None) -> str:
    """Canonical licence expression for whatever a tool or registry reported.

    The result is in disjunctive normal form, "A AND B OR A AND C": evaluate()
    splits it on " OR " and then " AND ", which is only correct because no
    parentheses survive.
    """
    if not raw or not raw.strip():
        return NO_LICENSE_FOUND
    cleaned = _clean(raw)
    branches = _parse(cleaned)
    ids = {i for branch in branches for i in branch}

    if UNRECOGNIZED_LICENSE in ids:
        # Free-text dual licensing, e.g. PyMuPDF's "Dual Licensed - GNU AFFERO
        # GPL 3.0 or Artifex Commercial License": the commercial half never
        # resolves, and missing the AGPL half would be a false negative. Only
        # when that is all there is: "MIT OR AGPL-3.0 OR X" still offers MIT.
        if ("affero" in cleaned or "agpl" in cleaned) and ids <= {
            UNRECOGNIZED_LICENSE, "AGPL-3.0"
        }:  # fmt: skip
            return "AGPL-3.0"
        if len(ids) == 1:
            return UNRECOGNIZED_LICENSE
    # "UNKNOWN; MIT License": one classifier said nothing, the other did.
    known = [tuple(i for i in b if i != NO_LICENSE_FOUND) for b in branches]
    known = _minimal([b for b in known if b])
    if not known:
        return NO_LICENSE_FOUND
    return " OR ".join(" AND ".join(branch) for branch in known)
