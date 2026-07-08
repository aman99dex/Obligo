"""
Normalizes raw license strings reported by license-checker, pip-licenses, and
syft into canonical ids matching those used in the license_db rules. Never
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
    "business source license": "BSL-1.1",
    "business source license 1.1": "BSL-1.1",
    "bsl-1.1": "BSL-1.1",
    "bsl": "BSL-1.1",
    "busl-1.1": "BSL-1.1",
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
    # (the riskier reading; misreading Boost as BSL-1.1 over-flags, whereas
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
}

# Guarantee normalize(normalize(x)) == normalize(x) for every canonical id:
# every output value must also resolve to itself when normalized again.
_ALIASES.update({v.lower(): v for v in set(_ALIASES.values())})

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

_TRAILING_OR_LATER_RE = re.compile(r"\s+or later\b.*$")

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
    "wxwindows-exception-3.1",
}


def _clean(token: str) -> str:
    token = token.strip().lower()
    token = re.sub(r"[.,;]+$", "", token)
    token = re.sub(r"\s+", " ", token)
    # Parenthesized SPDX expressions ("(MIT OR Apache-2.0)") are common from
    # Rust-derived/WASM npm packages — unwrap so the OR/AND split below can
    # see the actual expression instead of failing to match anything.
    if token.startswith("(") and token.endswith(")") and token.count("(") == token.count(")"):
        token = token[1:-1].strip()
    return token


def normalize(raw: str | None) -> str:
    if not raw:
        return NO_LICENSE_FOUND

    raw = raw.strip()
    if not raw:
        return NO_LICENSE_FOUND

    cleaned = _clean(raw)
    if cleaned in _NO_LICENSE_TOKENS:
        return NO_LICENSE_FOUND
    if cleaned in _ALIASES:
        return _ALIASES[cleaned]

    # SPDX "or later" phrasing, e.g. PyPI's classifier text "GNU General
    # Public License v2 or later (GPLv2+)" — strip the "or later (...)"
    # suffix and resolve the bare version phrase left behind.
    or_later = _TRAILING_OR_LATER_RE.search(cleaned)
    if or_later:
        resolved = _ALIASES.get(cleaned[: or_later.start()].strip())
        if resolved:
            return resolved

    # FSF "+" shorthand for "or later", e.g. "GPL-2.0+", "LGPLv3+".
    if cleaned.endswith("+"):
        resolved = _ALIASES.get(cleaned[:-1].strip())
        if resolved:
            return resolved

    # Multi-license expressions, e.g. "MIT OR Apache-2.0" or pip's
    # "Apache Software License; MIT License" — resolve each side, keep the
    # expression only if all sides normalize cleanly. Split on `cleaned` (not
    # `raw`) since that's what the separator check above matched against —
    # splitting a different string than the one just tested can silently be
    # a no-op and recurse on an unchanged input forever.
    #
    # " or "/" / "/"; " mean the user may choose one license (SPDX OR; pip's
    # multi-classifier "; " overwhelmingly means dual-licensing in practice);
    # " and " means every license applies (SPDX AND) — the two must stay
    # distinguishable downstream because an OR violation is electable away
    # while an AND violation is not (see evaluate()). Splitting runs BEFORE
    # the WITH handler so "GPL-2.0 WITH Classpath-exception-2.0 OR MIT"
    # resolves per-component instead of the WITH partition swallowing the
    # " OR MIT" alternative.
    for sep, joiner in ((" or ", " OR "), (" / ", " OR "), ("; ", " OR "), (" and ", " AND ")):
        if sep in cleaned:
            parts = [p for p in cleaned.split(sep) if p]
            if len(parts) < 2:
                return UNRECOGNIZED_LICENSE
            resolved = [normalize(p) for p in parts]
            if all(r != UNRECOGNIZED_LICENSE for r in resolved):
                return joiner.join(resolved)
            break

    # SPDX "WITH <exception>" clauses. Most SPDX exceptions only *loosen*
    # the base license (linking exceptions like Classpath/LLVM), so the base
    # license's obligations are what matter — but that is NOT a safe default:
    # Commons Clause is grammatically a WITH rider that ADDS a no-sale
    # restriction ("Apache-2.0 WITH Commons-Clause" is not Apache-2.0).
    # Only exceptions on the known-loosening allowlist drop to the base;
    # a rider that itself resolves to a catalogued restrictive id becomes
    # "<base> AND <rider>" (both apply); anything unrecognized stays
    # UNRECOGNIZED-LICENSE so it surfaces for manual review instead of
    # silently passing as the base license.
    if " with " in cleaned:
        base_text, _, exception = cleaned.partition(" with ")
        exception = exception.strip()
        base = normalize(base_text)
        if exception in _LOOSENING_EXCEPTIONS:
            if base != UNRECOGNIZED_LICENSE:
                return base
        else:
            rider = _ALIASES.get(exception)
            if rider:
                if base not in (UNRECOGNIZED_LICENSE, NO_LICENSE_FOUND):
                    return f"{base} AND {rider}"
                return rider

    # Free-text dual/commercial license descriptions (e.g. PyMuPDF's "Dual
    # Licensed - GNU AFFERO GPL 3.0 or Artifex Commercial License") don't
    # match a clean alias or split cleanly on " or " into two resolvable
    # halves, since the commercial half never normalizes. Missing the AGPL
    # signal here — a real, currently-shipping license string — would be a
    # false negative: the open option is what applies unless someone has
    # actually purchased the commercial alternative, which context.yaml has
    # no way to express per-package. Prefer flagging over silently missing it.
    if "affero" in cleaned or "agpl" in cleaned:
        return "AGPL-3.0"

    return UNRECOGNIZED_LICENSE
