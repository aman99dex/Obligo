"""
Normalizes raw license strings reported by license-checker, pip-licenses, and
syft into canonical ids matching those used in the license_db rules. Never
raises and never returns None — unmappable input becomes "unknown" so
downstream code can always safely compare license_id strings.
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
    "agpl-3.0": "AGPL-3.0",
    "agpl-3.0-only": "AGPL-3.0",
    "agpl-3.0-or-later": "AGPL-3.0",
    "agplv3": "AGPL-3.0",
    "gnu affero general public license v3.0": "AGPL-3.0",
    "gnu affero general public license v3 (agplv3)": "AGPL-3.0",
    "lgpl-2.1": "LGPL-2.1",
    "lgpl-2.1-only": "LGPL-2.1",
    "lgpl-2.1-or-later": "LGPL-2.1",
    "lgplv2.1": "LGPL-2.1",
    "gnu lesser general public license v2 (lgplv2)": "LGPL-2.1",
    "lgpl-3.0": "LGPL-3.0",
    "lgpl-3.0-only": "LGPL-3.0",
    "lgpl-3.0-or-later": "LGPL-3.0",
    "lgplv3": "LGPL-3.0",
    "gnu lesser general public license v3 (lgplv3)": "LGPL-3.0",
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
}

# Guarantee normalize(normalize(x)) == normalize(x) for every canonical id:
# every output value must also resolve to itself when normalized again.
_ALIASES.update({v.lower(): v for v in set(_ALIASES.values())})

_UNKNOWN = "unknown"


def _clean(token: str) -> str:
    token = token.strip().lower()
    token = re.sub(r"[.,;]+$", "", token)
    token = re.sub(r"\s+", " ", token)
    return token


def normalize(raw: str | None) -> str:
    if not raw:
        return _UNKNOWN

    raw = raw.strip()
    if not raw:
        return _UNKNOWN

    cleaned = _clean(raw)
    if cleaned in _ALIASES:
        return _ALIASES[cleaned]

    # Multi-license expressions, e.g. "MIT OR Apache-2.0" or pip's
    # "Apache Software License; MIT License" — resolve each side, keep the
    # expression only if all sides normalize cleanly. Split on `cleaned` (not
    # `raw`) since that's what the separator check above matched against —
    # splitting a different string than the one just tested can silently be
    # a no-op and recurse on an unchanged input forever.
    for sep in (" or ", " / ", "; ", " and "):
        if sep in cleaned:
            parts = [p for p in cleaned.split(sep) if p]
            if len(parts) < 2:
                return _UNKNOWN
            resolved = [normalize(p) for p in parts]
            if all(r != _UNKNOWN for r in resolved):
                return " OR ".join(resolved)
            break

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

    return _UNKNOWN
