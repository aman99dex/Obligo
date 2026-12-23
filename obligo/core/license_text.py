"""
Recognise the full text of the most common licences, for packages whose
metadata only says "see LICENSE.txt".

Exact, on purpose. One added sentence ("shall be used for Good, not Evil",
"no commercial use") makes another licence out of MIT, so a text counts only if
nothing but titles, copyright lines, holder names, punctuation and layout
differ from the published one. What remains is compared by hash; the table is
printed by scripts/license_text_hashes.py. Anything else is None: unknown.
"""

import hashlib
import re

# fmt: off
_HASHES = {
    "4960d3bce738467656db": "MIT",
    "6b657ffc6b357a6b8bda": "MIT",
    "1722b60ce851534beccd": "MIT",
    "08338f9230498b70eeb7": "MIT",
    "060b38dababef7c9010e": "ISC",
    "8593dc0c861031b2e6d2": "ISC",
    "bbeac6c4d8e56bacc6c9": "ISC",
    "8fe13a30fbc20e406c47": "ISC",
    "9dca05c5a471421cf359": "BSD-2-Clause",
    "a28be192a8cbc6a977b9": "BSD-2-Clause",
    "66ca649f670cf3e65d4f": "BSD-2-Clause",
    "44d9eb0c3cbcee826ec7": "BSD-2-Clause",
    "9a104b3874f5de0d2577": "BSD-3-Clause",
    "6ad11684c4a62283bb24": "BSD-3-Clause",
    "67e3c5617198554ca082": "BSD-3-Clause",
    "e1e8d2a27b30deff46a1": "BSD-3-Clause",
    "385a6ae53ac95a51173f": "Apache-2.0",
    "a929c5d48a0b1cc2745b": "Apache-2.0",
    "7642266e168362e453bb": "Apache-2.0",
    "6cedfb6825c68eb045c8": "Apache-2.0",
    "ccea222d08f6c66866fa": "MPL-2.0",
    "13fe850084f9314ebb70": "GPL-2.0",
    "c5cd8d8312bb6dc7fe0d": "GPL-2.0",
    "bb6c0ae94048b17c3fef": "GPL-2.0",
    "4361c64ec77aefaf3617": "GPL-2.0",
    "4126d7918712510a6037": "GPL-2.0",
    "580761e78fd45131159d": "GPL-2.0",
    "62bc6e3025b3bdc7f7c1": "GPL-2.0",
    "e26e869b4abeb7089bbd": "GPL-2.0",
    "7240efd464809774b279": "GPL-3.0",
    "7cd3fad47acbdb6d9594": "GPL-3.0",
    "1ac1305542187b0867b7": "GPL-3.0",
    "de00d4a417089de03305": "GPL-3.0",
    "4cd4550ef0b1ae606563": "GPL-3.0",
    "1e19568824394ef88566": "GPL-3.0",
    "c7068447fb523288515e": "GPL-3.0",
    "7fb5cf753b7cd65feb6e": "GPL-3.0",
    "3f6c5d1b878350e24c09": "AGPL-3.0",
    "1c62bcc911c21e9279ea": "AGPL-3.0",
    "d411cd8ce0aaef70a127": "AGPL-3.0",
    "ccf1b3170c7a8486c5cd": "AGPL-3.0",
    "bd1f790481c05916eca5": "AGPL-3.0",
    "e200310a0e9b161da863": "AGPL-3.0",
    "cc5d8a456f3a076288da": "AGPL-3.0",
    "855ddd375728c8d5db58": "AGPL-3.0",
    "3489ff81d5e8fd551bf1": "LGPL-2.1",
    "632cbb65e43d51581699": "LGPL-2.1",
    "9a299784ca0ad32814ad": "LGPL-2.1",
    "22ce4ef40235bf29e033": "LGPL-2.1",
    "4a333d1a1634685ae5ba": "LGPL-2.1",
    "cce62f7e44f85ae9fe0c": "LGPL-2.1",
    "f0f29606e9061dd7baf0": "LGPL-2.1",
    "f6bbed5dc02ae8b674f5": "LGPL-2.1",
    "7cb521bf9a89a13e312d": "LGPL-3.0",
    "cd28b3d6ff81397e5eaa": "LGPL-3.0",
    "60db1085e744772ff6f7": "LGPL-3.0",
    "bbd68e022823aec43766": "LGPL-3.0",
    "0f14e3574c66c9fb545b": "LGPL-3.0",
    "9e1a70c6505f863edcc7": "LGPL-3.0",
    "396d038b52528415f9c8": "PolyForm-Noncommercial-1.0.0",
}
# fmt: on

_TITLES = {
    "license", "licence", "mit", "mit license", "mit licence", "the mit license",
    "the mit license mit", "mit license mit", "license mit", "the mit license expat",
    "isc", "isc license", "the isc license", "license isc", "isc license isc",
    "bsd license", "the bsd license", "new bsd license", "simplified bsd license",
    "bsd 2 clause license", "the bsd 2 clause license", "bsd 2 clause simplified license",
    "bsd 2 clause", "bsd 3 clause", "bsd 3 clause license", "the bsd 3 clause license",
    "bsd 3 clause new or revised license", "3 clause bsd license", "2 clause bsd license",
    "license bsd 3 clause", "license bsd 2 clause", "software license agreement bsd license",
}  # fmt: skip
_COPYRIGHT_RE = re.compile(r"\W*(portions )?(copyright\b|\(c\)|©|all rights reserved\b)")
# Words that have no place in "Copyright (c) 2020 Somebody".
_OPERATIVE = set(
    "not no only must may shall can cannot except unless without permission permitted granted "
    "prohibited restricted commercial noncommercial nonprofit use used uses using sell sold "
    "license licensed if for "
    # ... and lines of the licence itself that happen to start with "copyright".
    "notice notices law line list holder holders owner disclaimer conditions following".split()
)
_MARKER_RE = re.compile(r"^\s*(\(?[a-z0-9]{1,2}[.)]|[-*•])\s+")
# Names inside the BSD and MIT warranty disclaimers, and the FSF's two addresses.
_HOLDERS = (
    (re.compile(r"\b(neither the names? of) (?:\w+ ){1,15}?(nor the names of)"), r"\1 X \2"),
    (re.compile(r"\b(names? of) (?:\w+ ){1,15}?(may not be used to endorse)"), r"\1 X \2"),
    (re.compile(r"\b(provided by) (?:\w+ ){1,12}?(as is and any)"), r"\1 X \2"),
    (re.compile(r"\b(?:51 franklin|59 temple) (?:\w+ ){2,9}?usa\b"), "FSF"),
    (re.compile(r"\b(in no event shall) (?:\w+ ){1,12}?(be liable)"), r"\1 X \2"),
)


def _plain(line: str) -> str:
    line = re.sub(r"<?https?://[^\s>)]*>?", " ", line)
    return " ".join(re.findall(r"[a-z0-9]+", re.sub(r"(?<=\w)[-'’](?=\w)", "", line)))


def _is_notice(line: str) -> bool:
    words = _plain(line).split()
    return len(words) <= 40 and not _OPERATIVE & set(words)


def fingerprint(text: str) -> str:
    kept = []
    # The placeholder in Apache's appendix, which others fill in.
    text = re.sub(r"[\[{]name of copyright owner[\]}]", "somebody", text.lower())
    for raw_line in text.splitlines():
        line = re.sub(r"[#*_>`]", " ", raw_line).strip()
        title, _, notice = line.partition("copyright")
        if _plain(line.replace("-", " ")) in _TITLES:
            continue
        if _COPYRIGHT_RE.match(line) and _is_notice(line):
            continue
        if notice and _plain(title.replace("-", " ")) in _TITLES and _is_notice(notice):
            continue
        kept.append(_plain(_MARKER_RE.sub("", line)))
    flat = " ".join(" ".join(kept).split())
    for pattern, replacement in _HOLDERS:
        flat = pattern.sub(replacement, flat)
    return hashlib.sha256(flat.encode()).hexdigest()[:20]


def identify_license_text(text: str) -> str | None:
    return _HASHES.get(fingerprint(text))
