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
import unicodedata

# fmt: off
_HASHES = {
    "1722b60ce851534beccd": "MIT",
    "08338f9230498b70eeb7": "MIT",
    "4bf4ddf2114847231767": "ISC",
    "355a29d1fc11e461afef": "ISC",
    "66ca649f670cf3e65d4f": "BSD-2-Clause",
    "44d9eb0c3cbcee826ec7": "BSD-2-Clause",
    "8e4a5ebdd6c66e680cc1": "BSD-3-Clause",
    "5baf09d0fc64e7d8d0b6": "BSD-3-Clause",
    "385a6ae53ac95a51173f": "Apache-2.0",
    "a929c5d48a0b1cc2745b": "Apache-2.0",
    "7642266e168362e453bb": "Apache-2.0",
    "6cedfb6825c68eb045c8": "Apache-2.0",
    "d827a378848432dd4a9f": "Apache-2.0",
    "5b5f25dea1d036788118": "MPL-2.0",
    "e0f24da2fc406f72b390": "GPL-2.0",
    "ab5e37b74389fd83f136": "GPL-2.0",
    "ecef24306d8ffcf409e2": "GPL-2.0",
    "49369a1f8ee843fbfdae": "GPL-2.0",
    "984d18e0c45ebb6bc7df": "GPL-2.0",
    "574e2ea72f35a02912c4": "GPL-2.0",
    "b38fb433ccb426ab7f6c": "GPL-2.0",
    "17bfa5bed4a5eefeab7c": "GPL-2.0",
    "56dc74cf67e395c78dec": "GPL-3.0",
    "79bab4c2690870bcb443": "GPL-3.0",
    "249c5d220944bc7be166": "GPL-3.0",
    "6009eeefa8b69e81376b": "GPL-3.0",
    "c7be29f71ada49c4eccf": "GPL-3.0",
    "8c5202a234256794e8ee": "GPL-3.0",
    "dca64c531feecbf876e0": "GPL-3.0",
    "1ad45b3269b1bb783cc8": "GPL-3.0",
    "134b78f4a3da9b52e91a": "AGPL-3.0",
    "6e232aca59e0dc0e52da": "AGPL-3.0",
    "87c840088abb4036ff5c": "AGPL-3.0",
    "f34f566e63c2e3f6fb90": "AGPL-3.0",
    "72934064b507eb87ea51": "AGPL-3.0",
    "430350c12a670e27407f": "AGPL-3.0",
    "268f7f55ce63421ce001": "AGPL-3.0",
    "37fdeb596de92ad5e828": "AGPL-3.0",
    "198229a57738851056af": "LGPL-2.1",
    "52bab667e12466d46265": "LGPL-2.1",
    "444d370e93a70e3bdd4f": "LGPL-2.1",
    "3af3c42d6b13d0ed4b33": "LGPL-2.1",
    "98d69967ff820731fbca": "LGPL-2.1",
    "fa59534ca30fd43b74cd": "LGPL-2.1",
    "49b51a387a433d2dcbac": "LGPL-2.1",
    "19ae2bf0abca9df61eae": "LGPL-2.1",
    "d6fed0557d145c45be2f": "LGPL-3.0",
    "5d1d73a9ee70ad179b0a": "LGPL-3.0",
    "64d2b8310c0086b56beb": "LGPL-3.0",
    "67e1cc4bcf23d3eb53fb": "LGPL-3.0",
    "0f14e3574c66c9fb545b": "LGPL-3.0",
    "9e1a70c6505f863edcc7": "LGPL-3.0",
    "e68e697434250a0fa4ba": "PolyForm-Noncommercial-1.0.0",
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
_COPYRIGHT_RE = re.compile(r"\W*(portions )?(copyright\b|\(c\)|©|all rights reserved\b)", re.I)
_INTRO_RE = re.compile(
    r"(this software|\w+) is (released|licensed|distributed) under the (mit|isc|bsd) license"
)
# Words that have no place in "Copyright (c) 2020 Somebody", nor in a name.
_OPERATIVE = set(
    "not no non only must may shall should can cannot except unless without permission permitted "
    "granted prohibited forbidden restricted allowed require requires required nonprofit use used "
    "uses using user users sell sold selling license licensed if for pay pays paid fee fees royalty "
    "royalties evaluation personal educational internal private purchase contact".split()
)
_OPERATIVE_RE = re.compile(r"commer|kommerz|comerc|proib|prohib|interdit|verbot")
# Lines of the licences themselves that happen to start with "copyright".
_BODY_WORDS = set(
    "notice notices law line list holder holders owner disclaimer conditions following".split()
)
_SMALL_WORDS = set(
    "copyright c by and the of contributors contributor authors author others other all rights "
    "reserved present et al de da di du la le van von der den inc ltd llc gmbh co corp foundation "
    "project team portions its a see".split()
)
# In a heading these limit what follows; in an institute's name they do not.
_EDITION_WORDS = set("academic research trial demo beta edition version student free".split())
_SENTENCE_RE = re.compile(
    r"(?<!\b[A-Z])(?<!\bInc)(?<!\bLtd)(?<!\bCorp)(?<!\bCo)(?<!\bJr)\.\s+(?=\w)"
)
_MARKER_RE = re.compile(r"^\s*(\(?[a-z0-9]{1,2}[.)]|[-*•])\s+")
_LICENCE_SITES_RE = re.compile(
    r"<?https?://(www\.)?(gnu|fsf|apache|mozilla|opensource|spdx|polyformproject)\.org\b[^\s>)]*>?"
)
# (before, a name, after): names inside the warranty disclaimers, the FSF's addresses.
_HOLDERS = tuple(
    re.compile(rf"\b({before}) ((?:\w+ ){{1,15}}?)({after})\b")
    for before, after in (
        ("neither the names? of", "nor the names of"),
        ("names? of", "may not be used to endorse"),
        ("provided by", "as is and any"),
        ("in no event shall", "be liable"),
        ("as is and", "disclaims? all"),
        ("51 franklin|59 temple", "usa"),
    )
)
# Harmless rewordings of the BSD licences -> the usual words.
_REWORDINGS = (
    ("neither the names of", "neither the name of"),
    ("nor the names of its contributors", "nor the names of contributors"),
    ("nor the names of project contributors", "nor the names of contributors"),
    ("nor the names of other contributors", "nor the names of contributors"),
    ("redistribution and use of this software in source", "redistribution and use in source"),
    ("this is provided by", "this software is provided by"),
    ("out of the use of this even if", "out of the use of this software even if"),
    ("disclaim all", "disclaims all"),
)


def _words(text: str) -> list[str]:
    """Every letter and digit of every script: what is dropped here could be a
    condition nobody gets to see."""
    return re.findall(r"[^\W_]+", re.sub(r"(?<=\w)[-'’](?=\w)", "", text))


def _plain(line: str) -> str:
    return " ".join(_words(line))


def _is_name(words: list[str]) -> bool:
    """Could be who holds the copyright, not what they demand. Only Latin
    letters: conditions in other scripts cannot be told from names."""
    return (
        len(words) <= 40
        and not _OPERATIVE & {w.lower() for w in words}
        and not any(_OPERATIVE_RE.search(w.lower()) for w in words)
        and all(c.isascii() or "LATIN" in unicodedata.name(c, "") for w in words for c in w)
    )


def _is_notice(line: str) -> bool:
    """Copyright, years and names. One unknown lower-case word is let through
    (a nickname); more than that is a sentence."""
    if re.search(r"^\W*[\w.-]+ contributors listed at <?https://\S+( contributors)?$", line):
        return True
    line = re.sub(r"\S+@\S+|https?://\S+|\b[a-z0-9-]+(\.[a-z0-9-]+)+\b", " ", line)
    line = re.sub(r"\ball rights reserved\b", " ", line, flags=re.I)
    words = _words(line)
    return (
        _is_name(words)
        and not _BODY_WORDS & {w.lower() for w in words}
        and all(_COPYRIGHT_RE.match(s) for s in _SENTENCE_RE.split(line)[1:])
        and sum(w[0].islower() and w not in _SMALL_WORDS for w in words) <= 1
    )


def fingerprint(text: str) -> str:
    kept: list[str] = []
    # The placeholder in Apache's appendix, which others fill in.
    text = re.sub(r"[\[{]name of copyright owner[\]}]", "Somebody", text, flags=re.I)
    for raw_line in text.splitlines():
        line = re.sub(r"[#*_>`]", " ", _LICENCE_SITES_RE.sub(" ", raw_line)).strip()
        lower = line.lower()
        before, _, after = lower.partition("copyright")
        plain = _plain(lower.replace("-", " "))
        if plain in _TITLES or _INTRO_RE.fullmatch(plain):
            continue
        if (_COPYRIGHT_RE.match(line) or " contributors listed at " in line) and _is_notice(line):
            continue
        if (
            after
            and _plain(before.replace("-", " ")) in _TITLES
            and _is_notice(line[len(before) :])
        ):
            continue
        # A heading: the project's name, on the first line.
        words = _words(line)
        if (
            not kept
            and not _EDITION_WORDS & set(plain.split())
            and 0 < len(words) <= 5
            and _is_name(words)
            and all(w[0].isupper() for w in words)
        ):
            kept.append("")
            continue
        if words:
            kept.append(_plain(_MARKER_RE.sub("", lower)))
    flat = " ".join(" ".join(kept).split())
    for pattern in _HOLDERS:
        flat = pattern.sub(lambda m: f"{m[1]} X {m[3]}" if _is_name(m[2].split()) else m[0], flat)
    for variant, usual in _REWORDINGS:
        flat = flat.replace(variant, usual)
    return hashlib.sha256(flat.encode()).hexdigest()[:20]


def identify_license_text(text: str) -> str | None:
    return _HASHES.get(fingerprint(text))
