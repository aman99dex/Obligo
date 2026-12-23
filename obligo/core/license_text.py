"""
Recognise the full text of the most common licences.

For packages whose metadata only says "see LICENSE.txt". Deliberately strict:
a file that contains a licence plus something else (a dual licence, extra
conditions, a list of third-party notices) must come out as None, because its
first paragraph alone would be the wrong answer. The word counts do that.
"""

import re

# id, phrases that must all occur, phrases that must not, most words allowed.
# Unmodified texts have 169 (MIT), 189/220 (BSD), 116 (ISC), 1581 (Apache) words.
_SHORT = (
    (
        "MIT",
        (
            "permission is hereby granted, free of charge, to any person obtaining a copy",
            "the above copyright notice and this permission notice shall be included",
        ),
        ("except as contained in this notice",),  # X11, MIT with extra terms
        200,
    ),
    (
        "BSD-3-Clause",
        ("redistributions of source code must retain", "may be used to endorse or promote"),
        ("all advertising materials",),
        250,
    ),
    (
        "BSD-2-Clause",
        ("redistributions of source code must retain", "redistributions in binary form must"),
        ("endorse or promote", "all advertising materials", "3."),
        215,
    ),
    (
        "ISC",
        (
            "permission to use, copy, modify, and/or distribute this software for any purpose",
            "provided that the above copyright notice",  # 0BSD lacks this
        ),
        (),
        140,
    ),
)

# Long texts are recognised by their title, which must come first.
_LONG = (
    ("Apache-2.0", "apache license version 2.0, january 2004", 1750),
    ("MPL-2.0", "mozilla public license version 2.0", 2600),
    ("AGPL-3.0", "gnu affero general public license version 3", 5800),
    ("LGPL-3.0", "gnu lesser general public license version 3", 7100),
    ("LGPL-2.1", "gnu lesser general public license version 2.1", 4600),
    ("GPL-3.0", "gnu general public license version 3", 5900),
    ("GPL-2.0", "gnu general public license version 2", 3100),
    ("PolyForm-Noncommercial-1.0.0", "polyform noncommercial license 1.0.0", 750),
)


def identify_license_text(text: str) -> str | None:
    words = re.sub(r"[#*_>`]", " ", text).lower().split()
    flat = " ".join(words)
    for license_id, title, most_words in _LONG:
        if flat.startswith(title):
            return license_id if len(words) <= most_words else None
    for license_id, required, forbidden, most_words in _SHORT:
        if (
            len(words) <= most_words
            and all(phrase in flat for phrase in required)
            and not any(phrase in flat for phrase in forbidden)
        ):
            return license_id
    return None
