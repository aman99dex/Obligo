#!/usr/bin/env python3
"""
Prints the table in obligo/core/license_text.py: the fingerprint of each
licence text as published by SPDX and by choosealicense.com. Both are needed because
they differ in details (SPDX's MIT has "(including the next paragraph)").

    python scripts/license_text_hashes.py
"""

import re
import urllib.request

from obligo.core.license_text import fingerprint

SPDX = "https://raw.githubusercontent.com/spdx/license-list-data/v3.27.0/text/{}.txt"
CHOOSE = "https://raw.githubusercontent.com/github/choosealicense.com/gh-pages/_licenses/{}.txt"
SOURCES = {
    "MIT": [SPDX.format("MIT"), CHOOSE.format("mit")],
    "ISC": [SPDX.format("ISC"), CHOOSE.format("isc")],
    "BSD-2-Clause": [SPDX.format("BSD-2-Clause"), CHOOSE.format("bsd-2-clause")],
    "BSD-3-Clause": [SPDX.format("BSD-3-Clause"), CHOOSE.format("bsd-3-clause")],
    "Apache-2.0": [
        SPDX.format("Apache-2.0"),
        CHOOSE.format("apache-2.0"),
        "https://www.apache.org/licenses/LICENSE-2.0.txt",
    ],
    "MPL-2.0": [SPDX.format("MPL-2.0"), CHOOSE.format("mpl-2.0")],
    "GPL-2.0": [SPDX.format("GPL-2.0-only"), CHOOSE.format("gpl-2.0")],
    "GPL-3.0": [SPDX.format("GPL-3.0-only"), CHOOSE.format("gpl-3.0")],
    "AGPL-3.0": [SPDX.format("AGPL-3.0-only"), CHOOSE.format("agpl-3.0")],
    "LGPL-2.1": [SPDX.format("LGPL-2.1-only"), CHOOSE.format("lgpl-2.1")],
    "LGPL-3.0": [SPDX.format("LGPL-3.0-only"), CHOOSE.format("lgpl-3.0")],
    "PolyForm-Noncommercial-1.0.0": [SPDX.format("PolyForm-Noncommercial-1.0.0")],
}  # fmt: skip


def variants(text: str) -> list[str]:
    text = re.sub(r"\A---\n.*?\n---\n", "", text, flags=re.S)  # choosealicense metadata
    # Not in the GPL's appendix, which every copy of it keeps as it is.
    if "GNU" not in text:
        text = re.sub(r"<year>|\[year\]", "2020", text)
        text = re.sub(r"<(copyright holders?|owner)>|\[fullname\]", "Somebody", text)
    found = [text, text.replace(" and/or ", " and ")]
    found += [t.replace(" (including the next paragraph)", "") for t in found]
    # Files often stop where the licence does, without "How to Apply These Terms".
    end = re.search(r"end of terms and conditions", text, re.I)
    if end:
        found.append(text[: end.end()])
        found.append(text[: end.start()])
    # Apache's short notice, complete with its reference to the full text.
    notice = re.search(
        r"Licensed under the Apache License.*?limitations under the License\.", text, re.S
    )
    if notice:
        found.append(notice.group())
    return found


def main() -> None:
    for license_id, urls in SOURCES.items():
        table = {}
        for url in urls:
            request = urllib.request.Request(url, headers={"User-Agent": "obligo"})
            text = urllib.request.urlopen(request, timeout=30).read().decode()
            table |= dict.fromkeys(map(fingerprint, variants(text)))
        for digest in table:
            print(f'    "{digest}": "{license_id}",')


if __name__ == "__main__":
    main()
