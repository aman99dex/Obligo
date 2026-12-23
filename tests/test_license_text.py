import io
import tarfile
import zipfile

import pytest

from obligo.core.license_normalize import normalize
from obligo.core.license_text import identify_license_text
from obligo.scanner import registry

MIT = """The MIT License (MIT)

Copyright (c) 2015 Example & Contributors

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and
associated documentation files (the "Software"), to deal in the Software without restriction,
including without limitation the rights to use, copy, modify, merge, publish, distribute,
sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or
substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT
NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES
OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
"""
DISCLAIMER = "THE SOFTWARE IS PROVIDED"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (MIT, "MIT"),
        ("Copyright (c) 2020 A. Person\nCopyright 2021 B\n\n" + MIT, "MIT"),
        # The JSON licence, and one sentence that turns MIT into something else.
        (
            MIT.replace(
                DISCLAIMER, f"The Software shall be used for Good, not Evil.\n\n{DISCLAIMER}"
            ),
            None,
        ),
        (
            MIT.replace(DISCLAIMER, f"It may not be used for commercial purposes.\n\n{DISCLAIMER}"),
            None,
        ),
        (MIT.replace("Example & Contributors", "X. Non-commercial use only."), None),
        ("MIT License, for evaluation only\n\n" + MIT, None),
        (MIT + "\nThe Software may not be sold.\n", None),
        ("GNU LESSER GENERAL PUBLIC LICENSE\n Version 3, 29 June 2007", None),  # title only
        # QuestPDF: MIT for small companies, a paid licence for the others.
        ("Companies above $1M revenue need a commercial licence. " * 30 + MIT, None),
        ("GNU GENERAL PUBLIC LICENSE Version 3 " + "word " * 8000, None),
        # The preamble of another text mentions the GPL without being it.
        ("This software is not under the GNU General Public License version 3.", None),
        ("", None),
    ],
)
def test_identify_license_text(text, expected):
    assert identify_license_text(text) == expected


def nuspec(inner):
    return f"<package><metadata>{inner}</metadata></package>".encode()


def test_nuget_licence_file_is_read_from_the_package(monkeypatch):
    # CommandLineParser 2.9.1 and libse 4.0.8 (GPL-3.0) declare only a file name.
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as package:
        package.writestr("docs/License.md", MIT)
    replies = {
        "nuspec": nuspec(r'<license type="file">docs\License.md</license>'),
        "nupkg": archive.getvalue(),
    }
    monkeypatch.setattr(registry, "fetch", lambda url: replies[url.rsplit(".", 1)[-1]])
    assert registry._nuget_license("X", "1.0") == "MIT"
    replies["nupkg"] = b"not a zip"
    assert registry._nuget_license("X", "1.0") == r"see docs\License.md in the package"


def tgz(**files):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for name, text in files.items():
            info = tarfile.TarInfo(f"package/{name}")
            info.size = len(text.encode())
            archive.addfile(info, io.BytesIO(text.encode()))
    return buffer.getvalue()


def test_npm_licence_file_is_read_when_metadata_is_empty(monkeypatch):
    # khroma 2.1.0: no "license" in package.json, an MIT file in the package.
    manifest = {"dist": {"tarball": "https://registry.npmjs.org/khroma/-/khroma-2.1.0.tgz"}}
    monkeypatch.setattr(registry, "fetch_json", lambda url: manifest)
    archive = tgz(**{"index.js": "x", "license": MIT})
    monkeypatch.setattr(registry, "fetch", lambda url: archive)
    assert registry._npm_license("khroma", "2.1.0") == "MIT"

    # Two files: a dual licence, or a second one for part of the code.
    archive = tgz(**{"LICENSE": MIT, "LICENSE-MIT": MIT})
    assert registry._npm_license("khroma", "2.1.0") is None
    archive = b"\x1f\x8bbroken"
    assert registry._npm_license("khroma", "2.1.0") is None


def test_nuget_licence_url_only_contacts_github(monkeypatch):
    asked = []
    url = "https://github.com/moq/moq4/blob/main/License.txt"

    def fetch(address):
        asked.append(address)
        return nuspec(f"<licenseUrl>{url}</licenseUrl>") if "nuget.org" in address else MIT.encode()

    monkeypatch.setattr(registry, "fetch", fetch)
    assert registry._nuget_license("Moq", "4.18.4") == "MIT"
    assert asked[-1] == "https://raw.githubusercontent.com/moq/moq4/main/License.txt"

    url = "http://169.254.169.254/github.com/a/b/blob/main/LICENSE"
    asked.clear()
    assert registry._nuget_license("Evil", "1.0") == url
    assert len(asked) == 1  # the nuspec, nothing else


def test_licence_id_urls():
    assert normalize("http://opensource.org/licenses/Apache-2.0") == "Apache-2.0"
    assert normalize("https://spdx.org/licenses/BSD-3-Clause.html") == "BSD-3-Clause"
    assert normalize("https://example.com/licenses/MIT") == "UNRECOGNIZED-LICENSE"


@pytest.mark.parametrize(
    "rider",
    [
        "禁止商业使用。仅供学习",
        "Коммерческое использование запрещено",
        "商用利用不可",
        "Copyright 2024 某公司 禁止商业使用",
        "Copyright 2024 Acme. Companies above 10 people pay Acme.",
        "Copyright 2024 Acme. Others Ask First.",
        "Copyright 2024 Acme, nur für nichtkommerzielle Nutzung",
        "Copyright 2024 Acme (Uso Comercial Proibido)",
        "Copyright holders receive 5 USD monthly from every company.",
        "See https://example.com/you-must-buy-a-licence",
        "Anything else",
        "Academic Research Edition",
        "1000",
    ],
)
@pytest.mark.parametrize("place", ["top", "middle", "end"])
def test_a_rider_in_any_language_prevents_the_match(rider, place):
    text = {
        "top": f"{rider}\n{MIT}",
        "middle": MIT.replace(DISCLAIMER, f"{rider}\n\n{DISCLAIMER}"),
        "end": f"{MIT}\n{rider}\n",
    }[place]
    assert identify_license_text(MIT) == "MIT"
    assert identify_license_text(text) is None


def test_a_rider_where_a_name_belongs_prevents_the_match():
    text = MIT.replace("THE AUTHORS OR COPYRIGHT HOLDERS", "PAYING COMPANIES THAT USE THIS")
    assert identify_license_text(text) is None


@pytest.mark.parametrize(
    "notice",
    [
        "Copyright (c) 2014-present Sebastian McKenzie and other contributors",
        "Copyright (c) Kevin Mårtensson <kevin@example.com> (github.com/kevva)",
        "Copyright (c) Facebook, Inc. and its affiliates.",
        "Copyright © 2015-2016 Studio B12 GmbH. All rights reserved.",
        "Copyright (c) 2021 typicode",
        "MIT License\n===========\n\nCopyright 2020 A\nCopyright 2021 B",
        "My Project\n\nCopyright 2020 A",
        "Copyright 2020 A\n\nThis software is released under the MIT license:",
        "*tool contributors listed at <https://github.com/a/tool#contributors>*",
    ],
)
def test_headings_and_notices_do_not_matter(notice):
    body = MIT.split("Contributors\n\n", 1)[1]
    assert identify_license_text(f"{notice}\n\n{body}") == "MIT"


BSD = """Copyright (c) 2009, A. Person
All rights reserved.

Redistribution and use{of} in source and binary forms, with or without modification, are permitted
provided that the following conditions are met:

{b1} Redistributions of source code must retain the above copyright notice, this list of conditions
and the following disclaimer.
{b2} Redistributions in binary form must reproduce the above copyright notice, this list of conditions
and the following disclaimer in the documentation and/or other materials provided with the distribution.
{b3} {neither} may be used to endorse or promote products derived from this software without specific
prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED
WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL {who} BE LIABLE FOR ANY DIRECT, INDIRECT,
INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR
OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH
DAMAGE.
"""


@pytest.mark.parametrize(
    ("of", "bullets", "neither", "who", "expected"),
    [
        ("", "123", "Neither the name of A nor the names of its contributors", "A", "BSD-3-Clause"),
        ("", "***", "Neither the names of the A Foundation nor the names of project contributors",
         "THE COPYRIGHT OWNER OR CONTRIBUTORS", "BSD-3-Clause"),
        (" of this software", "---", "Neither the name of A B nor the names of other contributors", "A",
         "BSD-3-Clause"),
        (" for research", "123", "Neither the name of A nor the names of its contributors", "A", None),
        ("", "123", "Neither the name of A nor the names of its contributors", "NON PAYING USERS", None),
    ],
)  # fmt: skip
def test_wordings_of_the_bsd_licence(of, bullets, neither, who, expected):
    b1, b2, b3 = (b + "." if b.isdigit() else b for b in bullets)
    text = BSD.format(of=of, b1=b1, b2=b2, b3=b3, neither=neither, who=who)
    assert identify_license_text(text) == expected
