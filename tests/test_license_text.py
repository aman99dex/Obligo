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
