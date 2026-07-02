import pytest

from licenseguard.license_normalize import normalize


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("MIT", "MIT"),
        ("Apache 2.0", "Apache-2.0"),
        ("Apache-2.0", "Apache-2.0"),
        ("BSD", "BSD-3-Clause"),
        ("ISC", "ISC"),
        ("GPLv3", "GPL-3.0"),
        ("GPL-3.0-only", "GPL-3.0"),
        ("GPL-3.0-or-later", "GPL-3.0"),
        ("AGPL-3.0", "AGPL-3.0"),
        ("AGPL-3.0-only", "AGPL-3.0"),
        ("Sustainable Use License", "SUL-1.0"),
        ("BSL-1.1", "BSL-1.1"),
    ],
)
def test_normalize_common_aliases(raw, expected):
    assert normalize(raw) == expected


@pytest.mark.parametrize("raw", ["SEE LICENSE IN LICENSE.md", None, "", "Custom", "UNKNOWN"])
def test_normalize_unmappable_returns_unknown(raw):
    assert normalize(raw) == "unknown"
