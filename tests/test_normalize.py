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
        # Found via real-world testing against Neoflo's invoice-validator-be:
        ("3-Clause BSD License", "BSD-3-Clause"),
        ("MIT-CMU", "MIT-CMU"),
        ("GNU General Public License (GPL)", "GPL-2.0"),
    ],
)
def test_normalize_common_aliases(raw, expected):
    assert normalize(raw) == expected


@pytest.mark.parametrize("raw", ["SEE LICENSE IN LICENSE.md", None, "", "Custom", "UNKNOWN"])
def test_normalize_unmappable_returns_unknown(raw):
    assert normalize(raw) == "unknown"


@pytest.mark.parametrize(
    "raw",
    [
        "Dual Licensed - GNU AFFERO GPL 3.0 or Artifex Commercial License",  # PyMuPDF's actual license string
        "AGPL-3.0 or Commercial",
        "GNU Affero General Public License v3 or later",
    ],
)
def test_normalize_dual_license_agpl_text_is_flagged_not_missed(raw):
    # A free-text dual/commercial description must still surface AGPL-3.0 —
    # missing this would be a false negative on a real, restrictive license.
    assert normalize(raw) == "AGPL-3.0"
