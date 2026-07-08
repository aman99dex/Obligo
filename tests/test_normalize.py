import pytest

from licenseguard.core.license_normalize import normalize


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
        # SPDX "or later" trove-classifier phrasing (PyPI-common).
        ("GNU General Public License v2 or later (GPLv2+)", "GPL-2.0"),
        ("GNU General Public License v3 or later (GPLv3+)", "GPL-3.0"),
        ("GNU Lesser General Public License v2 or later (LGPLv2+)", "LGPL-2.1"),
        # FSF "+" shorthand for "or later".
        ("GPL-2.0+", "GPL-2.0"),
        ("GPL-3.0+", "GPL-3.0"),
        ("LGPL-2.1+", "LGPL-2.1"),
        ("GPLv2+", "GPL-2.0"),
        # SPDX "WITH <exception>" clauses.
        ("Apache-2.0 WITH LLVM-exception", "Apache-2.0"),
        ("GPL-2.0-only WITH Classpath-exception-2.0", "GPL-2.0"),
        # Parenthesized SPDX expressions (common on Rust-derived/WASM npm packages).
        ("(MIT OR Apache-2.0)", "MIT OR Apache-2.0"),
    ],
)
def test_normalize_common_aliases(raw, expected):
    assert normalize(raw) == expected


@pytest.mark.parametrize("raw", ["SEE LICENSE IN LICENSE.md", "Custom"])
def test_normalize_unrecognized_but_declared_returns_unrecognized_license(raw):
    # Something WAS declared, normalize() just doesn't recognize it —
    # distinct from no license being declared at all (see below). Not the
    # bare string "unknown" — see UNRECOGNIZED_LICENSE's own comment for why.
    assert normalize(raw) == "UNRECOGNIZED-LICENSE"


@pytest.mark.parametrize(
    "raw",
    [None, "", "UNKNOWN", "unknown", "None", "Unlicensed", "Not specified", "N/A"],
)
def test_normalize_absent_license_returns_no_license_found(raw):
    # No license was ever declared (missing manifest field, or one of the
    # specific tokens tools use to mean exactly that) — distinct from a
    # declared-but-unrecognized string, and distinct from the real
    # "Unlicense" license (different word, checked separately below).
    assert normalize(raw) == "NO-LICENSE-FOUND"


def test_normalize_no_license_found_is_idempotent():
    assert normalize("NO-LICENSE-FOUND") == "NO-LICENSE-FOUND"


def test_normalize_the_real_unlicense_license_is_not_confused_with_no_license():
    assert normalize("Unlicense") == "Unlicense"
    assert normalize("The Unlicense") == "Unlicense"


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
