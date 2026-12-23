import pytest

from obligo.core.license_normalize import UNRECOGNIZED_LICENSE, normalize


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
        ("BUSL-1.1", "BUSL-1.1"),
        # Found by scanning a real backend service:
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
        # SPDX "WITH <exception>" clauses — allowlisted loosening exceptions
        # drop to the base license.
        ("Apache-2.0 WITH LLVM-exception", "Apache-2.0"),
        ("GPL-2.0-only WITH Classpath-exception-2.0", "GPL-2.0-with-classpath-exception"),
        # A WITH clause inside an OR must not swallow the alternative.
        (
            "GPL-2.0-only WITH Classpath-exception-2.0 OR MIT",
            "GPL-2.0-with-classpath-exception OR MIT",
        ),
        # Commons Clause is a RESTRICTIVE WITH rider — dropping it would
        # silently convert a no-sale license into plain Apache-2.0.
        ("Apache-2.0 WITH Commons-Clause", "Apache-2.0 AND Commons-Clause"),
        ("Apache 2.0 with Commons Clause", "Apache-2.0 AND Commons-Clause"),
        # SPDX AND means all licenses apply — must stay distinguishable from OR.
        ("MIT AND GPL-2.0", "MIT AND GPL-2.0"),
        ("(MIT AND Apache-2.0)", "MIT AND Apache-2.0"),
        # Parenthesized SPDX expressions (common on Rust-derived/WASM npm packages).
        ("(MIT OR Apache-2.0)", "MIT OR Apache-2.0"),
    ],
)
def test_normalize_common_aliases(raw, expected):
    assert normalize(raw) == expected


def test_normalize_unknown_with_exception_is_not_silently_dropped():
    # An exception we can't classify as loosening must NOT resolve to the
    # bare base license — that's exactly how "Apache-2.0 WITH Commons-Clause"
    # style restrictions get laundered into safe findings.
    assert normalize("GPL-2.0 WITH Some-Unknown-Exception") == "UNRECOGNIZED-LICENSE"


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


@pytest.mark.parametrize(
    "raw,expected",
    [
        # 0.5.0 rules-DB expansion aliases.
        ("Eclipse Public License 2.0 (EPL-2.0)", "EPL-2.0"),
        ("Eclipse Public License - v 1.0", "EPL-1.0"),
        ("CDDL-1.1", "CDDL-1.0"),
        ("European Union Public Licence 1.2 (EUPL 1.2)", "EUPL-1.2"),
        ("MS-RL", "MS-RL"),
        ("MS-PL", "MS-PL"),
        ("Open Software License 3.0 (OSL-3.0)", "OSL-3.0"),
        ("LGPL-2.0-or-later", "LGPL-2.0"),
        ("Mozilla Public License 1.1 (MPL 1.1)", "MPL-1.1"),
        ("zlib/libpng License", "Zlib"),
        ("Artistic License", "Artistic-2.0"),
        ("WTFPL", "WTFPL"),
        ("SIL Open Font License 1.1 (OFL-1.1)", "OFL-1.1"),
        ("CC BY 4.0", "CC-BY-4.0"),
        ("CC BY-SA 4.0", "CC-BY-SA-4.0"),
        ("CC BY-NC 4.0", "CC-BY-NC-4.0"),
        ("X11", "MIT"),
        ("The JSON License", "JSON"),
        # Boost vs Business Source disambiguation: exact id goes to Boost,
        # bare abbreviation stays with the riskier Business Source reading.
        ("BSL-1.0", "BSL-1.0"),
        ("Boost Software License 1.0 (BSL-1.0)", "BSL-1.0"),
        ("BSL", "BUSL-1.1"),
        ("BUSL-1.1", "BUSL-1.1"),
    ],
)
def test_normalize_expanded_rules_db_aliases(raw, expected):
    assert normalize(raw) == expected


def test_unknown_alternative_does_not_hide_the_permissive_one():
    assert set(normalize("MIT OR AGPL-3.0 OR LicenseRef-X").split(" OR ")) == {
        "MIT", "AGPL-3.0", UNRECOGNIZED_LICENSE
    }  # fmt: skip


@pytest.mark.parametrize("text", ["MIT（非商用）", "MIT 仅限非商业使用"])
def test_conditions_in_another_script_are_not_dropped(text):
    assert normalize(text) == UNRECOGNIZED_LICENSE
