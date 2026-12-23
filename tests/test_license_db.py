import pytest
import yaml

from obligo.errors import ObligoError
from obligo.license_db.loader import (
    context_matches,
    find_rules_for_package,
    load_rules,
)
from tests.conftest import make_context


def test_load_rules_no_duplicate_ids(rules):
    ids = [r.id for r in rules]
    assert len(ids) == len(set(ids))


def test_load_rules_validates_condition_paths(tmp_path):
    bad_rules_dir = tmp_path / "rules"
    bad_rules_dir.mkdir()
    (bad_rules_dir / "bad.yaml").write_text(
        yaml.dump(
            [
                {
                    "id": "BAD-1.0",
                    "name": "Bad Rule",
                    "risk_tier": "commercial",
                    "violations": [
                        {
                            "condition": {"compnay.employee_count": {"lte": 20}},
                            "severity": "critical",
                            "message": "typo'd field",
                        }
                    ],
                }
            ]
        )
    )
    with pytest.raises(ObligoError):
        load_rules(bad_rules_dir)


def test_find_rules_for_package_glob_match(rules):
    matched = find_rules_for_package(rules, "n8n-nodes-base", "unknown")
    assert any(r.id == "SUL-1.0" for r in matched)


def test_find_rules_for_package_matches_each_component_of_compound_license(rules):
    # normalize() joins multi-license declarations with " OR " — a compound
    # id must still resolve each component against the rules DB rather than
    # failing exact-match and disappearing into "uncatalogued".
    matched = find_rules_for_package(rules, "dual-licensed-lib", "MIT OR GPL-2.0")
    matched_ids = {r.id for r in matched}
    assert "MIT" in matched_ids
    assert "GPL-2.0" in matched_ids


def test_load_rules_rejects_numeric_operator_on_non_numeric_field(tmp_path):
    bad_rules_dir = tmp_path / "rules"
    bad_rules_dir.mkdir()
    (bad_rules_dir / "bad.yaml").write_text(
        yaml.dump(
            [
                {
                    "id": "BAD-2.0",
                    "name": "Bad Rule",
                    "risk_tier": "commercial",
                    "violations": [
                        {
                            "condition": {"deployment_model": {"lte": 5}},
                            "severity": "critical",
                            "message": "numeric operator on a string field",
                        }
                    ],
                }
            ]
        )
    )
    with pytest.raises(ObligoError):
        load_rules(bad_rules_dir)


def test_load_rules_allows_numeric_operator_on_numeric_field(tmp_path):
    ok_rules_dir = tmp_path / "rules"
    ok_rules_dir.mkdir()
    (ok_rules_dir / "ok.yaml").write_text(
        yaml.dump(
            [
                {
                    "id": "OK-1.0",
                    "name": "Fine Rule",
                    "risk_tier": "commercial",
                    "violations": [
                        {
                            "condition": {"company.employee_count": {"lte": 20}},
                            "severity": "info",
                            "message": "numeric operator on a numeric field",
                        }
                    ],
                }
            ]
        )
    )
    rules = load_rules(ok_rules_dir)
    assert any(r.id == "OK-1.0" for r in rules)


def test_context_matches_operator_lte():
    ctx = make_context()
    assert context_matches(ctx, {"company.employee_count": {"lte": 20}}) is True
    assert context_matches(ctx, {"company.employee_count": {"lte": 5}}) is False


def test_context_matches_missing_field_returns_false():
    ctx = make_context()
    assert context_matches(ctx, {"no_such_field": True}) is False


def test_limitations_page_mirrors_limitations_py():
    from pathlib import Path

    from obligo.limitations import as_markdown

    root = Path(__file__).parent.parent
    assert (root / "docs" / "LIMITATIONS.md").read_text(encoding="utf-8") == as_markdown()
    assert "docs/LIMITATIONS.md" in (root / "README.md").read_text(encoding="utf-8")
