import pytest
import yaml

from licenseguard.errors import LicenseGuardError
from licenseguard.license_db.loader import (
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
    with pytest.raises(LicenseGuardError):
        load_rules(bad_rules_dir)


def test_find_rules_for_package_glob_match(rules):
    matched = find_rules_for_package(rules, "n8n-nodes-base", "unknown")
    assert any(r.id == "SUL-1.0" for r in matched)


def test_context_matches_operator_lte():
    ctx = make_context()
    assert context_matches(ctx, {"company.employee_count": {"lte": 20}}) is True
    assert context_matches(ctx, {"company.employee_count": {"lte": 5}}) is False


def test_context_matches_missing_field_returns_false():
    ctx = make_context()
    assert context_matches(ctx, {"no_such_field": True}) is False
