"""Policy layer: .obligo.yaml loading, waiver application, fail_on
thresholds, and custom-rules layering."""

from datetime import date, timedelta

import pytest

from obligo.core.evaluator import Finding
from obligo.errors import ObligoError
from obligo.license_db.loader import load_rules
from obligo.policy import (
    Policy,
    Waiver,
    apply_waivers,
    exit_code_for,
    load_policy,
)


def _finding(rule_id="SUL-1.0", severity="critical", packages=("n8n",)):
    return Finding(
        license_id=rule_id,
        severity=severity,
        message="msg",
        affected_packages=list(packages),
        rule_id=rule_id,
    )


def test_load_policy_missing_file_is_empty_policy(tmp_path):
    policy = load_policy(tmp_path / "nope.yaml")
    assert policy.fail_on == "critical"
    assert policy.waivers == []


def test_load_policy_malformed_yaml_is_hard_error(tmp_path):
    p = tmp_path / ".obligo.yaml"
    p.write_text("fail_on: [unclosed")
    with pytest.raises(ObligoError):
        load_policy(p)


def test_load_policy_unknown_field_is_hard_error(tmp_path):
    # A typo'd key silently ignored is a policy that half-applies.
    p = tmp_path / ".obligo.yaml"
    p.write_text("fail_onn: warning\n")
    with pytest.raises(ObligoError):
        load_policy(p)


def test_load_policy_resolves_relative_rules_dir_against_policy_file(tmp_path):
    p = tmp_path / ".obligo.yaml"
    p.write_text("rules_dir: my-rules\n")
    policy = load_policy(p)
    assert policy.rules_dir == tmp_path / "my-rules"


def test_waiver_suppresses_matching_finding_and_records_it():
    waiver = Waiver(rule_id="SUL-1.0", packages=["n8n*"], reason="commercial license purchased")
    remaining, waived, warnings = apply_waivers([_finding()], [waiver])
    assert remaining == []
    assert len(waived) == 1
    assert waived[0].packages == ["n8n"]
    assert "purchased" in waived[0].reason
    assert warnings == []


def test_waiver_with_no_packages_covers_all_packages():
    waiver = Waiver(rule_id="SUL-1.0", reason="licensed")
    remaining, waived, _ = apply_waivers([_finding(packages=("n8n", "n8n-core"))], [waiver])
    assert remaining == []
    assert waived[0].packages == ["n8n", "n8n-core"]


def test_waiver_partial_package_match_keeps_finding_for_the_rest():
    waiver = Waiver(rule_id="SUL-1.0", packages=["n8n"], reason="licensed")
    remaining, waived, _ = apply_waivers([_finding(packages=("n8n", "other-pkg"))], [waiver])
    assert len(remaining) == 1
    assert remaining[0].affected_packages == ["other-pkg"]
    assert waived[0].packages == ["n8n"]


def test_expired_waiver_does_not_apply_and_warns():
    waiver = Waiver(
        rule_id="SUL-1.0",
        reason="was licensed",
        expires=date.today() - timedelta(days=1),
    )
    remaining, waived, warnings = apply_waivers([_finding()], [waiver])
    assert len(remaining) == 1
    assert waived == []
    assert any("expired" in w for w in warnings)


def test_unexpired_waiver_applies():
    waiver = Waiver(
        rule_id="SUL-1.0",
        reason="licensed",
        expires=date.today() + timedelta(days=365),
    )
    remaining, waived, warnings = apply_waivers([_finding()], [waiver])
    assert remaining == []
    assert len(waived) == 1
    assert warnings == []


def test_waiver_does_not_touch_other_rules():
    waiver = Waiver(rule_id="SUL-1.0", reason="licensed")
    gpl = _finding(rule_id="GPL-3.0", packages=("libfoo",))
    remaining, waived, _ = apply_waivers([gpl], [waiver])
    assert remaining == [gpl]
    assert waived == []


@pytest.mark.parametrize(
    "fail_on,severities,expected",
    [
        ("critical", ["warning", "info"], 0),
        ("critical", ["critical"], 1),
        ("warning", ["warning"], 1),
        ("warning", ["unknown", "info"], 0),
        ("unknown", ["unknown"], 1),
        ("info", ["info"], 1),
        ("never", ["critical"], 0),
    ],
)
def test_exit_code_for_thresholds(fail_on, severities, expected):
    findings = [_finding(severity=s) for s in severities]
    assert exit_code_for(findings, fail_on) == expected


def test_load_rules_layering_overrides_builtin_by_id(tmp_path):
    override = tmp_path / "override.yaml"
    override.write_text(
        """
- id: SUL-1.0
  name: "Overridden SUL"
  risk_tier: commercial
  package_patterns: ["n8n"]
  violations: []
"""
    )
    rules = load_rules(extra_dirs=[tmp_path])
    sul = next(r for r in rules if r.id == "SUL-1.0")
    assert sul.name == "Overridden SUL"
    # Only overridden, not duplicated.
    assert sum(1 for r in rules if r.id == "SUL-1.0") == 1


def test_load_rules_layering_appends_new_ids(tmp_path):
    extra = tmp_path / "extra.yaml"
    extra.write_text(
        """
- id: MY-INTERNAL-1.0
  name: "Internal components license"
  risk_tier: safe
  package_patterns: []
  violations: []
"""
    )
    builtin_count = len(load_rules())
    rules = load_rules(extra_dirs=[tmp_path])
    assert len(rules) == builtin_count + 1
    assert any(r.id == "MY-INTERNAL-1.0" for r in rules)


def test_policy_default_is_valid_model():
    # Policy() must be usable as the "no policy file" default everywhere.
    p = Policy()
    assert p.fail_on == "critical"
    assert p.rules_dir is None


def test_waiver_written_for_the_old_bsl_id_still_applies():
    finding = _finding().model_copy(update={"rule_id": "BUSL-1.1"})
    waiver = Waiver(rule_id="BSL-1.1", reason="agreement with the vendor")
    remaining, waived, _ = apply_waivers([finding], [waiver])
    assert remaining == [] and len(waived) == 1
