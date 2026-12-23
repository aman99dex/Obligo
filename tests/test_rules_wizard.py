"""
Drives the interactive Y/N rule wizard with mocked typer.prompt/typer.confirm
answers — no real terminal input. Each test targets an isolated tmp_path
rules directory (never the real license_db/rules/) so nothing here can
pollute or depend on the production rules database.
"""

import typer

from obligo.core.evaluator import evaluate
from obligo.core.sbom import SBOM, Package
from obligo.license_db.loader import load_rules
from obligo.rules_wizard import run_wizard
from tests.conftest import make_context


def _make_sbom(pkg: Package) -> SBOM:
    from datetime import datetime, timezone

    return SBOM(
        packages=[pkg], scan_target="test", scanned_at=datetime.now(timezone.utc), scanner="test"
    )


def _drive_wizard(monkeypatch, prompts, confirms):
    prompt_iter = iter(prompts)
    confirm_iter = iter(confirms)
    monkeypatch.setattr(typer, "prompt", lambda *a, **k: next(prompt_iter))
    monkeypatch.setattr(typer, "confirm", lambda *a, **k: next(confirm_iter))


def test_wizard_builds_gpl_style_rule_and_evaluates_correctly(tmp_path, monkeypatch):
    rules_path = tmp_path / "custom.yaml"
    _drive_wizard(
        monkeypatch,
        prompts=["My GPL-Style License", "MYGPL-TEST-1.0", "", "3"],
        confirms=[
            True,  # requires source disclosure
            False,  # network trigger (AGPL-style)
            False,  # restricts distribution to paying customers
            False,  # prohibits competing with vendor
            False,  # prohibits managed service
            True,  # save
        ],
    )

    rule = run_wizard(rules_path=rules_path)

    assert rule is not None
    assert rule.id == "MYGPL-TEST-1.0"
    assert rule.risk_tier == "copyleft"

    rules = load_rules(tmp_path)
    ctx = make_context(source_is_proprietary=True, you_distribute_modified_version=True)
    pkg = Package(
        name="some-lib",
        version="1.0.0",
        raw_license="MYGPL-TEST-1.0",
        license_id="MYGPL-TEST-1.0",
        ecosystem="npm",
        source="test",
    )
    findings = evaluate(_make_sbom(pkg), ctx, rules)
    assert any(f.rule_id == "MYGPL-TEST-1.0" and f.severity == "critical" for f in findings)


def test_wizard_builds_managed_service_rule_with_tiers(tmp_path, monkeypatch):
    rules_path = tmp_path / "custom.yaml"
    _drive_wizard(
        monkeypatch,
        prompts=[
            "My SSPL-Style License",
            "MYSSPL-TEST-1.0",
            "mysspl-*",
            "Startup",
            "20",
            "",  # one tier, then blank to stop
            "1",  # managed-service choice: [1] formally-offered-as-a-product
        ],
        confirms=[
            False,  # no source disclosure requirement
            True,  # restricts distribution to paying customers
            True,  # has exemption tiers
            False,  # doesn't prohibit competing with vendor specifically
            True,  # restricts managed/network service
            True,  # save
        ],
    )

    rule = run_wizard(rules_path=rules_path)

    assert rule is not None
    assert rule.risk_tier == "commercial"
    assert rule.package_patterns == ["mysspl-*"]
    tiered_violation = next(v for v in rule.violations if v.tiers)
    assert tiered_violation.tiers[0].name == "Startup"

    rules = load_rules(tmp_path)
    ctx = make_context(deployment_model="distributed", customers_pay=True)
    pkg = Package(
        name="mysspl-server",
        version="1.0.0",
        raw_license="MYSSPL-TEST-1.0",
        license_id="MYSSPL-TEST-1.0",
        ecosystem="npm",
        source="test",
    )
    findings = evaluate(_make_sbom(pkg), ctx, rules)
    critical = next(
        f for f in findings if f.rule_id == "MYSSPL-TEST-1.0" and f.severity == "critical"
    )
    assert "Startup" in critical.eligible_tiers


def test_wizard_reconstructs_sspl_style_network_service_trigger(tmp_path, monkeypatch):
    # Found via manual reconstruction of the real SSPL-1.0 rule
    # (commercial.yaml): its trigger is broader than "formally offered as a
    # managed product" — any SaaS-style network exposure with proprietary
    # source counts, with no separate you_offer_as_managed_service flag
    # needed. Before this choice existed, the wizard could only produce the
    # narrower Elastic-2.0/Commons-Clause shape for this question.
    rules_path = tmp_path / "custom.yaml"
    _drive_wizard(
        monkeypatch,
        prompts=["My SSPL-Style License", "MYSSPL2-TEST-1.0", "", "2"],
        confirms=[False, False, False, True, True],
    )

    rule = run_wizard(rules_path=rules_path)

    assert rule is not None
    assert rule.violations[0].condition == {
        "deployment_model": "saas",
        "users_interact_over_network": True,
        "source_is_proprietary": True,
    }

    rules = load_rules(tmp_path)
    ctx = make_context(
        deployment_model="saas", users_interact_over_network=True, source_is_proprietary=True
    )
    pkg = Package(
        name="some-lib",
        version="1.0.0",
        raw_license="MYSSPL2-TEST-1.0",
        license_id="MYSSPL2-TEST-1.0",
        ecosystem="npm",
        source="test",
    )
    findings = evaluate(_make_sbom(pkg), ctx, rules)
    assert any(f.rule_id == "MYSSPL2-TEST-1.0" and f.severity == "critical" for f in findings)

    # Crucially: fires WITHOUT you_offer_as_managed_service being set — the
    # whole point of choosing the broader SSPL-style trigger.
    ctx_default = make_context(
        deployment_model="saas", users_interact_over_network=True, source_is_proprietary=True
    )
    assert ctx_default.you_offer_as_managed_service is False


def test_wizard_no_restrictions_produces_safe_rule(tmp_path, monkeypatch):
    rules_path = tmp_path / "custom.yaml"
    _drive_wizard(
        monkeypatch,
        prompts=["My Safe License", "MYSAFE-TEST-1.0", ""],
        confirms=[False, False, False, False, True],  # no to all 4 questions, then save
    )

    rule = run_wizard(rules_path=rules_path)

    assert rule is not None
    assert rule.risk_tier == "safe"
    assert rule.violations == []


def test_wizard_rejects_colliding_id(tmp_path, monkeypatch):
    # The collision check is scoped to whatever directory rules_path lives
    # in (so it's testable in isolation) — seed that directory with an
    # existing rule to exercise the rejection path.
    import yaml

    existing = tmp_path / "existing.yaml"
    existing.write_text(
        yaml.dump([{"id": "MIT", "name": "MIT", "risk_tier": "safe", "violations": []}])
    )

    rules_path = tmp_path / "custom.yaml"
    _drive_wizard(monkeypatch, prompts=["My Safe License", "MIT", ""], confirms=[])

    rule = run_wizard(rules_path=rules_path)

    assert rule is None
    assert not rules_path.exists()


def test_wizard_discard_writes_nothing(tmp_path, monkeypatch):
    rules_path = tmp_path / "custom.yaml"
    _drive_wizard(
        monkeypatch,
        prompts=["My Safe License", "MYDISCARD-TEST-1.0", ""],
        confirms=[False, False, False, False, False],  # no to all, then decline to save
    )

    rule = run_wizard(rules_path=rules_path)

    assert rule is None
    assert not rules_path.exists()
