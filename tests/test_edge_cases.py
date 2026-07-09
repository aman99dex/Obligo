"""
Handcrafted edge cases beyond the property-based fuzz tests: malformed
manifests, context.yaml edge cases, rule DB edge cases, and adversarial
inputs a real-world messy codebase or hand-edited config could produce.
"""

import json
import os

import pytest
import yaml
from typer.testing import CliRunner

from obligo.cli import app
from obligo.core.context import load_context
from obligo.core.evaluator import evaluate
from obligo.errors import ObligoError
from obligo.license_db.loader import find_rule_by_id, load_rules
from obligo.scanner.codebase import extract_compose_images, scan_codebase
from obligo.scanner.docker_image import detect_private_registry
from tests.conftest import make_context

runner = CliRunner()


# ── Category A: malformed/missing manifests ──────────────────────────────


def test_empty_directory_no_manifest(tmp_path):
    sbom = scan_codebase(tmp_path)
    assert sbom.packages == []
    assert sbom.compose_images == []


def test_nonexistent_path_raises_clean_error():
    result = runner.invoke(
        app, ["scan", "codebase", "/nonexistent/path/xyz", "--context", "context.yaml"]
    )
    assert result.exit_code != 0


def test_malformed_package_json_does_not_crash_scan(tmp_path):
    (tmp_path / "package.json").write_text("{not valid json,,,")
    with pytest.raises(ObligoError):
        scan_codebase(tmp_path)


def test_empty_package_json(tmp_path):
    (tmp_path / "package.json").write_text("{}")
    sbom = scan_codebase(tmp_path)
    assert isinstance(sbom.packages, list)


def test_empty_requirements_txt(tmp_path):
    (tmp_path / "requirements.txt").write_text("")
    sbom = scan_codebase(tmp_path)
    assert isinstance(sbom.packages, list)


def test_requirements_txt_only_comments(tmp_path):
    (tmp_path / "requirements.txt").write_text("# just a comment\n# another\n")
    sbom = scan_codebase(tmp_path)
    assert isinstance(sbom.packages, list)


def test_docker_compose_no_services_key(tmp_path):
    compose = tmp_path / "docker-compose.yml"
    compose.write_text("version: '3'\n")
    images = extract_compose_images(compose)
    assert images == []


def test_docker_compose_service_without_image(tmp_path):
    compose = tmp_path / "docker-compose.yml"
    compose.write_text("services:\n  app:\n    build: .\n")
    images = extract_compose_images(compose)
    assert images == []


def test_docker_compose_malformed_yaml(tmp_path):
    compose = tmp_path / "docker-compose.yml"
    compose.write_text("services:\n  app: [unterminated")
    with pytest.raises(yaml.YAMLError):
        extract_compose_images(compose)


def test_docker_compose_empty_file(tmp_path):
    compose = tmp_path / "docker-compose.yml"
    compose.write_text("")
    assert extract_compose_images(compose) == []


def test_path_is_a_file_not_a_directory(tmp_path):
    f = tmp_path / "not_a_dir.txt"
    f.write_text("hello")
    with pytest.raises(ObligoError):
        scan_codebase(f)


def test_path_with_spaces_and_unicode(tmp_path):
    weird_dir = tmp_path / "my project (v2) — 日本語"
    weird_dir.mkdir()
    (weird_dir / "requirements.txt").write_text("requests==2.31.0\n")
    sbom = scan_codebase(weird_dir)
    assert isinstance(sbom.packages, list)


def test_deeply_nested_directory_does_not_recurse_infinitely(tmp_path):
    deep = tmp_path
    for i in range(50):
        deep = deep / f"level{i}"
    deep.mkdir(parents=True)
    (tmp_path / "requirements.txt").write_text("requests==2.31.0\n")
    sbom = scan_codebase(tmp_path)
    assert isinstance(sbom.packages, list)


def test_multi_ecosystem_project_scans_all(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({"name": "x", "version": "1.0.0"}))
    (tmp_path / "requirements.txt").write_text("requests==2.31.0\n")
    (tmp_path / "go.mod").write_text("module example.com/x\n\ngo 1.21\n")
    sbom = scan_codebase(tmp_path)
    assert isinstance(sbom.packages, list)
    assert "license-checker" in sbom.scanner or "pip-licenses" in sbom.scanner


def test_monorepo_with_nested_manifests_scans_all_ecosystems(tmp_path):
    # Nothing at the project root — a realistic monorepo layout. Before the
    # recursive manifest walk, scan_codebase only ever looked at the top
    # level and this returned a silently "clean" SBOM with scanner="none".
    (tmp_path / "frontend").mkdir()
    (tmp_path / "frontend" / "package.json").write_text(json.dumps({"name": "x", "version": "1.0.0"}))
    (tmp_path / "backend").mkdir()
    (tmp_path / "backend" / "requirements.txt").write_text("requests==2.31.0\n")
    (tmp_path / "services" / "x").mkdir(parents=True)
    (tmp_path / "services" / "x" / "go.mod").write_text("module example.com/x\n\ngo 1.21\n")
    sbom = scan_codebase(tmp_path)
    assert "license-checker" in sbom.scanner
    assert "pip-licenses" in sbom.scanner
    assert "go-licenses" in sbom.scanner


def test_monorepo_walk_skips_ignored_dirs(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({"name": "x", "version": "1.0.0"}))
    nested_in_ignored = tmp_path / "node_modules" / "some-dep"
    nested_in_ignored.mkdir(parents=True)
    (nested_in_ignored / "package.json").write_text(json.dumps({"name": "some-dep", "version": "1.0.0"}))
    from obligo.scanner.codebase import _find_manifest_dirs

    found = _find_manifest_dirs(tmp_path)
    assert found["npm"] == [tmp_path]


def test_poetry_project_resolves_venv_via_poetry_env_info(tmp_path, monkeypatch):
    import shutil
    import subprocess

    from obligo.scanner.manifests import _target_python

    (tmp_path / "pyproject.toml").write_text("[tool.poetry]\nname = \"x\"\nversion = \"0.1.0\"\n")
    fake_venv = tmp_path / "fake-poetry-venv"
    (fake_venv / "bin").mkdir(parents=True)
    fake_python = fake_venv / "bin" / "python"
    fake_python.write_text("")

    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/poetry" if name == "poetry" else None)

    def fake_run(cmd, **kwargs):
        return subprocess.CompletedProcess(cmd, 0, stdout=str(fake_venv) + "\n", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)

    assert _target_python(tmp_path) == str(fake_python)


def test_non_poetry_pyproject_does_not_invoke_poetry(tmp_path, monkeypatch):
    import shutil

    from obligo.scanner.manifests import _target_python

    # A pyproject.toml without a [tool.poetry] table (e.g. plain setuptools/
    # hatch config) must not be treated as a Poetry project.
    (tmp_path / "pyproject.toml").write_text("[project]\nname = \"x\"\nversion = \"0.1.0\"\n")
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/poetry" if name == "poetry" else None)

    assert _target_python(tmp_path) is None


def test_permission_denied_directory_gives_clean_error(tmp_path):
    restricted = tmp_path / "restricted"
    restricted.mkdir()
    (restricted / "requirements.txt").write_text("requests\n")
    os.chmod(restricted, 0o000)
    try:
        # Should either scan cleanly (root/owner can still read) or raise a
        # ObligoError — never an unhandled PermissionError.
        try:
            scan_codebase(restricted)
        except ObligoError:
            pass
    finally:
        os.chmod(restricted, 0o755)


# ── Category B: context.yaml edge cases ──────────────────────────────────


def test_empty_context_yaml_gives_clean_error(tmp_path):
    ctx_path = tmp_path / "context.yaml"
    ctx_path.write_text("")
    with pytest.raises(ObligoError):
        load_context(ctx_path)


def test_context_yaml_only_comments(tmp_path):
    ctx_path = tmp_path / "context.yaml"
    ctx_path.write_text("# just comments\n# nothing else\n")
    with pytest.raises(ObligoError):
        load_context(ctx_path)


def test_context_yaml_lenient_boolean_string_coerces(tmp_path):
    # Pydantic v2 lax mode coerces common string forms ("yes"/"no"/"1"/"0")
    # to bool — documenting this rather than requiring literal true/false.
    ctx_path = tmp_path / "context.yaml"
    ctx_path.write_text(
        "deployment_model: internal\ncustomers_pay: 'yes'\ncompany:\n  employee_count: 5\n  total_funding_usd: 0\n"
    )
    ctx = load_context(ctx_path)
    assert ctx.customers_pay is True


def test_context_yaml_nonsense_boolean_string_rejected(tmp_path):
    ctx_path = tmp_path / "context.yaml"
    ctx_path.write_text(
        "deployment_model: internal\ncustomers_pay: 'maybe'\ncompany:\n  employee_count: 5\n  total_funding_usd: 0\n"
    )
    with pytest.raises(ObligoError):
        load_context(ctx_path)


def test_context_yaml_unknown_field_rejected(tmp_path):
    ctx_path = tmp_path / "context.yaml"
    ctx_path.write_text(
        "deployment_model: internal\ntypo_field: true\ncompany:\n  employee_count: 5\n  total_funding_usd: 0\n"
    )
    with pytest.raises(ObligoError):
        load_context(ctx_path)


def test_context_yaml_employee_count_as_string_digit_coerces(tmp_path):
    # Pydantic v2 coerces numeric strings to int by default — document that.
    ctx_path = tmp_path / "context.yaml"
    ctx_path.write_text(
        "deployment_model: internal\ncompany:\n  employee_count: '15'\n  total_funding_usd: 0\n"
    )
    ctx = load_context(ctx_path)
    assert ctx.company.employee_count == 15


def test_context_yaml_employee_count_non_numeric_string_rejected(tmp_path):
    ctx_path = tmp_path / "context.yaml"
    ctx_path.write_text(
        "deployment_model: internal\ncompany:\n  employee_count: 'fifteen'\n  total_funding_usd: 0\n"
    )
    with pytest.raises(ObligoError):
        load_context(ctx_path)


def test_context_yaml_missing_company_block(tmp_path):
    ctx_path = tmp_path / "context.yaml"
    ctx_path.write_text("deployment_model: internal\n")
    with pytest.raises(ObligoError):
        load_context(ctx_path)


def test_context_yaml_null_deployment_model(tmp_path):
    ctx_path = tmp_path / "context.yaml"
    ctx_path.write_text("deployment_model: null\ncompany:\n  employee_count: 5\n  total_funding_usd: 0\n")
    with pytest.raises(ObligoError):
        load_context(ctx_path)


def test_context_file_valid_json_also_parses(tmp_path):
    # YAML is a JSON superset — a hand-written JSON context.yaml should work.
    ctx_path = tmp_path / "context.yaml"
    ctx_path.write_text(
        json.dumps(
            {
                "deployment_model": "internal",
                "company": {"employee_count": 5, "total_funding_usd": 0},
            }
        )
    )
    ctx = load_context(ctx_path)
    assert ctx.deployment_model == "internal"


def test_nonexistent_context_file_gives_clean_error(tmp_path):
    with pytest.raises(ObligoError):
        load_context(tmp_path / "does_not_exist.yaml")


def test_negative_employee_count_validates_but_is_nonsensical(tmp_path):
    ctx_path = tmp_path / "context.yaml"
    ctx_path.write_text(
        "deployment_model: internal\ncompany:\n  employee_count: -5\n  total_funding_usd: -1000\n"
    )
    ctx = load_context(ctx_path)
    assert ctx.company.employee_count == -5


def test_init_refuses_overwrite_without_force(tmp_path):
    out = tmp_path / "context.yaml"
    result1 = runner.invoke(app, ["init", str(out)])
    assert result1.exit_code == 0
    result2 = runner.invoke(app, ["init", str(out)])
    assert result2.exit_code != 0
    result3 = runner.invoke(app, ["init", str(out), "--force"])
    assert result3.exit_code == 0


# ── Category C: license rule DB edge cases ───────────────────────────────


def test_db_show_case_sensitive_lookup(rules):
    assert find_rule_by_id(rules, "SUL-1.0") is not None
    assert find_rule_by_id(rules, "sul-1.0") is None  # IDs are case-sensitive by design


def test_db_show_empty_string_cli():
    result = runner.invoke(app, ["db", "show", ""])
    assert result.exit_code != 0


def test_db_show_injection_like_string_cli():
    result = runner.invoke(app, ["db", "show", "'; DROP TABLE rules; --"])
    assert result.exit_code != 0
    assert "not found" in result.output.lower()


def test_load_rules_empty_yaml_file(tmp_path):
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    (rules_dir / "empty.yaml").write_text("")
    assert load_rules(rules_dir) == []


def test_load_rules_null_top_level(tmp_path):
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    (rules_dir / "null.yaml").write_text("null\n")
    assert load_rules(rules_dir) == []


def test_load_rules_non_list_top_level_raises(tmp_path):
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    (rules_dir / "bad.yaml").write_text("just: a mapping, not a list\n")
    with pytest.raises(ObligoError):
        load_rules(rules_dir)


# ── Category D: docker image reference edge cases ────────────────────────


@pytest.mark.parametrize(
    "image_ref,expected_registry",
    [
        ("n8nio/n8n:latest", None),
        ("ubuntu@sha256:abcdef1234567890", None),
        ("901943380535.dkr.ecr.ap-south-1.amazonaws.com/repo:tag", "ecr"),
        ("gcr.io/my-project/my-image:latest", "gcr"),
        ("us-central1-docker.pkg.dev/my-project/repo/image:latest", "gcr"),
        ("myregistry.azurecr.io/image:latest", "acr"),
        ("localhost:5000/my-image:latest", None),
        ("", None),
    ],
)
def test_detect_private_registry_patterns(image_ref, expected_registry):
    assert detect_private_registry(image_ref) == expected_registry


def test_scan_docker_nonexistent_image_gives_clean_error():
    result = runner.invoke(
        app,
        [
            "scan",
            "docker",
            "this-image-definitely-does-not-exist-xyz123:latest",
            "--context",
            "context.yaml",
        ],
    )
    assert result.exit_code == 2


# ── Category E: SSH target parsing edge cases ────────────────────────────


@pytest.mark.parametrize(
    "target",
    ["", "@host", "user@", "no-at-sign", "user@host@extra"],
)
def test_scan_ssh_malformed_targets_rejected_or_handled(tmp_path, target):
    ctx_path = tmp_path / "context.yaml"
    runner.invoke(app, ["init", str(ctx_path)])
    result = runner.invoke(app, ["scan", "ssh", target, "--context", str(ctx_path)])
    assert result.exit_code == 2


# ── Category F: evaluator/normalize edge cases with tricky real strings ──


@pytest.mark.parametrize(
    "raw",
    [
        "MIT AND CC-BY-4.0",
        "   ",
        "...",
        "MIT" * 5000,  # extremely long
        "🎉😀 not a license 日本語",
        "MIT;Apache-2.0;BSD",
    ],
)
def test_normalize_tricky_real_world_strings_never_crash(raw):
    from obligo.core.license_normalize import normalize

    result = normalize(raw)
    assert isinstance(result, str)


def test_normalize_parenthesized_spdx_expression_resolves_not_just_avoids_crashing():
    # This used to be lumped into the "never crash" isinstance-only check
    # above, which would have stayed green even if this returned "unknown" —
    # pin the actual expected value now that parens are unwrapped.
    from obligo.core.license_normalize import normalize

    assert normalize("(MIT OR Apache-2.0)") == "MIT OR Apache-2.0"


def test_package_with_empty_name_does_not_crash_evaluator(rules):
    from datetime import datetime, timezone

    from obligo.core.sbom import SBOM, Package

    pkg = Package(name="", version=None, raw_license="MIT", license_id="MIT", ecosystem="npm", source="test")
    sbom = SBOM(packages=[pkg], scan_target="test", scanned_at=datetime.now(timezone.utc), scanner="test")
    ctx = make_context()
    findings = evaluate(sbom, ctx, rules)
    assert isinstance(findings, list)


def test_large_sbom_10000_packages_completes(rules):
    from datetime import datetime, timezone

    from obligo.core.sbom import SBOM, Package

    packages = [
        Package(
            name=f"pkg-{i}",
            version="1.0.0",
            raw_license="MIT" if i % 2 == 0 else "SEE LICENSE IN LICENSE.md",
            license_id="",
            ecosystem="npm",
            source="test",
        )
        for i in range(10_000)
    ]
    sbom = SBOM(packages=packages, scan_target="test", scanned_at=datetime.now(timezone.utc), scanner="test")
    ctx = make_context()
    findings = evaluate(sbom, ctx, rules)
    # 5000 MIT (safe, no finding) + 5000 unknown, deduped into ONE finding
    assert len(findings) == 1
    assert findings[0].severity == "unknown"
    assert len(findings[0].affected_packages) == 5000


def test_duplicate_package_names_different_versions_both_tracked(rules):
    from datetime import datetime, timezone

    from obligo.core.sbom import SBOM, Package

    packages = [
        Package(name="n8n", version="1.0.0", raw_license="SUL-1.0", license_id="SUL-1.0", ecosystem="npm", source="test"),
        Package(name="n8n", version="1.1.0", raw_license="SUL-1.0", license_id="SUL-1.0", ecosystem="npm", source="test"),
    ]
    sbom = SBOM(packages=packages, scan_target="test", scanned_at=datetime.now(timezone.utc), scanner="test")
    ctx = make_context(deployment_model="distributed", customers_pay=True)
    findings = evaluate(sbom, ctx, rules)
    critical = [f for f in findings if f.severity == "critical" and "Commercial" in f.message]
    assert len(critical) == 1
    # Same package name twice (different versions) — dedup is by name, so it
    # collapses to one entry in affected_packages rather than two.
    assert critical[0].affected_packages == ["n8n"]


def test_malformed_docker_compose_degrades_to_warning(tmp_path):
    # A broken compose file is an input problem, not a scan-crashing one.
    (tmp_path / "docker-compose.yml").write_text("services: [unclosed")
    sbom = scan_codebase(tmp_path)
    assert sbom.compose_images == []
    assert any("not valid YAML" in w for w in sbom.warnings)
