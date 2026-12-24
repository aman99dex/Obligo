from typer.testing import CliRunner

from obligo.cli import app
from obligo.core.context import load_context

runner = CliRunner()


def test_init_generates_valid_context_yaml(tmp_path):
    out = tmp_path / "context.yaml"
    result = runner.invoke(app, ["init", str(out)])
    assert result.exit_code == 0
    assert out.exists()
    load_context(out)  # should not raise


def test_db_list_runs_without_error():
    result = runner.invoke(app, ["db", "list"])
    assert result.exit_code == 0
    assert "SUL-1.0" in result.output


def test_db_show_unknown_id_exits_nonzero():
    result = runner.invoke(app, ["db", "show", "FAKE-1.0"])
    assert result.exit_code != 0


def test_scan_k8s_no_cluster_gives_clear_error(tmp_path):
    context = tmp_path / "context.yaml"
    runner.invoke(app, ["init", str(context)])
    result = runner.invoke(
        app, ["scan", "k8s", "--kubeconfig", "/nonexistent/kubeconfig", "--context", str(context)]
    )
    assert result.exit_code == 2


def test_scan_ssh_unreachable_host_gives_clear_error(tmp_path):
    context = tmp_path / "context.yaml"
    runner.invoke(app, ["init", str(context)])
    result = runner.invoke(
        app, ["scan", "ssh", "user@nonexistent.invalid.host", "--context", str(context)]
    )
    assert result.exit_code == 2
    assert "Could not reach" in result.output


def test_scan_ssh_rejects_password_with_value():
    result = runner.invoke(app, ["scan", "ssh", "user@host", "--password", "secret"])
    assert result.exit_code != 0


def test_scan_ssh_rejects_bad_target_format(tmp_path):
    context = tmp_path / "context.yaml"
    runner.invoke(app, ["init", str(context)])
    result = runner.invoke(app, ["scan", "ssh", "not-a-user-host", "--context", str(context)])
    assert result.exit_code == 2
    assert "must be in the form user@host" in result.output


def test_scan_codebase_strict_fails_on_incomplete_scan(tmp_path):
    # --strict: a manifest nothing could be read for must exit 2 instead of
    # reporting "no findings, exit 0".
    context = tmp_path / "context.yaml"
    runner.invoke(app, ["init", str(context)])
    project = tmp_path / "project"
    project.mkdir()
    (project / "package.json").write_text('{"dependencies": {"left-pad": "^1"}}')

    result = runner.invoke(
        app, ["scan", "codebase", str(project), "--context", str(context), "--strict"]
    )
    assert result.exit_code == 2

    # Without --strict the same scan stays exit 0 (warnings only).
    result = runner.invoke(app, ["scan", "codebase", str(project), "--context", str(context)])
    assert result.exit_code == 0


def test_scan_report_survives_broken_history_db(tmp_path, monkeypatch):
    # An unwritable ~/.obligo/db.sqlite must never destroy the report
    # of a scan that succeeded.
    import obligo.cli as cli_module

    def explode(*args, **kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(cli_module, "record_scan", explode)

    context = tmp_path / "context.yaml"
    runner.invoke(app, ["init", str(context)])
    project = tmp_path / "empty-project"
    project.mkdir()

    result = runner.invoke(app, ["scan", "codebase", str(project), "--context", str(context)])
    assert result.exit_code == 0
    assert "No packages found" in result.output


def test_scan_codebase_rejects_bad_fail_on_value(tmp_path):
    context = tmp_path / "context.yaml"
    runner.invoke(app, ["init", str(context)])
    project = tmp_path / "p"
    project.mkdir()
    result = runner.invoke(
        app,
        ["scan", "codebase", str(project), "--context", str(context), "--fail-on", "sometimes"],
    )
    assert result.exit_code == 2
    assert "fail-on" in result.output


def test_scan_codebase_rejects_malformed_policy_file(tmp_path):
    context = tmp_path / "context.yaml"
    runner.invoke(app, ["init", str(context)])
    project = tmp_path / "p"
    project.mkdir()
    bad_policy = tmp_path / "policy.yaml"
    bad_policy.write_text("waivers: [{rule_id: X}]\n")  # missing required `reason`
    result = runner.invoke(
        app,
        ["scan", "codebase", str(project), "--context", str(context), "--policy", str(bad_policy)],
    )
    assert result.exit_code == 2
    assert "Invalid policy file" in result.output


def test_scan_codebase_cyclonedx_output_is_valid_shape(tmp_path, monkeypatch):
    import json as _json
    import shutil as _shutil

    context = tmp_path / "context.yaml"
    runner.invoke(app, ["init", str(context)])
    project = tmp_path / "proj"
    project.mkdir()
    (project / "package.json").write_text('{"name": "x", "version": "1.0.0"}')
    (project / "package-lock.json").write_text(
        _json.dumps(
            {"lockfileVersion": 3, "packages": {"node_modules/@scope/lp": {"version": "1.3.0"}}}
        )
    )
    monkeypatch.setattr(_shutil, "which", lambda name: None)

    result = runner.invoke(
        app,
        [
            "scan",
            "codebase",
            str(project),
            "--context",
            str(context),
            "-f",
            "cyclonedx",
            "--offline",
        ],
    )
    doc = _json.loads(result.stdout)
    assert doc["bomFormat"] == "CycloneDX"
    assert doc["specVersion"] == "1.5"
    assert doc["components"][0]["name"] == "@scope/lp"
    assert doc["components"][0]["purl"] == "pkg:npm/%40scope/lp@1.3.0"
    # Unresolved license (offline): no licenses key rather than a fake id.
    assert "licenses" not in doc["components"][0]


def test_scan_codebase_sarif_output_is_valid_shape(tmp_path, monkeypatch):
    import json as _json
    import shutil as _shutil

    context = tmp_path / "context.yaml"
    runner.invoke(app, ["init", str(context)])
    project = tmp_path / "proj"
    project.mkdir()
    (project / "package.json").write_text('{"name": "x", "version": "1.0.0"}')
    (project / "package-lock.json").write_text(
        _json.dumps(
            {"lockfileVersion": 3, "packages": {"node_modules/mystery": {"version": "1.0.0"}}}
        )
    )
    monkeypatch.setattr(_shutil, "which", lambda name: None)

    result = runner.invoke(
        app,
        ["scan", "codebase", str(project), "--context", str(context), "-f", "sarif", "--offline"],
    )
    doc = _json.loads(result.stdout)
    assert doc["version"] == "2.1.0"
    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "Obligo"
    # The offline-unresolved license produces an unknown-severity finding →
    # SARIF "note" result referencing the package.
    assert any(r["ruleId"] == "unknown" for r in run["results"])


def test_terminal_report_can_be_written_to_a_file(tmp_path):
    context = tmp_path / "context.yaml"
    runner.invoke(app, ["init", str(context)])
    out = tmp_path / "report.txt"
    result = runner.invoke(
        app, ["scan", "codebase", str(tmp_path), "-c", str(context), "-o", str(out)]
    )
    assert result.exit_code == 0
    # Nothing to scan must not read like a clean result.
    assert "No packages found" in out.read_text(encoding="utf-8")
