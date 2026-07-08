from typer.testing import CliRunner

from licenseguard.cli import app
from licenseguard.core.context import load_context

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
    result = runner.invoke(app, ["scan", "k8s", "--kubeconfig", "/nonexistent/kubeconfig", "--context", str(context)])
    assert result.exit_code == 2


def test_scan_ssh_unreachable_host_gives_clear_error(tmp_path):
    context = tmp_path / "context.yaml"
    runner.invoke(app, ["init", str(context)])
    result = runner.invoke(app, ["scan", "ssh", "user@nonexistent.invalid.host", "--context", str(context)])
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
