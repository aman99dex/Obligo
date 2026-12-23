"""Package names come from the scanned project. They must not control the
terminal, inject CI commands or crash the report."""

import json
import os
import subprocess
import sys

from typer.testing import CliRunner

from obligo.cli import app
from obligo.reporter.terminal import clean

CONTEXT = "deployment_model: distributed\ncompany:\n  employee_count: 5\n  total_funding_usd: 1\n"


def _project(tmp_path, name, version="1"):
    (tmp_path / "context.yaml").write_text(CONTEXT)
    lock = {"lockfileVersion": 3, "packages": {"node_modules/x": {"name": name, "version": version, "license": "AGPL-3.0"}}}  # fmt: skip
    (tmp_path / "package-lock.json").write_text(json.dumps(lock), encoding="utf-8")
    return [
        "scan",
        "codebase",
        str(tmp_path),
        "--context",
        str(tmp_path / "context.yaml"),
        "--offline",
    ]


def test_clean():
    assert clean("a\x1b[2Jb") == "a\N{REPLACEMENT CHARACTER}[2Jb"
    assert clean("a\n::error::x") == "a : :error: :x"
    assert clean("a\u202eb") == "a\N{REPLACEMENT CHARACTER}b"  # right-to-left override
    assert clean("##[group]x") == "## [group]x"
    assert clean("@scope/pkg 1.0 (é 日本)") == "@scope/pkg 1.0 (é 日本)"


def test_report_has_no_control_characters_or_workflow_commands(tmp_path):
    args = _project(tmp_path, "evil\x1b[2J\x1b]8;;http://e\x07\n::stop-commands::t")
    result = CliRunner().invoke(app, args)
    assert "evil" in result.output
    assert "\x1b" not in result.output and "\x07" not in result.output
    assert "::stop-commands" not in result.output


def test_names_outside_the_console_encoding_do_not_crash(tmp_path):
    args = _project(tmp_path, "日本-pkg")
    env = {**os.environ, "PYTHONIOENCODING": "cp1252", "PYTHONUTF8": "0"}
    done = subprocess.run(
        [sys.executable, "-m", "obligo.cli", *args], capture_output=True, env=env, timeout=60
    )
    assert b"Traceback" not in done.stderr
    assert b"-pkg" in done.stdout


def test_integer_version_does_not_crash(tmp_path):
    result = CliRunner().invoke(app, [*_project(tmp_path, "a", version=3), "--fail-on", "critical"])
    assert result.exit_code == 1 and "AGPL-3.0" in result.output  # a finding, not a crash
