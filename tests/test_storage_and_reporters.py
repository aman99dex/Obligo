"""Coverage for surfaces the original suite never exercised directly:
SQLite history, the HTML report, k8s pod-image extraction, and the remote
scanner's parsing helpers (via fake SSH clients — no network)."""

import json
from datetime import datetime, timezone

from obligo.core.evaluator import Finding, evaluate
from obligo.core.sbom import SBOM, Package
from obligo.license_db.loader import load_rules
from obligo.reporter.html import render_html
from obligo.scanner.process_list import _extract_images
from obligo.storage import list_scan_runs, record_scan
from tests.conftest import make_context


def _sbom(*packages: Package) -> SBOM:
    return SBOM(
        packages=list(packages),
        scan_target="test-target",
        scanned_at=datetime.now(timezone.utc),
        scanner="test",
    )


def _pkg(name="n8n", license_id="SUL-1.0"):
    return Package(
        name=name,
        version="1.0.0",
        raw_license=license_id,
        license_id=license_id,
        ecosystem="npm",
        source="test",
    )


def test_record_scan_and_list_roundtrip(tmp_path):
    db = tmp_path / "db.sqlite"
    ctx = make_context(deployment_model="distributed", customers_pay=True)
    sbom = _sbom(_pkg())
    findings = evaluate(sbom, ctx, load_rules())

    run_id = record_scan(sbom, ctx, findings, db_path=db)
    assert run_id

    runs = list_scan_runs(db_path=db)
    assert len(runs) == 1
    assert runs[0]["target"] == "test-target"
    assert runs[0]["total_packages"] == 1
    assert runs[0]["critical_count"] >= 1


def test_record_scan_same_context_reuses_context_row(tmp_path):
    db = tmp_path / "db.sqlite"
    ctx = make_context()
    record_scan(_sbom(), ctx, [], db_path=db)
    record_scan(_sbom(), ctx, [], db_path=db)
    runs = list_scan_runs(db_path=db)
    assert len(runs) == 2


def test_record_scan_tolerates_unexpected_severity(tmp_path):
    # A future severity value must not KeyError the counts.
    finding = Finding.model_construct(
        license_id="X",
        severity="catastrophic",
        message="m",
        affected_packages=["p"],
        rule_id="X",
        eligible_tiers=[],
        remediation=None,
        declared_licenses=[],
    )
    run_id = record_scan(_sbom(), make_context(), [finding], db_path=tmp_path / "db.sqlite")
    assert run_id


def test_render_html_contains_findings_and_limitations():
    ctx = make_context(deployment_model="distributed", customers_pay=True)
    sbom = _sbom(_pkg())
    findings = evaluate(sbom, ctx, load_rules())
    html = render_html(findings, sbom, ctx)
    assert "SUL-1.0" in html
    assert "n8n" in html
    # The limitations transparency block travels into the report.
    assert "limitation" in html.lower()


def test_k8s_extract_images_dedupes_and_includes_init_containers():
    pods = {
        "items": [
            {
                "spec": {
                    "containers": [{"image": "nginx:1.25"}, {"image": "redis:7.2"}],
                    "initContainers": [{"image": "busybox:1.36"}],
                }
            },
            {"spec": {"containers": [{"image": "nginx:1.25"}]}},
        ]
    }
    assert _extract_images(pods) == ["busybox:1.36", "nginx:1.25", "redis:7.2"]


class _FakeChannelFile:
    def __init__(self, payload: bytes):
        self._payload = payload

    def read(self) -> bytes:
        return self._payload


class _FakeSSHClient:
    """Maps command substrings to canned stdout, mimicking
    paramiko.SSHClient.exec_command's (stdin, stdout, stderr) triple."""

    def __init__(self, responses: dict[str, str]):
        self._responses = responses

    def exec_command(self, command: str, timeout: int | None = None):
        for needle, stdout in self._responses.items():
            if needle in command:
                return None, _FakeChannelFile(stdout.encode()), _FakeChannelFile(b"")
        return None, _FakeChannelFile(b""), _FakeChannelFile(b"")


def test_remote_system_packages_parses_dpkg_output():
    from obligo.scanner.remote import _system_packages

    client = _FakeSSHClient({"dpkg -l": "bash 5.1-2ubuntu1\ncoreutils 8.32-4.1ubuntu1\n"})
    packages = _system_packages(client)
    assert [(p.name, p.version) for p in packages] == [
        ("bash", "5.1-2ubuntu1"),
        ("coreutils", "8.32-4.1ubuntu1"),
    ]
    # dpkg records no licence; that is unknown, not "all rights reserved".
    assert all(p.ecosystem == "os" and p.license_id == "UNRECOGNIZED-LICENSE" for p in packages)


def test_remote_rpm_packages_carry_their_licence():
    from obligo.scanner.remote import _system_packages

    client = _FakeSSHClient({"rpm -qa": "bash 5.1.8 GPLv3+\nzlib 1.2.11 zlib and Boost\n"})
    packages = _system_packages(client)
    assert packages[0].license_id == "GPL-3.0"
    assert packages[1].raw_license == "zlib and Boost"


def test_remote_package_json_discovery_quotes_paths():
    from obligo.scanner.remote import _remote_package_json_files

    # The find output contains a path with a single quote — the fake client
    # only answers a correctly shlex-quoted cat, so a naive f-string quote
    # would get no output (and historically would have injected a command).
    evil_path = "/opt/app's/package.json"
    manifest = json.dumps(
        {"name": "app", "version": "1.0.0", "license": "MIT", "dependencies": {"lodash": "^4.0.0"}}
    )
    client = _FakeSSHClient(
        {
            "find /home": evil_path + "\n",
            "cat '/opt/app'\"'\"'s/package.json'": manifest,
        }
    )
    warnings = []
    packages = _remote_package_json_files(client, warnings)
    assert warnings == []
    names = {p.name for p in packages}
    assert names == {"app", "lodash"}


def test_remote_docker_images_stderr_precedence():
    from obligo.scanner.remote import _docker_images

    # "docker: command not found" on stderr → no docker, empty result (not a
    # DockerSkipped crash) regardless of clause-precedence bugs.
    class _StderrClient(_FakeSSHClient):
        def exec_command(self, command: str, timeout: int | None = None):
            return (
                None,
                _FakeChannelFile(b""),
                _FakeChannelFile(b"bash: docker: command not found\n"),
            )

    assert _docker_images(_StderrClient({}), "deploy") == []
