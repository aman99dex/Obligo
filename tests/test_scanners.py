"""
Scanner tests that mock subprocess.run with realistic external-tool output
instead of relying on whatever's actually installed on the test machine.
Without these, the JSON/CSV -> Package mapping logic in each scan_<tool>()
function is only exercised end-to-end against real tool output — a real bug
in that parsing (wrong field name, wrong join semantics) would need the
specific tool installed AND a specific package shape to ever surface, and
none of the existing tests would catch it.
"""

import json
import shutil
import subprocess
from pathlib import Path

from licenseguard.scanner.docker_image import scan_docker_image
from licenseguard.scanner.manifests import (
    scan_bundler,
    scan_cargo,
    scan_composer,
    scan_go,
    scan_npm,
    scan_nuget,
    scan_pip,
)


def _fake_run(stdout: str, returncode: int = 0):
    def run(cmd, **kwargs):
        return subprocess.CompletedProcess(cmd, returncode, stdout=stdout, stderr="")

    return run


def test_scan_npm_parses_scoped_packages_and_multi_license_arrays(tmp_path, monkeypatch):
    (tmp_path / "package.json").write_text(json.dumps({"name": "x", "version": "1.0.0"}))
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/license-checker")
    fake_output = json.dumps(
        {
            "@org/scoped-pkg@2.0.0": {"licenses": "MIT", "path": "/x/node_modules/@org/scoped-pkg"},
            "dual-license-pkg@1.0.0": {
                "licenses": ["MIT", "Apache-2.0"],
                "path": "/x/node_modules/dual-license-pkg",
            },
            "no-license-pkg@1.0.0": {"path": "/x/node_modules/no-license-pkg"},
        }
    )
    monkeypatch.setattr(subprocess, "run", _fake_run(fake_output))

    packages = {p.name: p for p in scan_npm(tmp_path)}

    assert packages["@org/scoped-pkg"].version == "2.0.0"
    assert packages["@org/scoped-pkg"].license_id == "MIT"
    assert packages["dual-license-pkg"].license_id == "MIT OR Apache-2.0"
    assert packages["no-license-pkg"].license_id == "NO-LICENSE-FOUND"
    assert all(p.ecosystem == "npm" for p in packages.values())


def test_scan_npm_soft_fails_on_tool_execution_error(tmp_path, monkeypatch):
    # A tool crashing/misconfigured shouldn't abort a whole monorepo scan —
    # consistent with go/cargo/bundler/composer/nuget's existing behavior.
    (tmp_path / "package.json").write_text(json.dumps({"name": "x", "version": "1.0.0"}))
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/license-checker")
    monkeypatch.setattr(subprocess, "run", _fake_run("", returncode=1))

    assert scan_npm(tmp_path) == []


def test_scan_pip_parses_realistic_pip_licenses_output(tmp_path, monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/pip-licenses")
    fake_output = json.dumps(
        [
            {"Name": "requests", "Version": "2.31.0", "License": "Apache 2.0"},
            {"Name": "some-agpl-pkg", "Version": "1.0.0", "License": "GNU Affero General Public License v3"},
            {"Name": "no-license-pkg", "Version": "0.1.0", "License": "UNKNOWN"},
        ]
    )
    monkeypatch.setattr(subprocess, "run", _fake_run(fake_output))

    packages = {p.name: p for p in scan_pip(tmp_path)}

    assert packages["requests"].license_id == "Apache-2.0"
    assert packages["some-agpl-pkg"].license_id == "AGPL-3.0"
    assert packages["no-license-pkg"].license_id == "NO-LICENSE-FOUND"


def test_scan_pip_soft_fails_on_tool_execution_error(tmp_path, monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/pip-licenses")
    monkeypatch.setattr(subprocess, "run", _fake_run("", returncode=1))

    assert scan_pip(tmp_path) == []


def test_scan_go_parses_module_paths_and_hashicorp_go_licenses_csv(tmp_path, monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/go-licenses")
    fake_output = (
        "github.com/hashicorp/consul,https://github.com/hashicorp/consul/blob/main/LICENSE,BUSL-1.1\n"
        "github.com/hashicorp/consul/api,https://github.com/hashicorp/consul/blob/main/api/LICENSE,MPL-2.0\n"
    )
    monkeypatch.setattr(subprocess, "run", _fake_run(fake_output))

    packages = {p.name: p for p in scan_go(tmp_path)}

    assert packages["github.com/hashicorp/consul/api"].raw_license == "MPL-2.0"
    assert all(p.ecosystem == "go" for p in packages.values())


def test_scan_docker_image_tags_binary_artifacts_as_os_ecosystem(monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/syft")
    syft_output = json.dumps(
        {
            "artifacts": [
                {
                    "name": "busybox",
                    "version": "1.36.1",
                    "type": "binary",
                    "licenses": [{"value": "GPL-2.0-only"}],
                    "locations": [{"path": "/bin/busybox"}],
                },
                {
                    "name": "libwmf",
                    "version": "0.2.12",
                    "type": "deb",
                    "licenses": [
                        {"value": "AGPL-3"},
                        {"value": "GD"},
                        {"value": "ISC"},
                        {"value": "LGPL-2"},
                    ],
                    "locations": [{"path": "/usr/share/doc/libwmf"}],
                },
                {
                    "name": "some-crate",
                    "version": "0.1.0",
                    "type": "rust-crate",
                    "licenses": [{"value": "MIT"}],
                    "locations": [{"path": "/app/some-crate"}],
                },
            ]
        }
    )

    def fake_run(cmd, **kwargs):
        return subprocess.CompletedProcess(cmd, 0, stdout=syft_output, stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)

    sbom = scan_docker_image("example/image:latest")
    packages = {p.name: p for p in sbom.packages}

    assert packages["busybox"].ecosystem == "os"
    assert packages["libwmf"].ecosystem == "os"
    assert "AGPL-3.0" in packages["libwmf"].license_id
    assert packages["some-crate"].ecosystem == "cargo"


def test_scan_cargo_parses_real_cargo_license_json_output(tmp_path, monkeypatch):
    # Captured verbatim from a real `cargo license --json` run against a
    # throwaway crate depending on serde.
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/cargo-license")
    fake_output = json.dumps(
        [
            {
                "name": "cargo_test_proj",
                "version": "0.1.0",
                "authors": None,
                "repository": None,
                "license": None,
                "license_file": None,
                "description": None,
            },
            {
                "name": "serde",
                "version": "1.0.228",
                "authors": "Erick Tryzelaar|David Tolnay",
                "repository": "https://github.com/serde-rs/serde",
                "license": "Apache-2.0 OR MIT",
                "license_file": None,
                "description": "A generic serialization/deserialization framework",
            },
        ]
    )
    monkeypatch.setattr(subprocess, "run", _fake_run(fake_output))

    packages = {p.name: p for p in scan_cargo(tmp_path)}

    assert packages["cargo_test_proj"].license_id == "NO-LICENSE-FOUND"
    assert packages["serde"].license_id == "Apache-2.0 OR MIT"
    assert all(p.ecosystem == "cargo" for p in packages.values())


def test_scan_bundler_handles_real_license_finder_exit_1_plus_banner(tmp_path, monkeypatch):
    # Captured verbatim from a real `license_finder --format json` run:
    # exits 1 (unapproved dependencies — the normal case for a first scan,
    # not a real failure) and prints a colored banner before the JSON line.
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/license_finder")
    fake_stdout = (
        "LicenseFinder::Bundler: is active for '/some/path'\n\n"
        "Dependencies that need approval:\n"
        '{"dependencies":[{"name":"bundler","version":"1.17.2","licenses":["MIT"]},'
        '{"name":"json","version":"2.1.0","licenses":["ruby"]}]}\n'
    )
    monkeypatch.setattr(subprocess, "run", _fake_run(fake_stdout, returncode=1))

    packages = {p.name: p for p in scan_bundler(tmp_path)}

    assert packages["bundler"].license_id == "MIT"
    assert packages["json"].raw_license == "ruby"
    assert all(p.ecosystem == "bundler" for p in packages.values())


def test_scan_composer_parses_documented_licenses_json_shape(tmp_path, monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/composer")
    fake_output = json.dumps(
        {
            "name": "acme/app",
            "version": "1.0.0",
            "license": ["MIT"],
            "dependencies": {
                "monolog/monolog": {"version": "2.9.1", "license": ["MIT"]},
                "symfony/dual-lib": {"version": "6.0.0", "license": ["MIT", "Apache-2.0"]},
            },
        }
    )
    monkeypatch.setattr(subprocess, "run", _fake_run(fake_output))

    packages = {p.name: p for p in scan_composer(tmp_path)}

    assert packages["monolog/monolog"].license_id == "MIT"
    assert packages["symfony/dual-lib"].license_id == "MIT OR Apache-2.0"
    assert all(p.ecosystem == "composer" for p in packages.values())


def test_scan_nuget_parses_dotnet_project_licenses_output(tmp_path, monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/dotnet-project-licenses")
    fake_entries = [
        {"PackageName": "Newtonsoft.Json", "PackageVersion": "13.0.3", "License": "MIT"},
        {
            "PackageName": "SomeLib",
            "PackageVersion": "1.0.0",
            "License": None,
            "LicenseUrl": "https://opensource.org/licenses/Apache-2.0",
        },
    ]

    def fake_run(cmd, **kwargs):
        out_dir = Path(cmd[cmd.index("--output-directory") + 1])
        filename = cmd[cmd.index("--filename") + 1]
        (out_dir / filename).write_text(json.dumps(fake_entries))
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)

    packages = {p.name: p for p in scan_nuget(tmp_path)}

    assert packages["Newtonsoft.Json"].license_id == "MIT"
    assert packages["SomeLib"].raw_license == "https://opensource.org/licenses/Apache-2.0"
    assert all(p.ecosystem == "nuget" for p in packages.values())
