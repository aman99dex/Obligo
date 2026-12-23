"""Image and SBOM-file scanning, with syft replaced by captured output."""

import json
import shutil
import subprocess
from datetime import datetime

import pytest

from obligo.core.context import Company, Context
from obligo.core.evaluator import evaluate
from obligo.core.license_normalize import UNRECOGNIZED_LICENSE
from obligo.core.sbom import SBOM, Package
from obligo.errors import ObligoError
from obligo.license_db.loader import load_rules
from obligo.scanner.codebase import fill_missing_licenses
from obligo.scanner.docker_image import scan_docker_image
from obligo.scanner.sbom_file import mark_third_party_programs, parse_purl, scan_sbom_file
from tests.conftest import make_context


def test_scan_docker_image_maps_types_and_joins_licences(monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/syft")
    syft_output = json.dumps(
        {
            "artifacts": [
                {
                    "name": "redis",
                    "version": "7.4.1",
                    "type": "binary",
                    "licenses": [],
                    "locations": [{"path": "/usr/local/bin/redis-server"}],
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
                {"name": ".redis-rundeps", "version": "2024", "type": "apk", "licenses": []},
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

    sbom = scan_docker_image("example/image:latest", online=False)
    packages = {p.name: p for p in sbom.packages}

    assert ".redis-rundeps" not in packages  # what `apk add --virtual` leaves behind
    assert packages["redis"].ecosystem == "os"
    assert packages["libwmf"].ecosystem == "os"
    assert "AGPL-3.0" in packages["libwmf"].license_id
    assert packages["some-crate"].ecosystem == "cargo"
    # Every file of a distro package's licence applies, so they are ANDed.
    assert " AND " in packages["libwmf"].license_id
    # syft not knowing a binary's licence is not proof that it has none.
    assert packages["redis"].license_id == "UNRECOGNIZED-LICENSE"


def test_go_binary_with_pseudo_version_takes_the_image_tag(monkeypatch):
    # Captured from `syft hashicorp/terraform:1.6.6`: the main module carries
    # a commit date, and the licence changed between 1.5 and 1.6.
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/syft")
    artifact = {
        "name": "github.com/hashicorp/terraform",
        "version": "v0.0.0-20231213175811-eba3240dae80",
        "type": "go-module",
        "licenses": [],
    }
    output = json.dumps({"artifacts": [artifact, {**artifact, "name": "github.com/x/y"}]})
    monkeypatch.setattr(
        subprocess, "run", lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, output, "")
    )
    packages = scan_docker_image("hashicorp/terraform:1.6.6", online=False).packages
    assert packages[0].version == "1.6.6"
    assert packages[1].version.startswith("v0.0.0-")
    artifact |= {"name": "github.com/grafana/grafana", "version": "UNKNOWN"}
    output = json.dumps({"artifacts": [artifact]})
    assert scan_docker_image("grafana/grafana:10.4.0", online=False).packages[0].version == "10.4.0"


def test_agpl_module_inside_a_published_program_is_not_your_library():
    # Running the unmodified Grafana image was critical: its binary contains
    # AGPL modules, and those looked like libraries of the user's product.
    def severities(main):
        packages = [
            Package(name=main, version="10.4.0", ecosystem="go", source="x", main_module=main),
            Package(name="github.com/grafana/tempo", raw_license="AGPL-3.0", ecosystem="go",
                    source="x", main_module=main),
        ]  # fmt: skip
        fill_missing_licenses(packages, online=False)
        mark_third_party_programs(packages)
        sbom = SBOM(packages=packages, scan_target="x", scanned_at=datetime.now(), scanner="x")
        context = Context(
            deployment_model="saas",
            company=Company(employee_count=5, total_funding_usd=1),
            users_interact_over_network=True,
            source_is_proprietary=True,
        )
        return {f.severity for f in evaluate(sbom, context, load_rules())}

    assert "critical" not in severities("github.com/grafana/grafana")
    assert "critical" in severities("github.com/acme/private-app")


@pytest.mark.parametrize(
    ("purl", "expected"),
    [
        ("pkg:npm/%40babel/core@7.0.0", ("npm", "@babel/core", "7.0.0")),
        ("pkg:npm/lodash@4.17.21?x=y#sub", ("npm", "lodash", "4.17.21")),
        ("pkg:maven/com.google.guava/guava@33.0.0-jre?type=jar", ("maven", "com.google.guava:guava", "33.0.0-jre")),
        ("pkg:golang/github.com/hashicorp/vault@v1.15.0", ("go", "github.com/hashicorp/vault", "v1.15.0")),
        ("pkg:deb/debian/bash@5.2.15-2%2Bb7?arch=amd64", ("os", "bash", "5.2.15-2+b7")),
        ("pkg:pypi/flask", ("pip", "flask", None)),
        ("pkg:generic/redis@7.4.1", None),
        ("not a purl", None),
    ],
)  # fmt: skip
def test_parse_purl(purl, expected):
    assert parse_purl(purl) == expected


def _scan(tmp_path, document):
    path = tmp_path / "bom.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return {p.name: p for p in scan_sbom_file(path, online=False).packages}


def test_cyclonedx_input(tmp_path):
    packages = _scan(
        tmp_path,
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [
                {
                    "type": "library", "name": "core", "group": "@babel", "version": "7.0.0",
                    "purl": "pkg:npm/%40babel/core@7.0.0", "licenses": [{"license": {"id": "MIT"}}],
                    "components": [{
                        "type": "library", "name": "nested", "version": "1", "purl": "pkg:npm/nested@1",
                        "licenses": [{"expression": "MIT OR GPL-2.0-only"}],
                    }],
                },
                {"type": "operating-system", "name": "debian"},
                {"type": "application", "name": "redis", "version": "7.4.1"},
            ],
        },
    )  # fmt: skip
    assert packages["@babel/core"].license_id == "MIT"
    assert packages["nested"].license_id == "MIT OR GPL-2.0"
    assert packages["redis"].ecosystem == "docker"
    assert "debian" not in packages


def test_spdx_input_ignores_the_described_root_and_noassertion(tmp_path):
    def entry(spdx_id, name, declared, concluded="NOASSERTION"):
        return {
            "SPDXID": spdx_id, "name": name, "versionInfo": "1.0",
            "licenseDeclared": declared, "licenseConcluded": concluded,
            "externalRefs": [{"referenceType": "purl", "referenceLocator": f"pkg:pypi/{name}@1.0"}],
        }  # fmt: skip

    packages = _scan(
        tmp_path,
        {
            "spdxVersion": "SPDX-2.3",
            "packages": [
                entry("SPDXRef-root", "my-app", "NOASSERTION"),
                entry("SPDXRef-a", "a", "MIT"),
                entry("SPDXRef-b", "b", "MIT", concluded="GPL-3.0-only"),
                entry("SPDXRef-c", "c", "NOASSERTION"),
            ],
            "relationships": [
                {"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES",
                 "relatedSpdxElement": "SPDXRef-root"},
            ],
        },
    )  # fmt: skip
    assert {n: p.license_id for n, p in packages.items()} == {
        "a": "MIT", "b": "GPL-3.0", "c": "UNRECOGNIZED-LICENSE",
    }  # fmt: skip


@pytest.mark.parametrize(
    "content",
    ["<bom/>", "[]", '{"a": 1}', '{"bomFormat": "CycloneDX", "components": [{"licenses": 3}]}'],
)
def test_unusable_sbom_is_a_clean_error(tmp_path, content):
    path = tmp_path / "bom.json"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(ObligoError):
        scan_sbom_file(path, online=False)


@pytest.mark.parametrize(
    "component",
    [
        {"type": "library", "purl": "pkg:conan/q@1"},
        {"type": "library", "purl": "pkg:cocoapods/q@1"},
        {"type": "library"},
        {"type": "framework"},
    ],
)
def test_library_without_a_supported_purl_is_still_a_library(tmp_path, component):
    component = {
        "name": "q",
        "version": "1",
        "licenses": [{"license": {"id": "GPL-3.0"}}],
        **component,
    }
    context = make_context(deployment_model="distributed")

    def severity(**changes):
        document = {"bomFormat": "CycloneDX", "components": [component | changes]}
        packages = list(_scan(tmp_path, document).values())
        sbom = SBOM(packages=packages, scan_target="t", scanned_at=datetime.now(), scanner="t")
        return evaluate(sbom, context, load_rules())[0].severity

    assert severity() == "critical"
    assert severity(type="application") == "warning"


def test_integer_version_in_an_sbom(tmp_path):
    component = {"type": "library", "name": "q", "version": 3}
    packages = _scan(tmp_path, {"bomFormat": "CycloneDX", "components": [component]})
    assert packages["q"].version == "3"


def test_package_from_a_private_registry_is_not_looked_up(tmp_path, monkeypatch):
    from obligo.scanner import registry

    monkeypatch.setattr(registry, "fetch", lambda url: pytest.fail(f"asked {url}"))
    path = tmp_path / "bom.json"
    component = {"type": "library", "name": "q", "version": "1", "purl": "pkg:npm/q@1?repository_url=https://npm.corp"}  # fmt: skip
    path.write_text(json.dumps({"bomFormat": "CycloneDX", "components": [component]}))
    assert scan_sbom_file(path, online=True).packages[0].license_id == UNRECOGNIZED_LICENSE
