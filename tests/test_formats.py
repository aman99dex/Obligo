"""SARIF and CycloneDX output against the official schemas (tests/schemas/)."""

import json
from datetime import datetime, timezone
from pathlib import Path

import jsonschema
import pytest
from referencing import Registry, Resource

from obligo.core.evaluator import evaluate
from obligo.core.sbom import SBOM, Package
from obligo.reporter.html import render_html
from obligo.reporter.standards import render_cyclonedx, render_sarif
from tests.conftest import make_context

SCHEMAS = Path(__file__).parent / "schemas"


def load(name):
    return json.loads((SCHEMAS / name).read_text(encoding="utf-8"))


def validate(document, name):
    registry = Registry().with_resources(
        (f"http://cyclonedx.org/schema/{path.name}", Resource.from_contents(load(path.name)))
        for path in SCHEMAS.glob("*.schema.json")
    )
    schema = load(name)
    jsonschema.validators.validator_for(schema)(schema, registry=registry).validate(document)


def package(name, version, license_id, ecosystem="npm", source="web/package-lock.json", **extra):
    return Package(
        name=name, version=version, license_id=license_id, raw_license=license_id,
        ecosystem=ecosystem, source=source, **extra,
    )  # fmt: skip


@pytest.fixture
def sbom():
    return SBOM(
        packages=[
            package("@babel/core", "7.0.0", "MIT"),
            package("agpl lib+x", "1.0.0", "AGPL-3.0"),
            package("dual", "1", "MIT OR SUL-1.0"),
            package("half-known", "1", "MIT AND UNRECOGNIZED-LICENSE"),
            package("fair-code", "1", "SUL-1.0"),
            package("commons", "1", "Apache-2.0 AND Commons-Clause"),
            package("mystery", None, "UNRECOGNIZED-LICENSE"),
            package("com.google.guava:guava", "33.0.0-jre", "Apache-2.0", "maven", "pom.xml", dev=True),
            package("redis", "7.4.1", "UNRECOGNIZED-LICENSE", "docker", "redis:7.4.1"),
            package("[link=file:///etc/passwd]x[/link]", "1", "GPL-3.0"),
        ],
        scan_target="C:\\work\\my app",
        scanned_at=datetime.now(timezone.utc),
        scanner="test",
        warnings=["npm: 1 manifest(s) have no lockfile"],
    )  # fmt: skip


@pytest.fixture
def findings(sbom, rules):
    ctx = make_context(
        deployment_model="distributed", users_interact_over_network=True, source_is_proprietary=True
    )
    return evaluate(sbom, ctx, rules)


def test_cyclonedx_is_schema_valid(sbom):
    document = json.loads(render_cyclonedx(sbom))
    validate(document, "bom-1.5.schema.json")
    by_name = {c["name"]: c for c in document["components"]}
    assert by_name["@babel/core"]["purl"] == "pkg:npm/%40babel/core@7.0.0"
    assert (
        by_name["com.google.guava:guava"]["purl"] == "pkg:maven/com.google.guava/guava@33.0.0-jre"
    )
    assert by_name["dual"]["licenses"] == [{"expression": "MIT OR SUL-1.0"}]
    assert by_name["fair-code"]["licenses"] == [{"license": {"name": "SUL-1.0"}}]
    assert by_name["commons"]["licenses"] == [
        {"expression": "Apache-2.0 AND LicenseRef-Commons-Clause"}
    ]
    # Half an expression would claim something nobody established.
    assert "licenses" not in by_name["half-known"] and "licenses" not in by_name["mystery"]
    # The version decides, not the (missing) declared licence.
    assert by_name["redis"]["licenses"] == [{"expression": "LicenseRef-RSALv2 OR SSPL-1.0"}]


def test_sarif_is_schema_valid_and_every_result_has_a_location(findings, sbom):
    document = json.loads(render_sarif(findings, sbom))
    validate(document, "sarif-2.1.0.json")
    results = document["runs"][0]["results"]
    assert len(results) >= 3
    # GitHub code scanning silently drops results without one. 0.5.1 emitted
    # none, so uploads succeeded and showed nothing.
    uris = {r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in results}
    assert "web/package-lock.json" in uris
    assert all("\\" not in uri and not uri.startswith("/") for uri in uris)


def test_html_report_shows_warnings_and_is_not_clean(findings, sbom):
    html = render_html([], sbom, make_context())
    assert "SCAN INCOMPLETE" in html and "no lockfile" in html
    assert ">CLEAN<" not in html


def test_package_names_are_not_read_as_terminal_markup(findings, sbom):
    from rich.console import Console

    from obligo.reporter.terminal import render_terminal

    console = Console(record=True, width=300)
    render_terminal(findings, sbom.scan_target, console=console)
    assert "[link=file:///etc/passwd]x[/link]" in console.export_text()
