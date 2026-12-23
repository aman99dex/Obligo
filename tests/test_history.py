"""Version-aware licences. Every boundary below was checked by hand against
the licence file in the release's git tag; the URL is in license_history.yaml."""

from datetime import date

import pytest

from obligo.core.evaluator import evaluate
from obligo.core.sbom import SBOM, Package
from obligo.license_db.history import _products, parse_version, release_license
from tests.conftest import make_context

TODAY = date(2026, 12, 1)


def licence(name, version, ecosystem="os"):
    package = Package(name=name, version=version, ecosystem=ecosystem, source="test")
    release = release_license(package, TODAY)
    return release and release.license_id


@pytest.mark.parametrize(
    ("name", "version", "expected"),
    [
        ("redis", "7.2.4", "BSD-3-Clause"),
        ("redis", "7.4.0", "RSALv2 OR SSPL-1.0"),
        ("redis", "8.0.0", "RSALv2 OR SSPL-1.0 OR AGPL-3.0"),
        ("redis-server", "5:7.0.15-1~deb12u1", "BSD-3-Clause"),
        ("elasticsearch", "7.10.2", "Apache-2.0 AND Elastic-1.0"),
        ("elasticsearch", "7.11.0", "Elastic-2.0 OR SSPL-1.0"),
        ("elasticsearch", "8.15.5", "Elastic-2.0 OR SSPL-1.0"),
        ("elasticsearch", "8.16.0", "Elastic-2.0 OR SSPL-1.0 OR AGPL-3.0"),
        ("mongodb-org-server", "7.0.14", "SSPL-1.0"),
        ("grafana", "7.5.17", "Apache-2.0"),
        ("grafana", "8.0.0", "AGPL-3.0"),
        ("terraform", "1.5.7", "MPL-2.0"),
        ("terraform", "1.6.0", "BUSL-1.1"),
        # Relicensed on three branches at once: a later version number is not
        # always the more restrictive one.
        ("vault", "1.13.12", "MPL-2.0"),
        ("vault", "1.13.13", "BUSL-1.1"),
        ("vault", "1.14.8", "MPL-2.0"),
        ("vault", "1.14.9", "BUSL-1.1"),
        ("vault", "1.15.0", "BUSL-1.1"),
        # Published more than four years ago / still inside its BSL term.
        ("cockroach", "19.2.0", "Apache-2.0"),
        ("cockroach", "24.3.0", "CockroachDB-Software-License"),
        # Not in the table, or not a public release.
        ("terraform", "v0.0.0-20231213175811-eba3240dae80", None),
        ("vault", "1.15.0+ent", None),
        ("terraform", None, None),
        ("bash", "5.2", None),
    ],
)
def test_release_licence(name, version, expected):
    assert licence(name, version) == expected


def test_same_name_in_another_ecosystem_is_a_different_package():
    assert licence("redis", "4.6.0", ecosystem="npm") is None


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("v1.2.3", (1, 2, 3, 0)),
        ("5:7.0.15-1~deb12u1", (7, 0, 15, 0)),
        ("7.4.1-alpine", (7, 4, 1, 0)),
        ("8", (8, 0, 0, 0)),
        ("latest", None),
        ("", None),
    ],
)
def test_parse_version(text, expected):
    assert parse_version(text) == expected


def test_bsl_release_converts_on_its_change_date():
    package = Package(name="cockroach", version="19.2.0", ecosystem="docker", source="test")
    entry = next(r for r in _products()["docker", "cockroach"]["releases"] if r["from"] == "19.2.0")
    changed = date.fromisoformat(entry["change_date"])
    before = release_license(
        package, changed.replace(day=changed.day) - (date(2, 1, 2) - date(2, 1, 1))
    )
    on_the_day = release_license(package, changed)
    assert before.license_id == "BUSL-1.1" and before.converted is None
    assert on_the_day.license_id == "Apache-2.0" and str(changed) in on_the_day.converted


def test_release_newer_than_the_table_keeps_the_licence_but_not_the_date():
    package = Package(name="terraform", version="99.0.0", ecosystem="docker", source="test")
    assert release_license(package, date(2099, 1, 1)).license_id == "BUSL-1.1"


def test_table_is_well_formed():
    for product in {id(p): p for p in _products().values()}.values():
        lows = [r["low"] for r in product["releases"]]
        assert lows == sorted(set(lows)), product["product"]
        for release in product["releases"]:
            assert release["low"] <= release["high"]
            assert release["source"].startswith("https://github.com/")
            if release["license"] == "BUSL-1.1":
                date.fromisoformat(release["change_date"])


def test_evaluator_prefers_the_release_over_declared_licence_and_name_rules(rules):
    ctx = make_context(deployment_model="saas", you_offer_as_managed_service=True)

    def findings(version):
        package = Package(
            name="redis",
            version=version,
            license_id="UNRECOGNIZED-LICENSE",
            ecosystem="os",
            source="t",
        )
        sbom = SBOM(
            packages=[package], scan_target="t", scanned_at="2026-01-01T00:00:00Z", scanner="t"
        )
        return evaluate(sbom, ctx, rules, today=TODAY)

    assert findings("7.2.4") == []
    critical = [f for f in findings("7.4.1") if f.severity == "critical"]
    assert {f.rule_id for f in critical} == {"RSALv2", "SSPL-1.0"}
    assert "redis/blob/7.4.0/LICENSE.txt" in critical[0].evidence[0]
    # 8.0 added AGPL-3.0, which allows a managed service.
    assert all(f.severity != "critical" for f in findings("8.0.0"))


@pytest.mark.parametrize(
    ("name", "version", "expected"),
    [
        # A pre-release can predate the licence of the release it leads to.
        ("redis", "8.0-rc1", "RSALv2 OR SSPL-1.0"),
        ("redis", "5:8.0~rc1-1~deb12", "RSALv2 OR SSPL-1.0"),
        ("terraform", "1.6.0-alpha20230719", "MPL-2.0"),
        ("terraform", "1.6.0-alpha20230816", "BUSL-1.1"),
        ("grafana", "8.0.0-beta1", "AGPL-3.0"),
        ("redis", "8.0-rc1-alpine", "RSALv2 OR SSPL-1.0"),  # the image's base is no part of it
        ("redis", "8.0-rc1-alpine3.21", "RSALv2 OR SSPL-1.0"),
        ("redis", "8.0-rc1-bookworm", "RSALv2 OR SSPL-1.0"),
        ("redis", "8.0-rc9-alpine", "UNRECOGNIZED-LICENSE"),
        ("terraform", "1.6.0-dev", "UNRECOGNIZED-LICENSE"),  # no such tag: not guessed
        ("terraform", "1.8.0-rc1", "BUSL-1.1"),  # the same licence on both sides
    ],
)
def test_prereleases_use_their_own_tag(name, version, expected):
    assert licence(name, version) == expected


@pytest.mark.parametrize(
    ("version", "day", "expected"),
    [
        ("23.11.1", date(2025, 11, 21), "FSL-1.0-ALv2"),
        ("23.11.1", date(2025, 11, 22), "Apache-2.0"),  # two years after its release
        ("24.1.0", date(2026, 1, 15), "FSL-1.0-ALv2"),
        ("24.1.0", date(2026, 1, 16), "Apache-2.0"),
        ("24.4.0", date(2026, 4, 1), "FSL-1.1-ALv2"),
        ("24.11.0", TODAY, "Apache-2.0"),
    ],
)
def test_fsl_version_and_conversion(version, day, expected):
    package = Package(name="sentry", version=version, ecosystem="pip", source="test")
    assert release_license(package, day).license_id == expected


def test_every_fsl_entry_has_a_conversion_date():
    entries = [e for p in _products().values() for e in p["releases"] if "FSL" in e["license"]]
    assert entries and all(e["change_date"] and e["change_license"] for e in entries)


@pytest.mark.parametrize(
    ("version", "day", "expected"),
    [
        # Its BSL.txt has a change date of its own: 2025-04-01.
        ("22.1.0-beta.1", TODAY, "Apache-2.0"),
        ("22.1.0-beta.1", date(2025, 1, 1), "BUSL-1.1"),
        # Not in the data: the licence is the one on both sides, the date is unknown.
        ("22.1.0-beta.99", TODAY, "BUSL-1.1"),
    ],
)
def test_prerelease_converts_on_the_date_in_its_own_licence_file(version, day, expected):
    package = Package(name="cockroachdb", version=version, ecosystem="os", source="test")
    assert release_license(package, day).license_id == expected
