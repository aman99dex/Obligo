from datetime import datetime, timezone

import pytest

from obligo.core.evaluator import evaluate
from obligo.core.license_normalize import UNRECOGNIZED_LICENSE
from obligo.core.sbom import SBOM, Package
from obligo.core.severity import SEVERITY_ORDER
from tests.conftest import make_context


def make_sbom(*packages: Package) -> SBOM:
    return SBOM(
        packages=list(packages),
        scan_target="test",
        scanned_at=datetime.now(timezone.utc),
        scanner="test",
    )


def pkg(name, license_id, version="1.0.0", ecosystem="npm") -> Package:
    return Package(
        name=name,
        version=version,
        raw_license=license_id,
        license_id=license_id,
        ecosystem=ecosystem,
        source="test",
    )


def test_sul_distributed_and_paid_is_critical(rules):
    ctx = make_context(deployment_model="distributed", customers_pay=True)
    sbom = make_sbom(pkg("n8n", "SUL-1.0"))
    findings = evaluate(sbom, ctx, rules)
    assert any(f.severity == "critical" and f.rule_id == "SUL-1.0" for f in findings)


def test_sul_internal_is_safe(rules):
    ctx = make_context(deployment_model="internal", customers_pay=True)
    sbom = make_sbom(pkg("n8n", "SUL-1.0"))
    findings = evaluate(sbom, ctx, rules)
    assert all(f.rule_id != "SUL-1.0" for f in findings)


@pytest.mark.parametrize("deployment_model", ["internal", "saas", "distributed", "embedded"])
def test_mit_always_safe_across_all_deployment_models(rules, deployment_model):
    ctx = make_context(deployment_model=deployment_model, customers_pay=True)
    sbom = make_sbom(pkg("express", "MIT"))
    findings = evaluate(sbom, ctx, rules)
    assert findings == []


def test_agpl_saas_and_proprietary_is_critical(rules):
    ctx = make_context(
        deployment_model="saas", users_interact_over_network=True, source_is_proprietary=True
    )
    sbom = make_sbom(pkg("some-agpl-tool", "AGPL-3.0"))
    findings = evaluate(sbom, ctx, rules)
    assert any(f.severity == "critical" and f.rule_id == "AGPL-3.0" for f in findings)


def test_agpl_not_triggered_when_not_network_interactive(rules):
    ctx = make_context(
        deployment_model="saas", users_interact_over_network=False, source_is_proprietary=True
    )
    sbom = make_sbom(pkg("some-agpl-tool", "AGPL-3.0"))
    findings = evaluate(sbom, ctx, rules)
    assert findings == []


def test_unknown_license_produces_unknown_severity_finding(rules):
    ctx = make_context()
    sbom = make_sbom(pkg("mystery-pkg", UNRECOGNIZED_LICENSE))
    findings = evaluate(sbom, ctx, rules)
    assert any(f.severity == "unknown" for f in findings)


def test_no_license_found_is_distinct_from_unrecognized_license(rules):
    # A package with no declared license at all gets the dedicated
    # NO-LICENSE-FOUND rule (context-driven severity), not the generic
    # "unknown" bucket reserved for declared-but-unrecognized strings.
    ctx = make_context(deployment_model="internal")
    sbom = make_sbom(pkg("no-license-pkg", "NO-LICENSE-FOUND"))
    findings = evaluate(sbom, ctx, rules)
    assert any(f.rule_id == "NO-LICENSE-FOUND" and f.severity == "warning" for f in findings)
    assert all(f.rule_id != "unknown" for f in findings)


def test_no_license_found_escalates_to_critical_under_distribution(rules):
    ctx = make_context(deployment_model="distributed", customers_pay=True)
    sbom = make_sbom(pkg("no-license-pkg", "NO-LICENSE-FOUND"))
    findings = evaluate(sbom, ctx, rules)
    assert any(f.rule_id == "NO-LICENSE-FOUND" and f.severity == "critical" for f in findings)


def test_no_declared_license_end_to_end_produces_no_license_found(rules):
    # A package whose raw_license is None (the shape npm/cargo/syft actually
    # report when nothing is declared) must reach the same NO-LICENSE-FOUND
    # rule via normalize(), not just when the id is hand-set in a test.
    ctx = make_context(deployment_model="saas", customers_pay=True)
    pkg_no_license = Package(
        name="mystery-pkg",
        version="1.0.0",
        raw_license=None,
        license_id="",
        ecosystem="npm",
        source="test",
    )
    sbom = make_sbom(pkg_no_license)
    findings = evaluate(sbom, ctx, rules)
    assert any(f.rule_id == "NO-LICENSE-FOUND" and f.severity == "critical" for f in findings)


def test_lgpl_produces_warning_not_critical(rules):
    ctx = make_context(source_is_proprietary=True, you_distribute_modified_version=True)
    sbom = make_sbom(pkg("some-lgpl-lib", "LGPL-2.1"))
    findings = evaluate(sbom, ctx, rules)
    matching = [f for f in findings if f.rule_id == "LGPL-2.1"]
    assert len(matching) == 1
    assert matching[0].severity == "warning"


def test_mpl_produces_info_not_critical(rules):
    ctx = make_context(you_distribute_modified_version=True)
    sbom = make_sbom(pkg("some-mpl-lib", "MPL-2.0"))
    findings = evaluate(sbom, ctx, rules)
    matching = [f for f in findings if f.rule_id == "MPL-2.0"]
    assert len(matching) == 1
    assert matching[0].severity == "info"


def test_dedup_groups_identical_violations_across_packages(rules):
    ctx = make_context(deployment_model="distributed", customers_pay=True)
    sbom = make_sbom(
        pkg("n8n", "SUL-1.0"),
        pkg("n8n-nodes-base", "SUL-1.0"),
        pkg("n8n-core", "SUL-1.0"),
    )
    findings = evaluate(sbom, ctx, rules)
    critical = [
        f for f in findings if f.severity == "critical" and "Commercial Distribution" in f.message
    ]
    assert len(critical) == 1
    assert set(critical[0].affected_packages) == {"n8n", "n8n-nodes-base", "n8n-core"}


def test_dedup_does_not_merge_different_severities_of_same_rule(rules):
    ctx = make_context(deployment_model="distributed", customers_pay=True, customers_see_ui=True)
    sbom = make_sbom(pkg("n8n", "SUL-1.0"))
    findings = evaluate(sbom, ctx, rules)
    sul_findings = [f for f in findings if f.rule_id == "SUL-1.0"]
    # Both the §7 distribution violation and the OEM/Embed violation should fire
    # as two distinct findings (different messages), not merged into one.
    assert len(sul_findings) == 2


def test_tier_eligibility_startup_tier_included_when_company_qualifies(rules):
    ctx = make_context(deployment_model="distributed", customers_pay=True)
    sbom = make_sbom(pkg("n8n", "SUL-1.0"))
    findings = evaluate(sbom, ctx, rules)
    critical = [
        f for f in findings if f.rule_id == "SUL-1.0" and "Commercial Distribution" in f.message
    ][0]
    assert "Startup" in critical.eligible_tiers


def test_tier_eligibility_excludes_startup_when_over_employee_threshold(rules):
    from obligo.core.context import Company, Context

    ctx = Context(
        deployment_model="distributed",
        customers_pay=True,
        company=Company(employee_count=50, total_funding_usd=1_000_000),
    )
    sbom = make_sbom(pkg("n8n", "SUL-1.0"))
    findings = evaluate(sbom, ctx, rules)
    critical = [
        f for f in findings if f.rule_id == "SUL-1.0" and "Commercial Distribution" in f.message
    ][0]
    assert "Startup" not in critical.eligible_tiers
    assert "Business" in critical.eligible_tiers


def test_bsl_triggered_only_when_competing(rules):
    ctx_not_competing = make_context(you_compete_with_vendor=False)
    sbom = make_sbom(pkg("terraform", "BUSL-1.1"))
    assert {f.severity for f in evaluate(sbom, ctx_not_competing, rules)} == {"info"}

    ctx_competing = make_context(you_compete_with_vendor=True)
    findings = evaluate(sbom, ctx_competing, rules)
    assert any(f.severity == "critical" and f.rule_id == "BUSL-1.1" for f in findings)


def test_sspl_fires_for_a_managed_service_not_for_an_app_using_the_database(rules):
    # MongoDB's FAQ: "There is no copyleft condition for other SaaS
    # applications that use MongoDB as a database." 0.5.1 called every
    # proprietary SaaS backed by MongoDB critical.
    app = dict(
        deployment_model="saas", users_interact_over_network=True, source_is_proprietary=True
    )
    sbom = make_sbom(pkg("mongodb-org-server", "unknown", ecosystem="os"))
    assert all(f.rule_id != "SSPL-1.0" for f in evaluate(sbom, make_context(**app), rules))

    findings = evaluate(sbom, make_context(**app, you_offer_as_managed_service=True), rules)
    assert any(f.severity == "critical" and f.rule_id == "SSPL-1.0" for f in findings)


def test_agpl_program_is_critical_only_when_modified_library_always(rules):
    # Section 13 starts "if you modify the Program". Running Grafana next to a
    # SaaS product is not that; importing an AGPL library into it is.
    saas = dict(
        deployment_model="saas", users_interact_over_network=True, source_is_proprietary=True
    )
    server = make_sbom(pkg("some-agpl-server", "AGPL-3.0", ecosystem="os"))
    library = make_sbom(pkg("some-agpl-lib", "AGPL-3.0", ecosystem="npm"))
    assert all(f.severity != "critical" for f in evaluate(server, make_context(**saas), rules))
    modified = make_context(
        **saas, you_distribute_modified_version=True, modified_packages=["some-agpl-server"]
    )
    assert any(f.severity == "critical" for f in evaluate(server, modified, rules))
    assert any(f.severity == "critical" for f in evaluate(library, make_context(**saas), rules))


def test_dev_only_package_is_judged_as_internal_use(rules):
    ctx = make_context(
        deployment_model="distributed", source_is_proprietary=True, users_interact_over_network=True
    )
    tool = pkg("agpl-linter", "AGPL-3.0", ecosystem="npm")
    assert any(f.severity == "critical" for f in evaluate(make_sbom(tool), ctx, rules))
    tool.dev = True
    assert all(f.severity != "critical" for f in evaluate(make_sbom(tool), ctx, rules))


def test_redis_managed_service_is_critical_even_with_no_license_string(rules):
    # syft reports empty licenses[] for the compiled redis binary — this
    # rule must still catch it via package-name matching alone. The binary
    # surfaces as ecosystem "os" (syft's binary/apk/deb types).
    ctx = make_context(deployment_model="saas", you_offer_as_managed_service=True)
    sbom = make_sbom(pkg("redis", "unknown", ecosystem="os"))
    findings = evaluate(sbom, ctx, rules)
    assert any(f.severity == "critical" and f.rule_id == "RSALv2-OR-SSPLv1" for f in findings)


def test_redis_npm_client_library_is_not_flagged_as_the_server(rules):
    # npm's `redis` package is the MIT-licensed Node client, not the
    # RSAL/SSPL server — the name pattern must not cross ecosystems.
    ctx = make_context(deployment_model="saas", you_offer_as_managed_service=True)
    sbom = make_sbom(pkg("redis", "MIT", ecosystem="npm"))
    findings = evaluate(sbom, ctx, rules)
    assert all(f.rule_id != "RSALv2-OR-SSPLv1" for f in findings)


def test_npm_consul_client_is_not_swept_into_bsl(rules):
    # npm's `consul` is an MIT client library for Consul, not HashiCorp's
    # BUSL-1.1 server — previously a false critical under a competing context.
    ctx = make_context(you_compete_with_vendor=True)
    sbom = make_sbom(pkg("consul", "MIT", ecosystem="npm"))
    findings = evaluate(sbom, ctx, rules)
    assert all(f.rule_id != "BUSL-1.1" for f in findings)


def test_declared_bsl_license_string_matches_rule_regardless_of_name(rules):
    # A package that DECLARES BUSL-1.1 must reach the BSL rule even though
    # its name matches no package_pattern — historically name-scoped rules
    # were unreachable by license string and this degraded to info-level
    # "uncatalogued".
    ctx = make_context(you_compete_with_vendor=True)
    sbom = make_sbom(pkg("some-random-fork", "BUSL-1.1", ecosystem="pip"))
    findings = evaluate(sbom, ctx, rules)
    assert any(f.severity == "critical" and f.rule_id == "BUSL-1.1" for f in findings)


def test_redis_internal_use_is_safe(rules):
    ctx = make_context(deployment_model="internal")
    sbom = make_sbom(pkg("redis", "unknown"))
    findings = evaluate(sbom, ctx, rules)
    assert all(f.rule_id != "RSALv2-OR-SSPLv1" for f in findings)


def test_elastic_two_conditions_are_ored_not_anded(rules):
    ctx_compete = make_context(
        deployment_model="saas", you_compete_with_elastic=True, you_offer_as_managed_service=False
    )
    sbom = make_sbom(pkg("elasticsearch", "Elastic-2.0"))
    assert any(f.severity == "critical" for f in evaluate(sbom, ctx_compete, rules))

    ctx_managed = make_context(
        deployment_model="saas", you_compete_with_elastic=False, you_offer_as_managed_service=True
    )
    assert any(f.severity == "critical" for f in evaluate(sbom, ctx_managed, rules))


def test_bsl_matches_go_module_path_reported_by_syft(rules):
    # syft reports Go packages by full module path, e.g.
    # "github.com/hashicorp/terraform" — the bare "terraform" pattern alone
    # would never match this, silently missing every real Terraform image scan.
    ctx = make_context(you_compete_with_vendor=True)
    sbom = make_sbom(pkg("github.com/hashicorp/terraform", "unknown", "v1.6.6", ecosystem="go"))
    findings = evaluate(sbom, ctx, rules)
    assert any(f.severity == "critical" and f.rule_id == "BUSL-1.1" for f in findings)


def test_bsl_does_not_match_sibling_hashicorp_packages(rules):
    # A different HashiCorp package under a separate license (MPL-2.0 in
    # reality) must not be swept up by an overly broad glob.
    ctx = make_context(you_compete_with_vendor=True)
    sbom = make_sbom(pkg("github.com/hashicorp/terraform-plugin-go", "unknown", ecosystem="go"))
    findings = evaluate(sbom, ctx, rules)
    assert all(f.rule_id != "BUSL-1.1" for f in findings)


def test_bsl_excludes_consul_api_sibling_package(rules):
    # consul/api is a separate MPL-2.0 module in the BSL repository. An early
    # glob ("*/hashicorp/consul/*") swept it into BSL, a false critical in
    # real scans of grafana, prometheus, influxdb and traefik.
    ctx = make_context(you_compete_with_vendor=True, you_distribute_modified_version=True)
    sbom = make_sbom(pkg("github.com/hashicorp/consul/api", "MPL-2.0", ecosystem="go"))
    findings = evaluate(sbom, ctx, rules)
    assert all(f.rule_id != "BUSL-1.1" for f in findings)
    assert any(f.rule_id == "MPL-2.0" for f in findings)


def test_vendored_license_always_warns_regardless_of_context(rules):
    vendored_pkg = Package(
        name="vendored:src/thirdparty/lib.py",
        version=None,
        raw_license="GPL-3.0-only",
        license_id="GPL-3.0",
        ecosystem="vendored",
        source="test",
        path="src/thirdparty/lib.py",
    )
    sbom = make_sbom(vendored_pkg)

    # Even under an internal-only context (where a normal GPL-3.0 package
    # wouldn't trigger anything), the vendored/undeclared detection must
    # still surface for manual review.
    ctx = make_context(deployment_model="internal")
    findings = evaluate(sbom, ctx, rules)
    assert any(f.severity == "warning" and f.rule_id == "scancode-text-detection" for f in findings)


def test_os_package_not_flagged_gpl_without_override(rules):
    # The core bug fix: a base-OS GPL package (e.g. busybox inside a Docker
    # image) must NOT be flagged just because you_distribute_modified_version
    # is globally true for the software you actually forked.
    ctx = make_context(source_is_proprietary=True, you_distribute_modified_version=True)
    sbom = make_sbom(pkg("busybox", "GPL-2.0", ecosystem="os"))
    findings = evaluate(sbom, ctx, rules)
    assert all(f.rule_id != "GPL-2.0" for f in findings)


def test_os_package_flagged_gpl_when_explicitly_in_modified_packages(rules):
    ctx = make_context(
        source_is_proprietary=True,
        you_distribute_modified_version=True,
        modified_packages=["busybox"],
    )
    sbom = make_sbom(pkg("busybox", "GPL-2.0", ecosystem="os"))
    findings = evaluate(sbom, ctx, rules)
    assert any(f.rule_id == "GPL-2.0" and f.severity == "critical" for f in findings)


def test_os_package_flagged_gpl_when_matching_glob_pattern(rules):
    ctx = make_context(
        source_is_proprietary=True,
        you_distribute_modified_version=True,
        modified_packages=["busybox*"],
    )
    sbom = make_sbom(pkg("busybox-binsh", "GPL-2.0", ecosystem="os"))
    findings = evaluate(sbom, ctx, rules)
    assert any(f.rule_id == "GPL-2.0" and f.severity == "critical" for f in findings)


def test_non_os_package_unaffected_by_new_logic(rules):
    # npm/pip/go packages keep the old global behavior — only OS-ecosystem
    # packages get the conservative default.
    ctx = make_context(source_is_proprietary=True, you_distribute_modified_version=True)
    sbom = make_sbom(pkg("some-gpl-lib", "GPL-2.0", ecosystem="npm"))
    findings = evaluate(sbom, ctx, rules)
    assert any(f.rule_id == "GPL-2.0" and f.severity == "critical" for f in findings)


def test_os_package_unaffected_when_global_flag_is_false(rules):
    ctx = make_context(source_is_proprietary=True, you_distribute_modified_version=False)
    sbom = make_sbom(pkg("busybox", "GPL-2.0", ecosystem="os"))
    findings = evaluate(sbom, ctx, rules)
    assert all(f.rule_id != "GPL-2.0" for f in findings)


def test_n8n_still_critical_with_explicit_modified_packages_override(rules):
    # No true-positive regression: n8n itself is npm-ecosystem (not "os"),
    # so it was never affected by the bug — but confirm it still works
    # correctly alongside the new modified_packages field being set.
    ctx = make_context(
        deployment_model="distributed", customers_pay=True, modified_packages=["n8n*"]
    )
    sbom = make_sbom(pkg("n8n", "SUL-1.0", ecosystem="npm"))
    findings = evaluate(sbom, ctx, rules)
    assert any(f.rule_id == "SUL-1.0" and f.severity == "critical" for f in findings)


def test_mixed_ecosystem_sbom_only_flags_appropriately(rules):
    ctx = make_context(
        deployment_model="distributed",
        customers_pay=True,
        source_is_proprietary=True,
        you_distribute_modified_version=True,
        modified_packages=["n8n*"],
    )
    sbom = make_sbom(
        pkg("n8n", "SUL-1.0", ecosystem="npm"),
        pkg("busybox", "GPL-2.0", ecosystem="os"),
        pkg("bash", "GPL-3.0", ecosystem="os"),
        pkg("some-other-lib", "GPL-2.0", ecosystem="npm"),
    )
    findings = evaluate(sbom, ctx, rules)
    critical_rule_ids = {f.rule_id for f in findings if f.severity == "critical"}
    # Only n8n counts as modified, so the distro programs are plain
    # aggregation. The npm GPL library is critical even unmodified.
    assert "SUL-1.0" in critical_rule_ids
    assert "GPL-3.0" not in critical_rule_ids
    by_severity = {f.severity: f.affected_packages for f in findings if f.rule_id == "GPL-2.0"}
    assert by_severity == {"critical": ["some-other-lib"], "warning": ["busybox"]}


def test_compound_or_license_with_clean_branch_is_info(rules):
    # "MIT OR GPL-2.0" is a genuine SPDX choice: the user may elect MIT and
    # owe nothing under GPL. A full-severity critical here is a false
    # positive, but the choice stays visible, because someone has to make it.
    ctx = make_context(
        deployment_model="distributed",
        source_is_proprietary=True,
        you_distribute_modified_version=True,
    )
    sbom = make_sbom(pkg("dual-licensed-lib", "MIT OR GPL-2.0"))
    findings = evaluate(sbom, ctx, rules)
    gpl2 = next((f for f in findings if f.rule_id == "GPL-2.0"), None)
    assert gpl2 is not None
    assert gpl2.severity == "info"
    assert "Also offered under MIT" in gpl2.message
    assert "dual-licensed-lib" in gpl2.affected_packages


def test_compound_or_license_with_no_clean_branch_fires_full_severity(rules):
    # "GPL-2.0 OR GPL-3.0" — every branch violates under a distributed
    # modified proprietary context, so there is nothing to elect and the
    # finding keeps its real severity.
    ctx = make_context(
        deployment_model="distributed",
        source_is_proprietary=True,
        you_distribute_modified_version=True,
    )
    sbom = make_sbom(pkg("gpl-either-way-lib", "GPL-2.0 OR GPL-3.0"))
    findings = evaluate(sbom, ctx, rules)
    assert any(f.rule_id == "GPL-2.0" and f.severity == "critical" for f in findings)
    assert any(f.rule_id == "GPL-3.0" and f.severity == "critical" for f in findings)


def test_and_license_fires_full_severity_despite_safe_component(rules):
    # "MIT AND GPL-2.0" means BOTH licenses apply — the MIT half is not an
    # electable escape hatch and must not downgrade the GPL obligation.
    ctx = make_context(
        deployment_model="distributed",
        source_is_proprietary=True,
        you_distribute_modified_version=True,
    )
    sbom = make_sbom(pkg("mixed-and-lib", "MIT AND GPL-2.0"))
    findings = evaluate(sbom, ctx, rules)
    gpl2 = next((f for f in findings if f.rule_id == "GPL-2.0"), None)
    assert gpl2 is not None
    assert gpl2.severity == "critical"


def test_or_branch_with_uncatalogued_license_is_not_provably_clean(rules):
    # "GPL-2.0 OR SomeObscureLicense" — the alternative branch is not in the
    # rules DB, so it can't be elected as provably clean and the GPL finding
    # keeps full severity.
    ctx = make_context(
        deployment_model="distributed",
        source_is_proprietary=True,
        you_distribute_modified_version=True,
    )
    sbom = make_sbom(pkg("murky-dual-lib", "GPL-2.0 OR Murky-1.0"))
    findings = evaluate(sbom, ctx, rules)
    gpl2 = next((f for f in findings if f.rule_id == "GPL-2.0"), None)
    assert gpl2 is not None
    assert gpl2.severity == "critical"


def test_compound_license_id_with_all_safe_components_stays_safe(rules):
    ctx = make_context(deployment_model="distributed", source_is_proprietary=True)
    sbom = make_sbom(pkg("mit-or-apache-lib", "MIT OR Apache-2.0"))
    findings = evaluate(sbom, ctx, rules)
    assert all(f.severity != "critical" for f in findings)


def test_unmodified_gpl_library_vs_program_in_a_distributed_product(rules):
    # FSF: linking makes one combined work; two programs on one disk do not.
    ctx = make_context(deployment_model="distributed", source_is_proprietary=True)

    def severity(ecosystem, licence="GPL-3.0"):
        findings = evaluate(make_sbom(pkg("thing", licence, ecosystem=ecosystem)), ctx, rules)
        return [f.severity for f in findings]

    assert severity("npm") == ["critical"]
    assert severity("os") == ["warning"]
    # The Classpath exception exists precisely to allow this.
    assert severity("maven", "GPL-2.0-with-classpath-exception") == ["info"]


def test_unmodified_gpl_internal_or_saas_stays_clean(rules):
    # The distribution trigger is distribution: internal and saas deployments
    # of unmodified GPL code owe nothing (AGPL network trigger aside).
    for model in ("internal", "saas"):
        ctx = make_context(deployment_model=model, source_is_proprietary=True)
        sbom = make_sbom(pkg("some-gpl-lib", "GPL-3.0"))
        assert evaluate(sbom, ctx, rules) == [], model


def test_agpl_modified_distribution_is_critical(rules):
    # AGPL previously only had the network trigger — distributing a modified
    # version with proprietary source is at least as serious under AGPL as
    # under GPL and must fire critical.
    ctx = make_context(
        deployment_model="distributed",
        source_is_proprietary=True,
        you_distribute_modified_version=True,
    )
    sbom = make_sbom(pkg("some-agpl-lib", "AGPL-3.0"))
    findings = evaluate(sbom, ctx, rules)
    assert any(f.rule_id == "AGPL-3.0" and f.severity == "critical" for f in findings)


def test_unmodified_lgpl_distribution_is_info_not_silent(rules):
    ctx = make_context(deployment_model="distributed", source_is_proprietary=True)
    sbom = make_sbom(pkg("some-lgpl-lib", "LGPL-2.1"))
    findings = evaluate(sbom, ctx, rules)
    lgpl = next((f for f in findings if f.rule_id == "LGPL-2.1"), None)
    assert lgpl is not None
    assert lgpl.severity == "info"


def test_finding_carries_declared_license_distinct_from_rule_id(rules):
    # The redis binary reports no license at all; the RSAL rule fires by
    # name. The finding must record what the package actually declared so
    # the report doesn't present the rule id as the package's license.
    ctx = make_context(deployment_model="saas", you_offer_as_managed_service=True)
    sbom = make_sbom(pkg("redis", "NO-LICENSE-FOUND", ecosystem="os"))
    findings = evaluate(sbom, ctx, rules)
    rsal = next(f for f in findings if f.rule_id == "RSALv2-OR-SSPLv1")
    assert "NO-LICENSE-FOUND" in rsal.declared_licenses


def test_apache_with_commons_clause_fires_commercial_critical(rules):
    # End-to-end: raw "Apache-2.0 WITH Commons-Clause" normalizes to
    # "Apache-2.0 AND Commons-Clause" and the Commons-Clause rule fires —
    # previously the WITH handler dropped the rider and this scanned as
    # plain safe Apache-2.0.
    ctx = make_context(
        deployment_model="saas", customers_pay=True, you_offer_as_managed_service=True
    )
    package = Package(
        name="restricted-lib",
        version="1.0.0",
        raw_license="Apache-2.0 WITH Commons-Clause",
        license_id="",
        ecosystem="npm",
        source="test",
    )
    findings = evaluate(make_sbom(package), ctx, rules)
    assert any(f.rule_id == "Commons-Clause" and f.severity == "critical" for f in findings)
    # Selling a larger product that merely uses it is a judgement call.
    ctx = make_context(deployment_model="saas", customers_pay=True)
    assert [f.severity for f in evaluate(make_sbom(package), ctx, rules)] == ["warning"]


def test_findings_sorted_critical_first(rules):
    ctx = make_context(
        deployment_model="distributed",
        customers_pay=True,
        source_is_proprietary=True,
        you_distribute_modified_version=True,
    )
    sbom = make_sbom(
        pkg("n8n", "SUL-1.0"),
        pkg("some-mpl-lib", "MPL-2.0"),
        pkg("mystery-pkg", "unknown"),
    )
    findings = evaluate(sbom, ctx, rules)
    severities = [f.severity for f in findings]
    assert severities == sorted(severities, key=lambda s: SEVERITY_ORDER[s])
    assert severities[0] == "critical"


def test_unknown_severity_outranks_info(rules):
    # "unknown" (couldn't parse the license string at all) is a bigger blind
    # spot than "info" (a recognized license just not yet in the rules DB) —
    # it must sort first.
    assert SEVERITY_ORDER["unknown"] < SEVERITY_ORDER["info"]
