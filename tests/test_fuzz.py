"""
Property-based fuzzing of the functions most exposed to messy external data:
normalize() sees whatever raw string syft/pip-licenses/license-checker/ScanCode
report; evaluate() sees whatever Package objects a scanner produced; Context
sees whatever a hand-edited context.yaml contains. None of these should ever
raise an unexpected exception — a crash here means one bad package license
string in a 2000-package SBOM takes down the whole scan.
"""

from datetime import datetime, timezone

from hypothesis import HealthCheck, example, given, settings
from hypothesis import strategies as st

from obligo.core.context import Company, Context
from obligo.core.evaluator import evaluate
from obligo.core.license_normalize import normalize
from obligo.core.sbom import SBOM, Package
from obligo.errors import ObligoError
from obligo.license_db.loader import context_matches, load_rules

_RULES = load_rules()

_ECOSYSTEMS = st.sampled_from(["npm", "pip", "go", "docker", "os", "vendored"])

# Deliberately wide: unicode, control chars, very long strings, punctuation-only.
_MESSY_TEXT = st.text(min_size=0, max_size=500)


@settings(max_examples=300, suppress_health_check=[HealthCheck.too_slow])
@given(raw=st.one_of(st.none(), _MESSY_TEXT))
@example(raw="UNKNOWN")
@example(raw="unknown")
@example(raw="NO-LICENSE-FOUND")
@example(raw="UNRECOGNIZED-LICENSE")
@example(raw="Unlicense")  # the real license — must not collide with the above
def test_normalize_never_raises_and_always_returns_str(raw):
    result = normalize(raw)
    assert isinstance(result, str)
    assert result != ""


@settings(max_examples=300, suppress_health_check=[HealthCheck.too_slow])
@given(raw=_MESSY_TEXT)
@example(raw="0")  # hypothesis-found: normalize("0")=="unknown", and "unknown"
# is also a NO_LICENSE_TOKEN — without UNRECOGNIZED_LICENSE being a distinct
# string from the bare word "unknown", this would flip to NO-LICENSE-FOUND
# on the second pass. Pinned here so a future edit can't reintroduce it.
@example(raw="unknown")
@example(raw="UNKNOWN")
@example(raw="NO-LICENSE-FOUND")
def test_normalize_is_idempotent_on_its_own_output(raw):
    # normalize(normalize(x)) should equal normalize(x) — a canonical id,
    # once produced, must not drift on a second pass (evaluator re-normalizes
    # if package.license_id is falsy, so this must be stable).
    once = normalize(raw)
    twice = normalize(once)
    assert once == twice


def _package_strategy():
    return st.builds(
        Package,
        name=st.text(min_size=1, max_size=200),
        version=st.one_of(st.none(), st.text(max_size=50)),
        raw_license=st.one_of(st.none(), _MESSY_TEXT),
        license_id=st.just(""),
        ecosystem=_ECOSYSTEMS,
        source=st.just("fuzz"),
        path=st.one_of(st.none(), st.text(max_size=200)),
    )


@settings(max_examples=300, suppress_health_check=[HealthCheck.too_slow])
@given(packages=st.lists(_package_strategy(), min_size=0, max_size=20))
@example(
    packages=[
        Package(
            name="p", version=None, raw_license=None, license_id="", ecosystem="npm", source="fuzz"
        )
    ]
)
def test_evaluate_never_raises_on_arbitrary_packages(packages):
    sbom = SBOM(
        packages=packages,
        scan_target="fuzz",
        scanned_at=datetime.now(timezone.utc),
        scanner="fuzz",
    )
    ctx = Context(
        deployment_model="distributed",
        customers_pay=True,
        company=Company(employee_count=10, total_funding_usd=100),
    )
    findings = evaluate(sbom, ctx, _RULES)
    assert isinstance(findings, list)
    for f in findings:
        assert f.severity in ("critical", "warning", "info", "unknown")
        assert len(f.affected_packages) >= 1


@settings(max_examples=200, suppress_health_check=[HealthCheck.too_slow])
@given(
    employee_count=st.integers(min_value=-1_000_000, max_value=10**12),
    total_funding_usd=st.integers(min_value=-1_000_000, max_value=10**15),
    deployment_model=st.sampled_from(["internal", "saas", "distributed", "embedded"]),
)
def test_context_validates_or_rejects_cleanly_never_crashes(
    employee_count, total_funding_usd, deployment_model
):
    # Negative/huge company numbers are nonsensical but not a schema violation
    # (Pydantic only constrains type, not sign) — must not raise anything
    # other than a clean, expected construction.
    ctx = Context(
        deployment_model=deployment_model,
        company=Company(employee_count=employee_count, total_funding_usd=total_funding_usd),
    )
    findings = evaluate(
        SBOM(
            packages=[], scan_target="fuzz", scanned_at=datetime.now(timezone.utc), scanner="fuzz"
        ),
        ctx,
        _RULES,
    )
    assert findings == []


_CONDITION_VALUE = st.one_of(
    st.booleans(),
    st.text(max_size=20),
    st.lists(st.text(max_size=20), max_size=3),
    st.dictionaries(
        st.sampled_from(["lte", "lt", "gte", "gt", "eq", "ne"]), st.integers(), max_size=1
    ),
)


@settings(max_examples=200, suppress_health_check=[HealthCheck.too_slow])
@given(
    condition=st.dictionaries(
        st.sampled_from(
            [
                "deployment_model",
                "customers_pay",
                "customers_see_ui",
                "company.employee_count",
                "company.total_funding_usd",
                "nonexistent_field",
                "company.nonexistent_nested",
            ]
        ),
        _CONDITION_VALUE,
        max_size=4,
    )
)
def test_context_matches_never_raises_unexpected_exception(condition):
    ctx = Context(
        deployment_model="internal", company=Company(employee_count=5, total_funding_usd=0)
    )
    try:
        result = context_matches(ctx, condition)
        assert isinstance(result, bool)
    except ObligoError:
        pass  # acceptable: explicit, typed error for a malformed operator
