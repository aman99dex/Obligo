"""
License rules database.

Condition language: a single `condition` dict is AND across its keys. Multiple
`violations` entries on the same rule are OR across entries — this is how a
license with two independent trigger paths (e.g. Elastic-2.0's "competes with
Elastic" OR "offered as managed service") is expressed, without inventing an
`any_of` mini-DSL.

Each key in a condition dict is a dot-path into the Context model (e.g.
"company.employee_count"). Each value is either:
  - a scalar (bool/str)  -> equality check
  - a list                -> membership check (context value must be `in` the list)
  - a dict with exactly one of {lte, lt, gte, gt, eq, ne} -> numeric comparison

All dotted paths referenced anywhere in the rules DB are validated against the
Context schema at load time (see _validate_condition_paths) so a typo'd field
name fails loudly at startup instead of silently never triggering.
"""

import fnmatch
import re
import types
import typing
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field, ValidationError

from obligo.core.context import Context
from obligo.core.sbom import Package
from obligo.errors import ObligoError

_RULES_DIR = Path(__file__).parent / "rules"
_OPERATORS = {"lte", "lt", "gte", "gt", "eq", "ne"}
_NUMERIC_TYPES = (int, float)
_MISSING = object()
_VALID_ECOSYSTEMS = set(typing.get_args(Package.model_fields["ecosystem"].annotation))


def _is_numeric_type(field_type) -> bool:
    if field_type in _NUMERIC_TYPES:
        return True
    origin = typing.get_origin(field_type)
    if origin in (typing.Union, types.UnionType):
        return any(
            _is_numeric_type(arg) for arg in typing.get_args(field_type) if arg is not type(None)
        )
    return False


class Tier(BaseModel):
    name: str
    eligibility: dict = Field(default_factory=dict)
    note: str | None = None


class Violation(BaseModel):
    condition: dict
    severity: Literal["critical", "warning", "info", "safe"]
    message: str
    remediation: str | None = None
    tiers: list[Tier] = Field(default_factory=list)
    # "library": becomes part of your own program (npm, pip, maven, ...).
    # "standalone": an installed program your code talks to (deb, server image).
    applies_to: Literal["any", "library", "standalone"] = "any"


class LicenseRule(BaseModel):
    id: str
    name: str
    risk_tier: Literal["safe", "copyleft", "commercial", "unknown"]
    package_patterns: list[str] = Field(default_factory=list)
    # Packages matching package_patterns but ALSO matching one of these are
    # excluded from the rule — for monorepo siblings published under a
    # different license from the same repo (e.g. hashicorp/consul/api ships
    # MPL-2.0, not consul's own BSL-1.1, but a glob broad enough to catch
    # consul's own internal subpackages also catches it).
    package_exclude_patterns: list[str] = Field(default_factory=list)
    # Restricts package_patterns matching to these ecosystems (empty = all).
    # License-id matching is never ecosystem-scoped — a package *declaring*
    # this license is subject to it regardless of where it came from. This
    # exists because bare-name patterns ("consul", "redis", "vault") collide
    # with same-named client libraries on npm/pip that ship under permissive
    # licenses (npm's `redis` is MIT, npm's `consul` is a client, not the
    # BSL-1.1 server).
    ecosystems: list[str] = Field(default_factory=list)
    violations: list[Violation] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)


def _resolve_path(context: Context, dotted_key: str):
    obj = context
    for part in dotted_key.split("."):
        if isinstance(obj, BaseModel) and part in type(obj).model_fields:
            obj = getattr(obj, part)
        else:
            return _MISSING
    return obj


def _apply_operator(actual, op_dict: dict) -> bool:
    if len(op_dict) != 1:
        raise ObligoError(
            f"Condition operator must have exactly one key from {sorted(_OPERATORS)}, "
            f"got {op_dict!r}"
        )
    (op, value), = op_dict.items()
    if op not in _OPERATORS:
        raise ObligoError(f"Unknown condition operator: {op}")
    try:
        if op == "lte":
            return actual <= value
        if op == "lt":
            return actual < value
        if op == "gte":
            return actual >= value
        if op == "gt":
            return actual > value
        if op == "eq":
            return actual == value
        return actual != value  # op == "ne"
    except TypeError as exc:
        raise ObligoError(
            f"Cannot compare {actual!r} ({type(actual).__name__}) using '{op}' "
            f"against {value!r} ({type(value).__name__})"
        ) from exc


def context_matches(context: Context, condition: dict) -> bool:
    for dotted_key, expected in condition.items():
        actual = _resolve_path(context, dotted_key)
        if actual is _MISSING:
            return False
        if isinstance(expected, dict):
            if not _apply_operator(actual, expected):
                return False
        elif isinstance(expected, list):
            if actual not in expected:
                return False
        else:
            if actual != expected:
                return False
    return True


def _validate_dotted_path(dotted_key: str, rule_id: str):
    model = Context
    parts = dotted_key.split(".")
    field_type = None
    for i, part in enumerate(parts):
        if part not in model.model_fields:
            raise ObligoError(
                f"Rule '{rule_id}' references unknown context field '{dotted_key}' "
                f"(no such field '{part}' on {model.__name__})"
            )
        field_type = model.model_fields[part].annotation
        if i < len(parts) - 1:
            if not (isinstance(field_type, type) and issubclass(field_type, BaseModel)):
                raise ObligoError(
                    f"Rule '{rule_id}' references '{dotted_key}' but '{part}' is not "
                    f"a nested object on {model.__name__}"
                )
            model = field_type
    return field_type


def _validate_condition(condition: dict, rule_id: str) -> None:
    for dotted_key, expected in condition.items():
        field_type = _validate_dotted_path(dotted_key, rule_id)
        if isinstance(expected, dict):
            if len(expected) != 1 or next(iter(expected)) not in _OPERATORS:
                raise ObligoError(
                    f"Rule '{rule_id}' condition on '{dotted_key}' must have exactly "
                    f"one operator key from {sorted(_OPERATORS)}, got {expected!r}"
                )
            # {lte, lt, gte, gt, eq, ne} are only meaningful for a numeric
            # field — a rule like {deployment_model: {lte: 5}} would load
            # cleanly here and only surface as a TypeError deep in
            # _apply_operator the first time a real package reaches this
            # condition, mid-scan. Fail loudly at rules-DB load time instead.
            (operator,) = expected.keys()
            if not _is_numeric_type(field_type):
                raise ObligoError(
                    f"Rule '{rule_id}' condition on '{dotted_key}' uses numeric "
                    f"operator '{operator}' but that field's type ({field_type}) "
                    "isn't numeric"
                )


def _validate_ecosystems(rule: LicenseRule) -> None:
    if rule.ecosystems and not rule.package_patterns:
        raise ObligoError(
            f"Rule '{rule.id}' sets `ecosystems` but has no `package_patterns` — "
            "ecosystem scoping only applies to name-pattern matching"
        )
    for eco in rule.ecosystems:
        if eco not in _VALID_ECOSYSTEMS:
            raise ObligoError(
                f"Rule '{rule.id}' references unknown ecosystem '{eco}' "
                f"(valid: {sorted(_VALID_ECOSYSTEMS)})"
            )


# User-authored rules (the `db add` wizard writes here) — layered over the
# built-in DB on every load so they survive package upgrades and work on
# read-only installs, unlike the old scheme of writing into site-packages.
USER_RULES_DIR = Path.home() / ".obligo" / "rules"


def load_rules(
    rules_dir: Path | None = None,
    extra_dirs: list[Path] | None = None,
) -> list[LicenseRule]:
    """Loads the built-in rules (or `rules_dir` instead), then LAYERS the
    user rules dir (~/.obligo/rules, only when loading the default DB
    — an explicit `rules_dir` stays fully isolated for tests/tools) and any
    `extra_dirs` (policy `rules_dir`) over them: same-id rules override, new
    ids are appended. Within a single directory a duplicate id is still an
    error — layering is for overriding across tiers, not for accidental
    copies side by side."""
    rules = _load_rules_dir(rules_dir or _RULES_DIR)
    layered: list[Path] = []
    if rules_dir is None and USER_RULES_DIR.is_dir():
        layered.append(USER_RULES_DIR)
    layered.extend(extra_dirs or [])

    index = {rule.id: i for i, rule in enumerate(rules)}
    for extra_dir in layered:
        for override in _load_rules_dir(extra_dir):
            if override.id in index:
                rules[index[override.id]] = override
            else:
                index[override.id] = len(rules)
                rules.append(override)
    return rules


def _load_rules_dir(rules_dir: Path) -> list[LicenseRule]:
    rules: list[LicenseRule] = []
    seen_ids: set[str] = set()

    for yaml_path in sorted(rules_dir.glob("*.yaml")):
        raw_entries = yaml.safe_load(yaml_path.read_text(encoding="utf-8")) or []
        if not isinstance(raw_entries, list):
            raise ObligoError(
                f"{yaml_path} must contain a top-level YAML list of rule entries, "
                f"got {type(raw_entries).__name__}"
            )
        for entry in raw_entries:
            try:
                rule = LicenseRule.model_validate(entry)
            except ValidationError as exc:
                raise ObligoError(f"Invalid rule entry in {yaml_path}: {exc}") from exc
            if rule.id in seen_ids:
                raise ObligoError(
                    f"Duplicate license rule id '{rule.id}' found in {yaml_path}"
                )
            seen_ids.add(rule.id)
            _validate_ecosystems(rule)
            for violation in rule.violations:
                _validate_condition(violation.condition, rule.id)
                for tier in violation.tiers:
                    _validate_condition(tier.eligibility, rule.id)
            rules.append(rule)

    return rules


def find_rule_by_id(rules: list[LicenseRule], license_id: str) -> LicenseRule | None:
    for rule in rules:
        if rule.id == license_id:
            return rule
    return None


def rule_matches_package_name(
    rule: LicenseRule, package_name: str, ecosystem: str | None = None
) -> bool:
    """Name-pattern match, honoring the rule's ecosystem scoping. Passing
    ecosystem=None (unknown provenance) skips the scoping check — better a
    reviewable false positive than an invisible false negative."""
    if not rule.package_patterns:
        return False
    if rule.ecosystems and ecosystem is not None and ecosystem not in rule.ecosystems:
        return False
    if not any(fnmatch.fnmatch(package_name, pat) for pat in rule.package_patterns):
        return False
    return not any(fnmatch.fnmatch(package_name, pat) for pat in rule.package_exclude_patterns)


def split_license_components(license_id: str) -> list[str]:
    """Flatten a normalized compound expression ("A OR B", "A AND B") into
    its component license ids."""
    return [part for part in re.split(r" OR | AND ", license_id) if part]


def find_rules_for_package(
    rules: list[LicenseRule],
    package_name: str,
    license_id: str,
    ecosystem: str | None = None,
) -> list[LicenseRule]:
    # A rule matches by name pattern OR by declared license id — the union,
    # not either/or. Name patterns exist for packages whose license metadata
    # is missing (syft reports licenses:[] for compiled binaries); license-id
    # matching exists for packages that *declare* a catalogued license under
    # any name. Historically a rule with package_patterns was unreachable by
    # license string, so a package declaring "BSL-1.1" that wasn't named
    # terraform/vault/etc. silently degraded to an info-level "uncatalogued"
    # finding.
    #
    # normalize() joins multi-license declarations with " OR "/" AND ".
    # Matching the compound string against a single rule.id always fails, so
    # each component is matched independently (see evaluate() for the OR
    # branch-election semantics).
    license_components = split_license_components(license_id)
    matched = []
    for rule in rules:
        if rule_matches_package_name(rule, package_name, ecosystem) or (
            rule.id in license_components
        ):
            matched.append(rule)
    return matched
