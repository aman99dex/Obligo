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
import types
import typing
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field, ValidationError

from licenseguard.core.context import Context
from licenseguard.errors import LicenseGuardError

_RULES_DIR = Path(__file__).parent / "rules"
_OPERATORS = {"lte", "lt", "gte", "gt", "eq", "ne"}
_NUMERIC_TYPES = (int, float)
_MISSING = object()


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
        raise LicenseGuardError(
            f"Condition operator must have exactly one key from {sorted(_OPERATORS)}, "
            f"got {op_dict!r}"
        )
    (op, value), = op_dict.items()
    if op not in _OPERATORS:
        raise LicenseGuardError(f"Unknown condition operator: {op}")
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
        raise LicenseGuardError(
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
            raise LicenseGuardError(
                f"Rule '{rule_id}' references unknown context field '{dotted_key}' "
                f"(no such field '{part}' on {model.__name__})"
            )
        field_type = model.model_fields[part].annotation
        if i < len(parts) - 1:
            if not (isinstance(field_type, type) and issubclass(field_type, BaseModel)):
                raise LicenseGuardError(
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
                raise LicenseGuardError(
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
                raise LicenseGuardError(
                    f"Rule '{rule_id}' condition on '{dotted_key}' uses numeric "
                    f"operator '{operator}' but that field's type ({field_type}) "
                    "isn't numeric"
                )


def load_rules(rules_dir: Path | None = None) -> list[LicenseRule]:
    rules_dir = rules_dir or _RULES_DIR
    rules: list[LicenseRule] = []
    seen_ids: set[str] = set()

    for yaml_path in sorted(rules_dir.glob("*.yaml")):
        raw_entries = yaml.safe_load(yaml_path.read_text()) or []
        if not isinstance(raw_entries, list):
            raise LicenseGuardError(
                f"{yaml_path} must contain a top-level YAML list of rule entries, "
                f"got {type(raw_entries).__name__}"
            )
        for entry in raw_entries:
            try:
                rule = LicenseRule.model_validate(entry)
            except ValidationError as exc:
                raise LicenseGuardError(f"Invalid rule entry in {yaml_path}: {exc}") from exc
            if rule.id in seen_ids:
                raise LicenseGuardError(
                    f"Duplicate license rule id '{rule.id}' found in {yaml_path}"
                )
            seen_ids.add(rule.id)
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


def find_rules_for_package(
    rules: list[LicenseRule], package_name: str, license_id: str
) -> list[LicenseRule]:
    # normalize() joins multi-license declarations with " OR " (e.g. real
    # dual-licensed packages, or Debian copyright files aggregating several
    # licenses across different files). Matching the compound string against
    # a single rule.id always fails, silently dropping every component's
    # obligations to an "uncatalogued" info finding. Evaluate each component
    # independently instead — consistent with this tool's "prefer flagging
    # over silently missing it" stance elsewhere (see the AGPL free-text
    # fallback in license_normalize.py).
    license_components = license_id.split(" OR ")
    matched = []
    for rule in rules:
        if rule.package_patterns:
            name_matches = any(fnmatch.fnmatch(package_name, pat) for pat in rule.package_patterns)
            excluded = any(
                fnmatch.fnmatch(package_name, pat) for pat in rule.package_exclude_patterns
            )
            if name_matches and not excluded:
                matched.append(rule)
        elif rule.id in license_components:
            matched.append(rule)
    return matched
