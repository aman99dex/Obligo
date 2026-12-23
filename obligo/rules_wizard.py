"""
Interactive Y/N rule-authoring wizard (`obligo db add`) — an
alternative to hand-writing YAML for a new license.

Pure decision tree over the same condition shapes already used across
license_db/rules/*.yaml (see copyleft.yaml/commercial.yaml for the shapes
this mirrors: GPL/LGPL/MPL/AGPL-style disclosure triggers, SUL-style
commercial-distribution restrictions with company-size tiers, BSL-style
anti-competition clauses, SSPL/Elastic-style anti-managed-service clauses).
No LLM, no network call — every question maps directly to a Context field
the rules DSL already understands, so the wizard can only ever produce a
rule the evaluator already knows how to run. Deliberate design choice (see
project discussion): keeping license-violation logic in reviewable,
deterministic rules is worth more than automating it with something that
can hallucinate a wrong trigger condition.
"""

from pathlib import Path

import typer
import yaml

from obligo.errors import ObligoError
from obligo.license_db.loader import USER_RULES_DIR, LicenseRule, load_rules

# User rules live under ~/.obligo/rules (loader.USER_RULES_DIR), NOT
# inside the installed package: site-packages may be read-only (system pip,
# pipx, containers) and gets wiped on every upgrade.
CUSTOM_RULES_PATH = USER_RULES_DIR / "custom.yaml"


def _prompt_choice(question: str, choices: list[str]) -> str:
    while True:
        answer = typer.prompt(question)
        if answer in choices:
            return answer
        typer.echo(f"Please enter one of: {', '.join(choices)}")


def _prompt_id_and_name() -> tuple[str, str, list[str]]:
    name = typer.prompt("License name (e.g. 'Server Side Public License 1.0')")
    license_id = typer.prompt("Canonical license id (e.g. 'SSPL-1.0')")
    patterns_raw = typer.prompt(
        "Package name patterns this applies to, comma-separated fnmatch globs "
        "(blank to match purely by declared license id)",
        default="",
        show_default=False,
    )
    patterns = [p.strip() for p in patterns_raw.split(",") if p.strip()]
    return license_id, name, patterns


def _build_tiers() -> list[dict]:
    if not typer.confirm(
        "Any company-size exemption tiers (e.g. free for startups)?", default=False
    ):
        return []
    tiers = []
    while True:
        tier_name = typer.prompt(
            "Tier name (blank to stop adding tiers)", default="", show_default=False
        )
        if not tier_name:
            break
        # Cast explicitly rather than relying on typer.prompt's type=int
        # coercion/retry-loop — keeps this testable with a plain fake
        # prompt() and doesn't depend on Typer's internal validation.
        max_employees = int(typer.prompt(f"Max employee count for the '{tier_name}' tier"))
        tiers.append(
            {"name": tier_name, "eligibility": {"company.employee_count": {"lte": max_employees}}}
        )
    return tiers


def _build_violations() -> tuple[list[dict], bool]:
    """Returns (violations, is_copyleft) — is_copyleft only informs the
    generated rule's risk_tier label, it has no effect on evaluation."""
    violations = []
    is_copyleft = False

    if typer.confirm(
        "Does this license require source-code disclosure when you modify and distribute it?",
        default=False,
    ):
        is_copyleft = True
        choice = _prompt_choice(
            "How much disclosure does it require?\n"
            "  [1] Just the files you modified, ambiguous whether linking counts (LGPL-style)\n"
            "  [2] Just the files you modified, clearly file-scoped (MPL-style)\n"
            "  [3] Your entire codebase if any part is proprietary (GPL-style)\n"
            "Choice",
            ["1", "2", "3"],
        )
        if choice == "3":
            violations.append(
                {
                    "condition": {
                        "source_is_proprietary": True,
                        "you_distribute_modified_version": True,
                    },
                    "severity": "critical",
                    "message": (
                        "Distributing a modified version of this package while keeping your "
                        "own source proprietary is a violation — the combined work must be "
                        "disclosed."
                    ),
                    "remediation": (
                        "Open-source your modifications, avoid distributing the modified "
                        "version, or replace this dependency with a permissively licensed "
                        "alternative."
                    ),
                }
            )
        else:
            severity = "warning" if choice == "1" else "info"
            violations.append(
                {
                    "condition": {"you_distribute_modified_version": True},
                    "severity": severity,
                    "message": (
                        "Modifying and distributing this package requires disclosing the "
                        "source of the files you modified within it, not your whole codebase."
                    ),
                    "remediation": "Disclose the source of any files you modified in this package.",
                }
            )

        if typer.confirm(
            "Does merely using this over a network, without distributing it, also trigger "
            "the obligation (AGPL-style)?",
            default=False,
        ):
            violations.append(
                {
                    "condition": {
                        "users_interact_over_network": True,
                        "source_is_proprietary": True,
                    },
                    "severity": "critical",
                    "message": (
                        "This license treats network use as a distribution trigger — users "
                        "interacting with this software over a network while your source stays "
                        "proprietary requires offering them the complete corresponding source."
                    ),
                    "remediation": (
                        "Open-source the service's source code, or replace this dependency "
                        "with a non-network-copyleft alternative."
                    ),
                }
            )

    if typer.confirm("Does it restrict distributing this to paying customers?", default=False):
        violations.append(
            {
                "condition": {
                    "deployment_model": ["distributed", "embedded"],
                    "customers_pay": True,
                },
                "severity": "critical",
                "message": (
                    "This license restricts distributing it to customer infrastructure as "
                    "part of a paid product or service without a commercial license."
                ),
                "remediation": (
                    "Purchase a commercial license, keep this on your own infrastructure and "
                    "expose an API to customers instead, or migrate to an alternative."
                ),
                "tiers": _build_tiers(),
            }
        )

    if typer.confirm("Does it prohibit competing with this software's own vendor?", default=False):
        violations.append(
            {
                "condition": {"you_compete_with_vendor": True},
                "severity": "critical",
                "message": (
                    "This license prohibits offering a competing product or service built on "
                    "this software. Your company competes with the vendor in the same market."
                ),
                "remediation": "Purchase a commercial license from the vendor, or migrate to an alternative.",
            }
        )

    if typer.confirm(
        "Does it restrict offering this as a hosted/managed network service "
        "(not just a named competitor)?",
        default=False,
    ):
        choice = _prompt_choice(
            "How broadly does that trigger?\n"
            "  [1] Only when you formally offer it as a hosted/managed product to third "
            "parties (Elastic-2.0/Commons-Clause-style)\n"
            "  [2] Any time customers access it as a network service while your own "
            "source stays proprietary — broader, no separate 'offering it as a "
            "product' step needed (SSPL-style)\n"
            "Choice",
            ["1", "2"],
        )
        if choice == "1":
            violations.append(
                {
                    "condition": {"you_offer_as_managed_service": True},
                    "severity": "critical",
                    "message": (
                        "This license prohibits offering this software as a managed/hosted "
                        "service to third parties without a commercial license."
                    ),
                    "remediation": "Purchase a commercial license, or avoid offering this as a managed service.",
                }
            )
        else:
            violations.append(
                {
                    "condition": {
                        "deployment_model": "saas",
                        "users_interact_over_network": True,
                        "source_is_proprietary": True,
                    },
                    "severity": "critical",
                    "message": (
                        "This license requires open-sourcing your entire service stack if "
                        "you offer this software as a network service. Your source stays "
                        "proprietary."
                    ),
                    "remediation": (
                        "Open-source your full service stack, purchase a commercial "
                        "license, or migrate to a non-restrictive alternative."
                    ),
                }
            )

    return violations, is_copyleft


def _write_and_verify(rule_dict: dict, rules_path: Path) -> None:
    """
    Appends rule_dict to rules_path and re-runs load_rules() against
    rules_path's own directory end-to-end (every YAML file there, not just
    this one — validates duplicate ids and cross-rule condition paths
    exactly like a real scan would) to confirm the whole rules DB still
    loads cleanly. Rolls back on failure — a rules DB that crashes on the
    next scan is worse than a wizard run that silently didn't save
    anything. Passing rules_path.parent (rather than calling load_rules()
    with its default) is what makes this testable against an isolated
    tmp_path instead of always touching the real rules directory.
    """
    rules_path.parent.mkdir(parents=True, exist_ok=True)
    existing_entries = (
        yaml.safe_load(rules_path.read_text(encoding="utf-8")) if rules_path.exists() else []
    )
    existing_entries = existing_entries or []
    existing_entries.append(rule_dict)
    rules_path.write_text(yaml.dump(existing_entries, sort_keys=False), encoding="utf-8")

    try:
        # Validate the layered result a real scan would load: built-ins plus
        # this directory — not the custom dir in isolation.
        load_rules(extra_dirs=[rules_path.parent])
    except ObligoError:
        existing_entries.pop()
        if existing_entries:
            rules_path.write_text(yaml.dump(existing_entries, sort_keys=False), encoding="utf-8")
        else:
            rules_path.unlink()
        raise


def run_wizard(rules_path: Path = CUSTOM_RULES_PATH) -> LicenseRule | None:
    """
    Drives the interactive Y/N flow and, on confirmation, appends the
    generated rule to `rules_path`. Returns the new LicenseRule, or None if
    the user declined to save or the id collided with an existing rule.
    """
    existing_ids = {r.id for r in load_rules(extra_dirs=[rules_path.parent])}

    license_id, name, patterns = _prompt_id_and_name()
    if license_id in existing_ids:
        typer.echo(
            f"'{license_id}' already exists in the rules database. Run "
            f"`obligo db show {license_id}` to see it, or pick a different id."
        )
        return None

    violations, is_copyleft = _build_violations()
    risk_tier = "safe" if not violations else ("copyleft" if is_copyleft else "commercial")

    rule_dict = {
        "id": license_id,
        "name": name,
        "risk_tier": risk_tier,
        "package_patterns": patterns,
        "violations": violations,
        "references": [],
    }

    try:
        LicenseRule.model_validate(rule_dict)
    except Exception as exc:
        typer.echo(f"Generated rule failed validation: {exc}")
        return None

    typer.echo("\nGenerated rule:\n")
    typer.echo(yaml.dump([rule_dict], sort_keys=False))

    if not typer.confirm("Save this rule?", default=True):
        typer.echo("Discarded — nothing was written.")
        return None

    try:
        _write_and_verify(rule_dict, rules_path)
    except ObligoError as exc:
        typer.echo(f"Generated rule broke the rules database, not saved: {exc}")
        return None

    typer.echo(f"Saved '{license_id}' to {rules_path}")
    return LicenseRule.model_validate(rule_dict)
