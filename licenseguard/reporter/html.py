"""Renders a self-contained, dark-themed HTML report from a scan's findings
— no external assets, so it can be emailed or dropped into a shared drive
and still render correctly. See templates/report.html.j2 for the markup."""

import urllib.parse
from datetime import datetime, timezone
from pathlib import Path

from jinja2 import Environment, FileSystemLoader

from licenseguard.core.context import Context
from licenseguard.core.evaluator import Finding
from licenseguard.limitations import KNOWN_LIMITATIONS
from licenseguard.core.sbom import SBOM

_TEMPLATES_DIR = Path(__file__).parent / "templates"

_DISPLAY_FIELDS = [
    "deployment_model",
    "runs_on_customer_hardware",
    "customers_see_ui",
    "customers_pay",
    "you_are_the_operator",
    "you_distribute_modified_version",
    "you_compete_with_vendor",
    "users_interact_over_network",
    "source_is_proprietary",
    "you_offer_as_managed_service",
    "you_compete_with_elastic",
]


def render_html(findings: list[Finding], sbom: SBOM, context: Context) -> str:
    env = Environment(loader=FileSystemLoader(_TEMPLATES_DIR), autoescape=True)
    template = env.get_template("report.html.j2")

    summary_counts = {
        "critical": sum(1 for f in findings if f.severity == "critical"),
        "warning": sum(1 for f in findings if f.severity == "warning"),
        "info": sum(1 for f in findings if f.severity == "info"),
        "unknown": sum(1 for f in findings if f.severity == "unknown"),
    }

    context_display = {field: getattr(context, field) for field in _DISPLAY_FIELDS}

    sbom_json_encoded = urllib.parse.quote(sbom.model_dump_json(indent=2))

    return template.render(
        scan_target=sbom.scan_target,
        scanner=sbom.scanner,
        generated_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        findings=findings,
        summary_counts=summary_counts,
        package_count=len(sbom.packages),
        packages=sbom.packages,
        context=context,
        context_display=context_display,
        sbom_json_encoded=sbom_json_encoded,
        known_limitations=KNOWN_LIMITATIONS,
    )
