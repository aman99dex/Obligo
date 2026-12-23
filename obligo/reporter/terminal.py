"""Renders findings to a Rich terminal table (`render_terminal`, the CLI's
default output) or a JSON payload (`render_json`, for `--format json`/CI
pipelines). Both share the exit-code convention: 1 if any finding at or
above the policy's fail_on threshold exists (default: critical), 0
otherwise."""

import json

from rich.console import Console
from rich.markup import escape
from rich.table import Table

from obligo.core.evaluator import Finding
from obligo.core.severity import SEVERITY_LABEL, SEVERITY_ORDER, SEVERITY_STYLE
from obligo.limitations import KNOWN_LIMITATIONS
from obligo.policy import FailOn, WaivedFinding, exit_code_for


def render_json(
    findings: list[Finding],
    warnings: list[str] | None = None,
    waived: list[WaivedFinding] | None = None,
) -> str:
    payload = {
        "findings": [f.model_dump() for f in findings],
        "warnings": warnings or [],
        # Waived findings stay in the payload — a suppression must be
        # auditable, not a silent hole in the report.
        "waived": [w.model_dump(mode="json") for w in (waived or [])],
        "known_limitations": [lim.model_dump() for lim in KNOWN_LIMITATIONS],
    }
    return json.dumps(payload, indent=2)


def render_terminal(
    findings: list[Finding],
    scan_target: str,
    quiet: bool = False,
    console: Console | None = None,
    fail_on: FailOn = "critical",
    waived: list[WaivedFinding] | None = None,
) -> int:
    console = console or Console()
    critical = [f for f in findings if f.severity == "critical"]
    warning = [f for f in findings if f.severity == "warning"]
    info = [f for f in findings if f.severity == "info"]
    unknown = [f for f in findings if f.severity == "unknown"]

    if not quiet:
        console.print(f"\n[bold]Obligo[/bold] — scan target: [cyan]{escape(scan_target)}[/cyan]\n")

        if findings:
            table = Table(show_lines=True)
            table.add_column("Severity")
            table.add_column("License")
            table.add_column("Affected Packages")
            table.add_column("Message")

            for finding in sorted(findings, key=lambda f: SEVERITY_ORDER[f.severity]):
                style = SEVERITY_STYLE[finding.severity]
                label = SEVERITY_LABEL[finding.severity]
                # Escaped: names come from the scanned project, and Rich would
                # read "[link=...]" in one as markup.
                packages = escape(", ".join(finding.affected_packages))
                message = escape(finding.message.strip())
                for source in finding.evidence:
                    message += f"\n[dim]{escape(source)}[/dim]"
                if finding.eligible_tiers:
                    message += f"\n[dim]Eligible tiers: {', '.join(finding.eligible_tiers)}[/dim]"
                if finding.remediation:
                    message += f"\n[dim]Remediation: {escape(finding.remediation.strip())}[/dim]"
                table.add_row(
                    f"[{style}]{label}[/{style}]", escape(finding.license_id), packages, message
                )

            console.print(table)
        else:
            console.print("[bold green]No findings.[/bold green]")

        for w in waived or []:
            expiry = f", expires {w.expires}" if w.expires else ""
            console.print(
                f"[dim]WAIVED {w.severity.upper()} {w.rule_id} for "
                f"{escape(', '.join(w.packages))} — {escape(w.reason)}{expiry}[/dim]"
            )

    summary = (
        f"{len(critical)} critical, {len(warning)} warning, "
        f"{len(info)} info, {len(unknown)} unknown"
    )
    if waived:
        summary += f" ({len(waived)} waived)"
    exit_code = exit_code_for(findings, fail_on)
    if exit_code:
        console.print(f"\n[bold red]{summary} — exit {exit_code} (fail-on: {fail_on})[/bold red]")
    else:
        console.print(f"\n[bold green]{summary} — exit 0[/bold green]")

    return exit_code
