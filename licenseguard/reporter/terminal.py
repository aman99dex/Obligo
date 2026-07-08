"""Renders findings to a Rich terminal table (`render_terminal`, the CLI's
default output) or a JSON payload (`render_json`, for `--format json`/CI
pipelines). Both share the exit-code convention: 1 if any CRITICAL finding
exists, 0 otherwise."""

import json

from rich.console import Console
from rich.table import Table

from licenseguard.core.evaluator import Finding
from licenseguard.limitations import KNOWN_LIMITATIONS
from licenseguard.core.severity import SEVERITY_LABEL, SEVERITY_ORDER, SEVERITY_STYLE


def render_json(findings: list[Finding], warnings: list[str] | None = None) -> str:
    payload = {
        "findings": [f.model_dump() for f in findings],
        "warnings": warnings or [],
        "known_limitations": [lim.model_dump() for lim in KNOWN_LIMITATIONS],
    }
    return json.dumps(payload, indent=2)


def render_terminal(
    findings: list[Finding],
    scan_target: str,
    quiet: bool = False,
    console: Console | None = None,
) -> int:
    console = console or Console()
    critical = [f for f in findings if f.severity == "critical"]
    warning = [f for f in findings if f.severity == "warning"]
    info = [f for f in findings if f.severity == "info"]
    unknown = [f for f in findings if f.severity == "unknown"]

    if not quiet:
        console.print(f"\n[bold]LicenseGuard[/bold] — scan target: [cyan]{scan_target}[/cyan]\n")

        if findings:
            table = Table(show_lines=True)
            table.add_column("Severity")
            table.add_column("License")
            table.add_column("Affected Packages")
            table.add_column("Message")

            for finding in sorted(findings, key=lambda f: SEVERITY_ORDER[f.severity]):
                style = SEVERITY_STYLE[finding.severity]
                label = SEVERITY_LABEL[finding.severity]
                packages = ", ".join(finding.affected_packages)
                message = finding.message.strip()
                if finding.eligible_tiers:
                    message += f"\n[dim]Eligible tiers: {', '.join(finding.eligible_tiers)}[/dim]"
                if finding.remediation:
                    message += f"\n[dim]Remediation: {finding.remediation.strip()}[/dim]"
                table.add_row(f"[{style}]{label}[/{style}]", finding.license_id, packages, message)

            console.print(table)
        else:
            console.print("[bold green]No findings — all packages are safe or unknown-clean.[/bold green]")

    summary = (
        f"{len(critical)} critical, {len(warning)} warning, "
        f"{len(info)} info, {len(unknown)} unknown"
    )
    if critical:
        console.print(f"\n[bold red]{summary} — exit 1[/bold red]")
    else:
        console.print(f"\n[bold green]{summary} — exit 0[/bold green]")

    return 1 if critical else 0
