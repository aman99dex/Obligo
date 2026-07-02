import json

from rich.console import Console
from rich.table import Table

from licenseguard.evaluator import Finding
from licenseguard.limitations import KNOWN_LIMITATIONS

_SEVERITY_STYLE = {
    "critical": "bold red",
    "warning": "bold yellow",
    "info": "cyan",
    "unknown": "dim white",
}

_SEVERITY_LABEL = {
    "critical": "CRITICAL",
    "warning": "WARNING",
    "info": "INFO",
    "unknown": "UNKNOWN",
}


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

            for finding in sorted(findings, key=lambda f: _severity_rank(f.severity)):
                style = _SEVERITY_STYLE[finding.severity]
                label = _SEVERITY_LABEL[finding.severity]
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


def _severity_rank(severity: str) -> int:
    return {"critical": 0, "warning": 1, "info": 2, "unknown": 3}[severity]
