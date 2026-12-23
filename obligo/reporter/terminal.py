"""Prints findings to the terminal (`render_terminal`, the CLI's
default output) or a JSON payload (`render_json`, for `--format json`/CI
pipelines). Both share the exit-code convention: 1 if any finding at or
above the policy's fail_on threshold exists (default: critical), 0
otherwise."""

import json
import unicodedata

from rich.console import Console
from rich.markup import escape
from rich.padding import Padding

from obligo.core.evaluator import Finding
from obligo.core.severity import SEVERITY_LABEL, SEVERITY_ORDER, SEVERITY_STYLE
from obligo.limitations import KNOWN_LIMITATIONS
from obligo.policy import FailOn, WaivedFinding, exit_code_for


def render_json(
    findings: list[Finding],
    warnings: list[str] | None = None,
    waived: list[WaivedFinding] | None = None,
    packages_scanned: int = 0,
) -> str:
    payload = {
        "packages_scanned": packages_scanned,
        "findings": [f.model_dump() for f in findings],
        "warnings": warnings or [],
        # Waived findings stay in the payload — a suppression must be
        # auditable, not a silent hole in the report.
        "waived": [w.model_dump(mode="json") for w in (waived or [])],
        "known_limitations": [lim.model_dump() for lim in KNOWN_LIMITATIONS],
    }
    return json.dumps(payload, indent=2)


def clean(text: object) -> str:
    """Text from outside, safe to print. Package names and error
    messages come from the scanned project. Control and direction characters
    could rewrite the screen, and "::error::" or "##[" at the start of a
    line is a command to GitHub Actions."""
    printable = "".join(
        " " if c in "\n\r\t" else "\N{REPLACEMENT CHARACTER}" if unicodedata.category(c) in _CONTROL
        else c
        for c in str(text)
    )  # fmt: skip
    return printable.replace("::", ": :").replace("##[", "## [")


def plain(text: object) -> str:
    """clean(), for a string in which Rich would read "[bold]" as markup."""
    return escape(clean(text))


_CONTROL = {"Cc", "Cf", "Cs", "Zl", "Zp"}
_MAX_NAMES = 12  # the JSON and HTML reports have them all


def _print_finding(console: Console, finding: Finding) -> None:
    names = finding.affected_packages
    shown = ", ".join(names[:_MAX_NAMES])
    if len(names) > _MAX_NAMES:
        shown += f" and {len(names) - _MAX_NAMES} more"
    style = SEVERITY_STYLE[finding.severity]
    # Escaped: names come from the scanned project, and Rich would read
    # "[link=...]" in one as markup.
    console.print(
        f"[{style}]{SEVERITY_LABEL[finding.severity]}[/{style}]  "
        f"[bold]{plain(finding.license_id)}[/bold]  {plain(shown)}"
    )
    lines = [plain(" ".join(finding.message.split()))]
    lines += [f"[dim]{plain(source)}[/dim]" for source in finding.evidence]
    if finding.eligible_tiers:
        lines.append(f"Eligible tiers: {', '.join(finding.eligible_tiers)}")
    if finding.remediation:
        lines.append(f"[bold]Fix:[/bold] {plain(' '.join(finding.remediation.split()))}")
    console.print(Padding("\n".join(lines), (0, 0, 1, 4), expand=False))


def render_terminal(
    findings: list[Finding],
    scan_target: str,
    quiet: bool = False,
    console: Console | None = None,
    fail_on: FailOn = "critical",
    waived: list[WaivedFinding] | None = None,
    packages_scanned: int = 0,
) -> int:
    console = console or Console()
    critical = [f for f in findings if f.severity == "critical"]
    warning = [f for f in findings if f.severity == "warning"]
    info = [f for f in findings if f.severity == "info"]
    unknown = [f for f in findings if f.severity == "unknown"]

    if not quiet:
        console.print(f"\n[bold]Obligo[/bold] — scan target: [cyan]{plain(scan_target)}[/cyan]\n")

        if findings:
            for finding in sorted(findings, key=lambda f: SEVERITY_ORDER[f.severity]):
                _print_finding(console, finding)
        elif packages_scanned:
            console.print("[bold green]No findings.[/bold green]")
        else:
            console.print("[bold yellow]No packages found, so nothing was checked.[/bold yellow]")

        for w in waived or []:
            expiry = f", expires {w.expires}" if w.expires else ""
            console.print(
                f"[dim]WAIVED {w.severity.upper()} {plain(w.rule_id)} for "
                f"{plain(', '.join(w.packages))} — {plain(w.reason)}{expiry}[/dim]"
            )

    summary = (
        f"{packages_scanned} packages: {len(critical)} critical, {len(warning)} warning, "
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
