"""
Typer CLI: command declarations and presentation only (argument parsing,
Rich console output, exit codes). Business logic lives elsewhere — scanning
in scanner/, evaluation in core/evaluator.py, rendering in reporter/, rule
authoring in rules_wizard.py — so any of it is usable without going through
a terminal (see scripts/corpus_scan.py for an example).
"""

import shutil
from pathlib import Path
from typing import Optional

import typer
from jinja2 import Environment, FileSystemLoader
from rich.console import Console
from rich.table import Table

from licenseguard.core.context import load_context
from licenseguard.errors import LicenseGuardError
from licenseguard.core.evaluator import evaluate
from licenseguard.license_db.loader import find_rule_by_id, load_rules
from licenseguard.core.severity import SEVERITY_STYLE
from licenseguard.reporter.html import render_html
from licenseguard.reporter.terminal import render_json, render_terminal
from licenseguard.scanner.codebase import scan_codebase
from licenseguard.scanner.docker_image import scan_docker_image
from licenseguard.scanner.process_list import scan_k8s
from licenseguard.scanner.remote import parse_ssh_target, scan_ssh
from licenseguard.storage import list_scan_runs, record_scan
from licenseguard.bundle import check_local_image_exists, create_bundle, local_image_ref
from licenseguard.limitations import KNOWN_LIMITATIONS
from licenseguard.rules_wizard import run_wizard
from licenseguard import __version__


def _version_callback(value: bool):
    if value:
        print(f"licenseguard {__version__}")
        raise typer.Exit()


app = typer.Typer(name="licenseguard", no_args_is_help=True)
scan_app = typer.Typer(no_args_is_help=True)
db_app = typer.Typer(no_args_is_help=True)
bundle_app = typer.Typer(no_args_is_help=True)
app.add_typer(scan_app, name="scan")
app.add_typer(db_app, name="db")
app.add_typer(bundle_app, name="bundle")

console = Console()

_TEMPLATES_DIR = Path(__file__).parent / "templates"


@app.callback()
def main(
    version: Optional[bool] = typer.Option(
        None, "--version", callback=_version_callback, is_eager=True, help="Show version and exit"
    ),
):
    pass


@app.command()
def init(
    path: Path = typer.Argument(Path("context.yaml")),
    force: bool = typer.Option(False, "--force", help="Overwrite existing file"),
):
    """Create a context.yaml template in the current directory."""
    if path.exists() and not force:
        console.print(f"[red]{path} already exists. Use --force to overwrite.[/red]")
        raise typer.Exit(code=2)

    env = Environment(loader=FileSystemLoader(_TEMPLATES_DIR))
    template = env.get_template("context.yaml.j2")
    path.write_text(template.render())
    console.print(f"[green]Wrote {path}[/green]")


@app.command()
def doctor():
    """Check that external scanning tools are installed."""
    tools = [
        "syft",
        "pip-licenses",
        "license-checker",
        "go-licenses",
        "cargo-license",
        "license_finder",
        "composer",
        "dotnet-project-licenses",
        "scancode",
        "kubectl",
    ]
    table = Table()
    table.add_column("Tool")
    table.add_column("Status")
    table.add_column("Install command")

    install_cmds = {
        "syft": "brew install syft",
        "pip-licenses": "pip install pip-licenses",
        "license-checker": "npm install -g license-checker",
        "go-licenses": "go install github.com/google/go-licenses@latest",
        "cargo-license": "cargo install cargo-license",
        "license_finder": "gem install license_finder",
        "composer": "brew install composer (or see getcomposer.org)",
        "dotnet-project-licenses": "dotnet tool install --global dotnet-project-licenses",
        "scancode": "pip install scancode-toolkit (also requires: brew install libmagic)",
        "kubectl": "brew install kubectl",
    }

    for tool in tools:
        found = shutil.which(tool) is not None
        status = "[green]found[/green]" if found else "[red]missing[/red]"
        table.add_row(tool, status, "" if found else install_cmds[tool])

    console.print(table)


@app.command()
def limitations():
    """Show LicenseGuard's known limitations — read this before trusting a clean scan."""
    for lim in KNOWN_LIMITATIONS:
        console.print(f"\n[bold yellow]{lim.summary}[/bold yellow]")
        console.print(lim.detail)
    console.print(f"\n[dim]{len(KNOWN_LIMITATIONS)} known limitations. Full detail in README.md.[/dim]")


@app.command()
def history(limit: int = typer.Option(20, "--limit")):
    """Show past scan runs recorded in ~/.licenseguard/db.sqlite."""
    runs = list_scan_runs(limit=limit)
    if not runs:
        console.print("[dim]No scan history yet — run a scan first.[/dim]")
        return

    table = Table()
    table.add_column("Scanned at")
    table.add_column("Target")
    table.add_column("Packages")
    table.add_column("Critical")
    table.add_column("Warning")
    table.add_column("Info")
    table.add_column("Unknown")

    for run in runs:
        critical = run["critical_count"]
        style = "bold red" if critical else "dim"
        table.add_row(
            run["scanned_at"],
            run["target"],
            str(run["total_packages"]),
            f"[{style}]{critical}[/{style}]",
            str(run["warning_count"]),
            str(run["info_count"]),
            str(run["unknown_count"]),
        )

    console.print(table)


def _load_context_or_exit(context_path: Path):
    try:
        return load_context(context_path)
    except LicenseGuardError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=2)


def _report(sbom, context, fmt: str, output: Optional[Path], quiet: bool) -> int:
    rules = load_rules()
    findings = evaluate(sbom, context, rules)
    record_scan(sbom, context, findings)

    if fmt == "json":
        # Never print anything via Rich here — stdout must stay pure JSON for
        # `--json | jq` to work. Warnings and limitations travel as payload
        # keys instead of a printed banner (see render_json).
        output_text = render_json(findings, warnings=sbom.warnings)
        if output:
            output.write_text(output_text)
            console.print(f"[green]Wrote {output}[/green]")
        else:
            print(output_text)
        return 1 if any(f.severity == "critical" for f in findings) else 0

    for warning in sbom.warnings:
        console.print(f"[bold yellow]WARNING: {warning}[/bold yellow]")
    if not quiet:
        console.print(
            f"[dim]{len(KNOWN_LIMITATIONS)} known limitations apply — "
            f"run `licenseguard limitations` for details[/dim]"
        )

    if fmt == "html":
        html = render_html(findings, sbom, context)
        out_path = output or Path("report.html")
        out_path.write_text(html)
        console.print(f"[green]Wrote {out_path}[/green]")
        return 1 if any(f.severity == "critical" for f in findings) else 0

    return render_terminal(findings, sbom.scan_target, quiet=quiet, console=console)


def _run_scan_command(scan_fn, ctx, fmt: str, output: Optional[Path], quiet: bool):
    """
    Shared scaffolding for every `scan *` command: run `scan_fn()` (mapping
    a LicenseGuardError to a clean exit-2 instead of a traceback), then
    report and exit with the evaluator's exit code. `scan_fn` takes no
    arguments — command-specific scan arguments and any scan-specific side
    effects (e.g. the compose-images notice below) are captured in a
    closure at the call site. Context is loaded by the caller, not here —
    scan_ssh_cmd needs it validated before its target/bastion parsing and
    password prompt, so every command loads it first, uniformly. Always
    raises typer.Exit; never returns.
    """
    try:
        sbom = scan_fn()
    except LicenseGuardError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=2)

    exit_code = _report(sbom, ctx, fmt, output, quiet)
    raise typer.Exit(code=exit_code)


@scan_app.command("codebase")
def scan_codebase_cmd(
    path: Path = typer.Argument(...),
    context: Path = typer.Option(Path("context.yaml"), "--context", "-c"),
    output: Optional[Path] = typer.Option(None, "--output", "-o"),
    fmt: str = typer.Option("terminal", "--format", "-f", help="terminal|html|json"),
    quiet: bool = typer.Option(False, "--quiet", "-q"),
    deep: bool = typer.Option(
        False, "--deep", help="Also run ScanCode text-detection on vendored/undeclared files (slower)"
    ),
):
    """Scan a local codebase directory (npm/pip/go/cargo/bundler/composer/nuget)."""
    ctx = _load_context_or_exit(context)

    def do_scan():
        sbom = scan_codebase(path, deep=deep)
        if sbom.compose_images and not quiet:
            console.print(
                f"[yellow]Found docker-compose.yml referencing: {', '.join(sbom.compose_images)}. "
                f"Run `licenseguard scan docker <image>` to scan these.[/yellow]"
            )
        return sbom

    _run_scan_command(do_scan, ctx, fmt, output, quiet)


@scan_app.command("docker")
def scan_docker_cmd(
    image: str = typer.Argument(...),
    context: Path = typer.Option(Path("context.yaml"), "--context", "-c"),
    output: Optional[Path] = typer.Option(None, "--output", "-o"),
    fmt: str = typer.Option("terminal", "--format", "-f", help="terminal|html|json"),
    quiet: bool = typer.Option(False, "--quiet", "-q"),
    offline: bool = typer.Option(
        False, "--offline", help="Only scan images already pulled locally; never contact a registry"
    ),
):
    """Scan a Docker image via syft."""
    ctx = _load_context_or_exit(context)

    def do_scan():
        target = image
        if offline:
            check_local_image_exists(target)
            target = local_image_ref(target)
        return scan_docker_image(target)

    _run_scan_command(do_scan, ctx, fmt, output, quiet)


@bundle_app.command("create")
def bundle_create(
    output: Path = typer.Option(Path("licenseguard-bundle.tar.gz"), "--output", "-o"),
    include_syft: bool = typer.Option(True, "--include-syft/--no-syft"),
):
    """Create a portable bundle for scanning in air-gapped environments."""
    manifest = create_bundle(output, include_syft=include_syft)
    console.print(f"[green]Wrote {output}[/green]")
    for line in manifest:
        style = "yellow" if line.startswith("SKIPPED") else "dim"
        console.print(f"[{style}]{line}[/{style}]")


def _split_user_host(value: str, flag_name: str) -> tuple[str, str]:
    try:
        return parse_ssh_target(value)
    except ValueError as exc:
        console.print(f"[red]{flag_name} {exc}[/red]")
        raise typer.Exit(code=2)


@scan_app.command("ssh")
def scan_ssh_cmd(
    target: str = typer.Argument(..., help="user@host"),
    key: Optional[str] = typer.Option(None, "--key", help="Path to SSH private key"),
    target_key: Optional[str] = typer.Option(
        None, "--target-key", help="Separate key for the target host, if different from --key"
    ),
    bastion: Optional[str] = typer.Option(None, "--bastion", help="user@bastion_host"),
    port: int = typer.Option(22, "--port"),
    password: bool = typer.Option(
        False, "--password", help="Prompt interactively for a password (never pass it as a value)"
    ),
    context: Path = typer.Option(Path("context.yaml"), "--context", "-c"),
    output: Optional[Path] = typer.Option(None, "--output", "-o"),
    fmt: str = typer.Option("terminal", "--format", "-f", help="terminal|html|json"),
    quiet: bool = typer.Option(False, "--quiet", "-q"),
):
    """Scan a remote server over SSH, optionally via a bastion host."""
    ctx = _load_context_or_exit(context)

    username, host = _split_user_host(target, "target")

    pwd = None
    if password:
        import getpass

        pwd = getpass.getpass(f"Password for {username}@{host}: ")

    bastion_username = bastion_host = None
    if bastion:
        bastion_username, bastion_host = _split_user_host(bastion, "--bastion")

    def do_scan():
        return scan_ssh(
            host=host,
            username=username,
            port=port,
            key_path=key,
            password=pwd,
            bastion_host=bastion_host,
            bastion_username=bastion_username,
            target_key_path=target_key,
        )

    _run_scan_command(do_scan, ctx, fmt, output, quiet)


@scan_app.command("k8s")
def scan_k8s_cmd(
    namespace: Optional[str] = typer.Option(None, "--namespace"),
    kubeconfig: Optional[str] = typer.Option(None, "--kubeconfig"),
    context: Path = typer.Option(Path("context.yaml"), "--context", "-c"),
    output: Optional[Path] = typer.Option(None, "--output", "-o"),
    fmt: str = typer.Option("terminal", "--format", "-f", help="terminal|html|json"),
    quiet: bool = typer.Option(False, "--quiet", "-q"),
):
    """Scan container images running in a Kubernetes namespace (or all namespaces)."""
    ctx = _load_context_or_exit(context)
    _run_scan_command(lambda: scan_k8s(namespace=namespace, kubeconfig=kubeconfig), ctx, fmt, output, quiet)


@db_app.command("add")
def db_add():
    """Interactively build a new license rule by answering Y/N questions —
    no YAML required. Saved to license_db/rules/custom.yaml."""
    run_wizard()


@db_app.command("list")
def db_list():
    """List all known licenses in the rules database."""
    rules = load_rules()
    table = Table()
    table.add_column("ID")
    table.add_column("Name")
    table.add_column("Risk tier")

    for rule in sorted(rules, key=lambda r: (r.risk_tier, r.id)):
        table.add_row(rule.id, rule.name, rule.risk_tier)

    console.print(table)


@db_app.command("show")
def db_show(license_id: str = typer.Argument(...)):
    """Show full rules for one license."""
    rules = load_rules()
    rule = find_rule_by_id(rules, license_id)
    if rule is None:
        console.print(f"[red]License {license_id} not found in database.[/red]")
        raise typer.Exit(code=2)

    console.print(f"[bold]{rule.id}[/bold] — {rule.name}")
    console.print(f"Risk tier: {rule.risk_tier}")
    if rule.package_patterns:
        console.print(f"Package patterns: {', '.join(rule.package_patterns)}")

    if not rule.violations:
        console.print("[green]No restrictions under any deployment model.[/green]")
        return

    for violation in rule.violations:
        color = SEVERITY_STYLE[violation.severity]
        console.print(f"\n[{color}]{violation.severity.upper()}[/{color}] — condition: {violation.condition}")
        console.print(violation.message.strip())
        if violation.remediation:
            console.print(f"[dim]Remediation: {violation.remediation.strip()}[/dim]")
        for tier in violation.tiers:
            console.print(f"  [dim]Tier '{tier.name}': eligibility {tier.eligibility}[/dim]")

    if rule.references:
        console.print(f"\n[dim]References: {', '.join(rule.references)}[/dim]")


if __name__ == "__main__":
    app()
