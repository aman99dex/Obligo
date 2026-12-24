"""
Typer CLI: command declarations and presentation only (argument parsing,
Rich console output, exit codes). Business logic lives elsewhere — scanning
in scanner/, evaluation in core/evaluator.py, rendering in reporter/, rule
authoring in rules_wizard.py — so any of it is usable without going through
a terminal.
"""

import logging
import shutil
import sys
from pathlib import Path

import typer
from jinja2 import Environment, FileSystemLoader
from rich.console import Console
from rich.table import Table

from obligo import __version__
from obligo.bundle import check_local_image_exists, create_bundle, local_image_ref
from obligo.core.context import load_context
from obligo.core.evaluator import evaluate
from obligo.core.severity import SEVERITY_STYLE
from obligo.errors import ObligoError
from obligo.license_db.loader import find_rule_by_id, load_rules
from obligo.limitations import KNOWN_LIMITATIONS
from obligo.paths import inside, is_link
from obligo.policy import (
    DEFAULT_POLICY_FILENAME,
    Policy,
    apply_waivers,
    exit_code_for,
    load_policy,
)
from obligo.reporter.html import render_html
from obligo.reporter.standards import render_cyclonedx, render_sarif
from obligo.reporter.terminal import clean, plain, render_json, render_terminal
from obligo.rules_wizard import run_wizard
from obligo.scanner.codebase import scan_codebase
from obligo.scanner.docker_image import scan_docker_image
from obligo.scanner.process_list import scan_k8s
from obligo.scanner.remote import parse_ssh_target, scan_ssh
from obligo.scanner.sbom_file import scan_sbom_file
from obligo.storage import list_scan_runs, record_scan


def _version_callback(value: bool):
    if value:
        print(f"obligo {__version__}")
        raise typer.Exit()


app = typer.Typer(name="obligo", no_args_is_help=True)
scan_app = typer.Typer(no_args_is_help=True)
db_app = typer.Typer(no_args_is_help=True)
bundle_app = typer.Typer(no_args_is_help=True)
app.add_typer(scan_app, name="scan")
app.add_typer(db_app, name="db")
app.add_typer(bundle_app, name="bundle")

console = Console()
logger = logging.getLogger(__name__)

_TEMPLATES_DIR = Path(__file__).parent / "templates"


@app.callback()
def main(
    version: bool | None = typer.Option(
        None, "--version", callback=_version_callback, is_eager=True, help="Show version and exit"
    ),
):
    for stream in (sys.stdout, sys.stderr):
        # A pipe on Windows is cp1252, which has no character for many names.
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    logging.basicConfig(format="%(message)s")
    for handler in logging.getLogger().handlers:
        handler.addFilter(_clean_log_record)


def _clean_log_record(record: logging.LogRecord) -> bool:
    """Warnings quote file and package names, so stderr needs clean() too."""
    record.msg, record.args = clean(record.getMessage()), ()
    return True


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
    path.write_text(template.render(), encoding="utf-8")
    console.print(f"[green]Wrote {path}[/green]")


@app.command()
def doctor():
    """Check which optional external tools are installed."""
    # Codebase and SBOM scans need none of these.
    tools = {
        "syft": ("scan docker / ssh / k8s", "https://github.com/anchore/syft#installation"),
        "scancode": ("scan codebase --deep", "pip install scancode-toolkit"),
        "kubectl": ("scan k8s", "https://kubernetes.io/docs/tasks/tools/"),
    }
    table = Table("Tool", "Needed for", "Status", "Install")
    for tool, (purpose, install) in tools.items():
        found = shutil.which(tool) is not None
        status = "[green]found[/green]" if found else "[red]missing[/red]"
        table.add_row(tool, purpose, status, "" if found else install)
    console.print(table)


@app.command()
def limitations():
    """Show Obligo's known limitations — read this before trusting a clean scan."""
    for lim in KNOWN_LIMITATIONS:
        console.print(f"\n[bold yellow]{lim.summary}[/bold yellow]")
        console.print(lim.detail)
    console.print(f"\n[dim]{len(KNOWN_LIMITATIONS)} known limitations. [/dim]")


@app.command()
def history(limit: int = typer.Option(20, "--limit")):
    """Show past scan runs recorded in ~/.obligo/db.sqlite."""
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
            plain(run["target"]),
            str(run["total_packages"]),
            f"[{style}]{critical}[/{style}]",
            str(run["warning_count"]),
            str(run["info_count"]),
            str(run["unknown_count"]),
        )

    console.print(table)


def _load_context_or_exit(context_path: Path):
    try:
        if context_path == Path("context.yaml") and is_link(context_path):  # found, not named
            if inside(Path(), Path(), context_path.name) is None:
                raise ObligoError(f"{context_path} is a link out of this directory")
        return load_context(context_path)
    except ObligoError as exc:
        console.print(f"[red]{plain(exc)}[/red]")
        raise typer.Exit(code=2)


def _report(
    sbom,
    context,
    fmt: str,
    output: Path | None,
    quiet: bool,
    policy: Policy | None = None,
    fail_on_override: str | None = None,
) -> int:
    policy = policy or Policy()
    extra_dirs = [policy.rules_dir] if policy.rules_dir else []
    rules = load_rules(extra_dirs=extra_dirs)
    findings = evaluate(sbom, context, rules)
    findings, waived, waiver_warnings = apply_waivers(findings, policy.waivers)
    warnings = list(sbom.warnings) + waiver_warnings
    fail_on = fail_on_override or policy.fail_on
    try:
        record_scan(sbom, context, findings)
    except Exception as exc:
        # History persistence is a side concern — an unwritable
        # ~/.obligo/db.sqlite (read-only home, disk full, concurrent
        # lock) must never destroy the report of a scan that succeeded.
        # logging writes to stderr, keeping JSON-mode stdout pure.
        logger.warning("Could not record scan history (%s) — the report is unaffected.", exc)

    if fmt in ("json", "cyclonedx", "sarif"):
        # Never print anything via Rich here — stdout must stay pure JSON for
        # `--json | jq` to work. Warnings and limitations travel as payload
        # keys instead of a printed banner (see render_json).
        if fmt == "cyclonedx":
            output_text = render_cyclonedx(sbom)
        elif fmt == "sarif":
            output_text = render_sarif(findings, sbom)
        else:
            output_text = render_json(
                findings, warnings=warnings, waived=waived, packages_scanned=len(sbom.packages)
            )
        if output:
            # Explicit UTF-8: license texts and author names are routinely
            # non-ASCII, and the platform default on Windows (cp1252) would
            # fail the write after a fully successful scan.
            output.write_text(output_text, encoding="utf-8")
            console.print(f"[green]Wrote {output}[/green]")
        else:
            print(output_text)
        return exit_code_for(findings, fail_on)

    for warning in warnings:
        console.print(f"[bold yellow]WARNING: {plain(warning)}[/bold yellow]")
    if not quiet:
        console.print(
            f"[dim]{len(KNOWN_LIMITATIONS)} known limitations apply — "
            f"run `obligo limitations` for details[/dim]"
        )

    if fmt == "html":
        html = render_html(findings, sbom, context, warnings=warnings, waived=waived)
        out_path = output or Path("report.html")
        out_path.write_text(html, encoding="utf-8")
        console.print(f"[green]Wrote {out_path}[/green]")
        return exit_code_for(findings, fail_on)

    if output:
        with output.open("w", encoding="utf-8") as file:
            return render_terminal(
                findings,
                sbom.scan_target,
                console=Console(file=file, width=100),
                fail_on=fail_on,
                waived=waived,
                packages_scanned=len(sbom.packages),
            )
    return render_terminal(
        findings,
        sbom.scan_target,
        quiet=quiet,
        console=console,
        fail_on=fail_on,
        waived=waived,
        packages_scanned=len(sbom.packages),
    )


_FORMATS = ("terminal", "html", "json", "cyclonedx", "sarif")
_FAIL_ON_CHOICES = ("critical", "warning", "unknown", "info", "never")


def _run_scan_command(
    scan_fn,
    ctx,
    fmt: str,
    output: Path | None,
    quiet: bool,
    strict: bool = False,
    policy_path: Path | None = None,
    fail_on: str | None = None,
):
    """
    Shared scaffolding for every `scan *` command: run `scan_fn()` (mapping
    a ObligoError to a clean exit-2 instead of a traceback), then
    report and exit with the evaluator's exit code. `scan_fn` takes no
    arguments — command-specific scan arguments and any scan-specific side
    effects (e.g. the compose-images notice below) are captured in a
    closure at the call site. Context is loaded by the caller, not here —
    scan_ssh_cmd needs it validated before its target/bastion parsing and
    password prompt, so every command loads it first, uniformly. Always
    raises typer.Exit; never returns.

    With `strict`, any scan warning (a skipped scanner, an unreachable
    image) is treated as failure: an incomplete scan reporting "no findings"
    is exactly how a CI gate goes green on nothing.
    """
    if fmt not in _FORMATS:
        console.print(f"[red]--format must be one of {'|'.join(_FORMATS)}[/red]")
        raise typer.Exit(code=2)
    if fail_on is not None and fail_on not in _FAIL_ON_CHOICES:
        console.print(f"[red]--fail-on must be one of {'|'.join(_FAIL_ON_CHOICES)}[/red]")
        raise typer.Exit(code=2)
    try:
        policy = load_policy(
            policy_path or Path(DEFAULT_POLICY_FILENAME), trusted=policy_path is not None
        )
    except ObligoError as exc:
        console.print(f"[red]{plain(exc)}[/red]")
        raise typer.Exit(code=2)

    try:
        sbom = scan_fn()
    except ObligoError as exc:
        console.print(f"[red]{plain(exc)}[/red]")
        raise typer.Exit(code=2)

    exit_code = _report(sbom, ctx, fmt, output, quiet, policy=policy, fail_on_override=fail_on)
    if strict and sbom.warnings:
        # stderr, so JSON-mode stdout stays pure.
        Console(stderr=True).print(
            f"[bold red]--strict: {len(sbom.warnings)} scan warning(s) — this scan "
            "may be incomplete, treating as failure.[/bold red]"
        )
        raise typer.Exit(code=2)
    raise typer.Exit(code=exit_code)


@scan_app.command("codebase")
def scan_codebase_cmd(
    path: Path = typer.Argument(...),
    context: Path = typer.Option(Path("context.yaml"), "--context", "-c"),
    output: Path | None = typer.Option(None, "--output", "-o"),
    fmt: str = typer.Option(
        "terminal", "--format", "-f", help="terminal|html|json|cyclonedx|sarif"
    ),
    quiet: bool = typer.Option(False, "--quiet", "-q"),
    deep: bool = typer.Option(
        False,
        "--deep",
        help="Also run ScanCode text-detection on vendored/undeclared files (slower)",
    ),
    strict: bool = typer.Option(
        False, "--strict", help="Exit 2 if any scanner was skipped or degraded (CI gate)"
    ),
    offline: bool = typer.Option(
        False,
        "--offline",
        help="Never contact package registries; licences the lockfiles do not record "
        "are reported as unknown",
    ),
    exclude: list[str] = typer.Option(
        [], "--exclude", help="Directory to leave out, relative to PATH; globs allowed, repeatable"
    ),
    policy_file: Path | None = typer.Option(
        None,
        "--policy",
        help=f"Policy file (waivers, fail_on, rules_dir); defaults to {DEFAULT_POLICY_FILENAME} when present",
    ),
    fail_on: str | None = typer.Option(
        None,
        "--fail-on",
        help="critical|warning|unknown|info|never — overrides the policy file's fail_on",
    ),
):
    """Scan a directory: npm, pip, Go, Cargo, Bundler, Composer, NuGet, Maven, Gradle.

    Reads lockfiles (or what is installed next to them) without running any
    package manager, then asks public registries for the licences those files
    do not record. Packages which the project marks as coming from git or a
    private registry are not looked up; see docs/REFERENCE.md for what cannot be
    told, and --offline to send nothing."""
    ctx = _load_context_or_exit(context)

    def do_scan():
        sbom = scan_codebase(path, deep=deep, online=not offline, exclude=exclude)
        if sbom.compose_images and not quiet:
            Console(stderr=True).print(
                f"[yellow]Found a compose file referencing: {plain(', '.join(sbom.compose_images))}. "
                f"Run `obligo scan docker <image>` to scan these.[/yellow]"
            )
        return sbom

    _run_scan_command(
        do_scan, ctx, fmt, output, quiet, strict=strict, policy_path=policy_file, fail_on=fail_on
    )


@scan_app.command("docker")
def scan_docker_cmd(
    image: str = typer.Argument(...),
    context: Path = typer.Option(Path("context.yaml"), "--context", "-c"),
    output: Path | None = typer.Option(None, "--output", "-o"),
    fmt: str = typer.Option(
        "terminal", "--format", "-f", help="terminal|html|json|cyclonedx|sarif"
    ),
    quiet: bool = typer.Option(False, "--quiet", "-q"),
    offline: bool = typer.Option(
        False,
        "--offline",
        help="Only scan images already pulled locally; never contact any registry",
    ),
    strict: bool = typer.Option(
        False, "--strict", help="Exit 2 if any part of the scan was skipped or degraded (CI gate)"
    ),
    policy_file: Path | None = typer.Option(
        None,
        "--policy",
        help=f"Policy file (waivers, fail_on, rules_dir); defaults to {DEFAULT_POLICY_FILENAME} when present",
    ),
    fail_on: str | None = typer.Option(
        None,
        "--fail-on",
        help="critical|warning|unknown|info|never — overrides the policy file's fail_on",
    ),
):
    """Scan a Docker image via syft."""
    ctx = _load_context_or_exit(context)

    def do_scan():
        target = image
        if offline:
            check_local_image_exists(target)
            target = local_image_ref(target)
        return scan_docker_image(target, online=not offline)

    _run_scan_command(
        do_scan, ctx, fmt, output, quiet, strict=strict, policy_path=policy_file, fail_on=fail_on
    )


@scan_app.command("sbom")
def scan_sbom_cmd(
    path: Path = typer.Argument(..., help="CycloneDX JSON or SPDX 2.x JSON file"),
    context: Path = typer.Option(Path("context.yaml"), "--context", "-c"),
    output: Path | None = typer.Option(None, "--output", "-o"),
    fmt: str = typer.Option(
        "terminal", "--format", "-f", help="terminal|html|json|cyclonedx|sarif"
    ),
    quiet: bool = typer.Option(False, "--quiet", "-q"),
    offline: bool = typer.Option(
        False, "--offline", help="Do not ask package registries for licences the SBOM lacks"
    ),
    strict: bool = typer.Option(
        False, "--strict", help="Exit 2 if any part of the scan was skipped or degraded (CI gate)"
    ),
    policy_file: Path | None = typer.Option(
        None,
        "--policy",
        help=f"Policy file (waivers, fail_on, rules_dir); defaults to {DEFAULT_POLICY_FILENAME} when present",
    ),
    fail_on: str | None = typer.Option(
        None,
        "--fail-on",
        help="critical|warning|unknown|info|never — overrides the policy file's fail_on",
    ),
):
    """Evaluate an SBOM another tool produced (syft, Trivy, a build plugin)."""
    ctx = _load_context_or_exit(context)
    _run_scan_command(
        lambda: scan_sbom_file(path, online=not offline),
        ctx,
        fmt,
        output,
        quiet,
        strict=strict,
        policy_path=policy_file,
        fail_on=fail_on,
    )


@bundle_app.command("create")
def bundle_create(
    output: Path = typer.Option(Path("obligo-bundle.tar.gz"), "--output", "-o"),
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
        console.print(f"[red]{flag_name} {plain(exc)}[/red]")
        raise typer.Exit(code=2)


@scan_app.command("ssh")
def scan_ssh_cmd(
    target: str = typer.Argument(..., help="user@host"),
    key: str | None = typer.Option(None, "--key", help="Path to SSH private key"),
    target_key: str | None = typer.Option(
        None, "--target-key", help="Separate key for the target host, if different from --key"
    ),
    bastion: str | None = typer.Option(None, "--bastion", help="user@bastion_host"),
    port: int = typer.Option(22, "--port"),
    password: bool = typer.Option(
        False, "--password", help="Prompt interactively for a password (never pass it as a value)"
    ),
    context: Path = typer.Option(Path("context.yaml"), "--context", "-c"),
    output: Path | None = typer.Option(None, "--output", "-o"),
    fmt: str = typer.Option(
        "terminal", "--format", "-f", help="terminal|html|json|cyclonedx|sarif"
    ),
    quiet: bool = typer.Option(False, "--quiet", "-q"),
    strict: bool = typer.Option(
        False, "--strict", help="Exit 2 if any image or subsystem couldn't be scanned (CI gate)"
    ),
    insecure_accept_hostkeys: bool = typer.Option(
        False,
        "--insecure-accept-hostkeys",
        help="Trust unknown SSH host keys without verification (vulnerable to MITM — "
        "prefer adding the host to known_hosts)",
    ),
    policy_file: Path | None = typer.Option(
        None,
        "--policy",
        help=f"Policy file (waivers, fail_on, rules_dir); defaults to {DEFAULT_POLICY_FILENAME} when present",
    ),
    fail_on: str | None = typer.Option(
        None,
        "--fail-on",
        help="critical|warning|unknown|info|never — overrides the policy file's fail_on",
    ),
):
    """Scan a remote server over SSH, optionally via a bastion host.

    Note: container images found on the remote host are scanned by pulling
    them with the LOCAL syft — this machine needs registry access to those
    images. Images that exist only in the remote Docker daemon are reported
    as NOT scanned."""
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
            accept_unknown_hostkeys=insecure_accept_hostkeys,
        )

    _run_scan_command(
        do_scan, ctx, fmt, output, quiet, strict=strict, policy_path=policy_file, fail_on=fail_on
    )


@scan_app.command("k8s")
def scan_k8s_cmd(
    namespace: str | None = typer.Option(None, "--namespace"),
    kubeconfig: str | None = typer.Option(None, "--kubeconfig"),
    context: Path = typer.Option(Path("context.yaml"), "--context", "-c"),
    output: Path | None = typer.Option(None, "--output", "-o"),
    fmt: str = typer.Option(
        "terminal", "--format", "-f", help="terminal|html|json|cyclonedx|sarif"
    ),
    quiet: bool = typer.Option(False, "--quiet", "-q"),
    strict: bool = typer.Option(
        False, "--strict", help="Exit 2 if any image couldn't be scanned (CI gate)"
    ),
    policy_file: Path | None = typer.Option(
        None,
        "--policy",
        help=f"Policy file (waivers, fail_on, rules_dir); defaults to {DEFAULT_POLICY_FILENAME} when present",
    ),
    fail_on: str | None = typer.Option(
        None,
        "--fail-on",
        help="critical|warning|unknown|info|never — overrides the policy file's fail_on",
    ),
):
    """Scan container images running in a Kubernetes namespace (or all namespaces).

    Note: images are scanned by pulling them with the LOCAL syft — this
    machine needs registry access/credentials for the cluster's images."""
    ctx = _load_context_or_exit(context)
    _run_scan_command(
        lambda: scan_k8s(namespace=namespace, kubeconfig=kubeconfig),
        ctx,
        fmt,
        output,
        quiet,
        strict=strict,
        policy_path=policy_file,
        fail_on=fail_on,
    )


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
        console.print(
            f"\n[{color}]{violation.severity.upper()}[/{color}] — condition: {violation.condition or 'always'}"
        )
        console.print(violation.message.strip())
        if violation.remediation:
            console.print(f"[dim]Remediation: {violation.remediation.strip()}[/dim]")
        for tier in violation.tiers:
            console.print(f"  [dim]Tier '{tier.name}': eligibility {tier.eligibility}[/dim]")

    if rule.references:
        console.print(f"\n[dim]References: {', '.join(rule.references)}[/dim]")


if __name__ == "__main__":
    app()
