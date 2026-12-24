"""
Project policy: the per-repo `.obligo.yaml` file that adapts
Obligo's behavior to decisions the scan itself can't know about —
"we purchased the n8n commercial license" (waivers), "our CI should fail on
unknown licenses too" (fail_on), "we maintain our own rules for internal
components" (rules_dir).

Waivers are deliberately loud: every suppressed finding travels with the
report (JSON `waived` key, dim terminal lines) so a waiver is an auditable
decision, not a silent hole. An expired waiver stops applying and surfaces
as a warning instead.
"""

import fnmatch
from datetime import date
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from obligo.core.evaluator import Finding
from obligo.core.license_normalize import normalize
from obligo.core.severity import SEVERITY_ORDER
from obligo.errors import ObligoError
from obligo.paths import inside, is_link

DEFAULT_POLICY_FILENAME = ".obligo.yaml"

FailOn = Literal["critical", "warning", "unknown", "info", "never"]


class Waiver(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rule_id: str
    # fnmatch patterns naming which affected packages the waiver covers;
    # empty means every package the rule fires for.
    packages: list[str] = Field(default_factory=list)
    # Required: a waiver without a recorded justification is unauditable.
    reason: str
    # Optional expiry — omit for perpetual waivers (e.g. a perpetual
    # commercial license). Expired waivers stop applying, loudly.
    expires: date | None = None


class Policy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # Findings at or above this severity (critical > warning > unknown >
    # info, matching SEVERITY_ORDER) make the scan exit non-zero. "never"
    # turns the exit-code gate off entirely (report-only mode).
    fail_on: FailOn = "critical"
    # Extra rules directory merged OVER the built-in rules DB (same-id rules
    # override; new ids are added). Relative paths resolve against the
    # policy file's own directory.
    rules_dir: Path | None = None
    waivers: list[Waiver] = Field(default_factory=list)


class WaivedFinding(BaseModel):
    """A finding (or part of one) suppressed by a waiver — kept in the
    report so the suppression is auditable."""

    rule_id: str
    severity: str
    packages: list[str]
    reason: str
    expires: date | None = None


def load_policy(path: Path, trusted: bool = True) -> Policy:
    """Loads and validates a policy file. One that was merely found in the
    current directory is not `trusted`: neither it nor its rules_dir may lead
    out of that directory. A missing file is a valid empty
    policy (the file is optional); a malformed one is a hard error — a
    policy that silently half-applies is worse than none."""
    if not trusted and is_link(path) and inside(path.parent, path) is None:
        raise ObligoError(f"{path} is a link out of this directory; name the file with --policy")
    if not path.exists():
        return Policy()
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as exc:
        raise ObligoError(f"Could not parse policy file {path} as YAML: {exc}") from exc
    try:
        policy = Policy.model_validate(raw)
    except ValidationError as exc:
        messages = []
        for err in exc.errors():
            field = ".".join(str(p) for p in err["loc"]) or "<root>"
            messages.append(f"  - {field}: {err['msg']}")
        raise ObligoError(f"Invalid policy file {path}:\n" + "\n".join(messages)) from exc
    if policy.rules_dir is not None and not trusted:
        rules_dir = inside(path.parent, path.parent, str(policy.rules_dir))
        files = rules_dir.glob("*.yaml") if rules_dir else []
        if rules_dir is None or any(is_link(f) and not inside(rules_dir, f) for f in files):
            raise ObligoError(
                f"{path}: rules_dir {policy.rules_dir} is outside this directory; if you trust "
                "that file, name it with --policy"
            )
        return policy.model_copy(update={"rules_dir": rules_dir})
    if policy.rules_dir is not None and not policy.rules_dir.is_absolute():
        policy = policy.model_copy(update={"rules_dir": path.parent / policy.rules_dir})
    return policy


def apply_waivers(
    findings: list[Finding],
    waivers: list[Waiver],
    today: date | None = None,
) -> tuple[list[Finding], list[WaivedFinding], list[str]]:
    """Returns (remaining findings, waived records, warnings). Waivers match
    per affected package: a finding only disappears entirely when every one
    of its packages is covered; otherwise the waived packages are removed
    and the finding stays for the rest."""
    today = today or date.today()
    warnings: list[str] = []
    active: list[Waiver] = []
    for waiver in waivers:
        if waiver.expires is not None and waiver.expires < today:
            warnings.append(
                f"Waiver for rule '{waiver.rule_id}' expired on {waiver.expires} "
                f"(reason was: {waiver.reason}) — no longer applied. Renew it or "
                "remove it from the policy file."
            )
        else:
            active.append(waiver)

    remaining: list[Finding] = []
    waived: list[WaivedFinding] = []
    for finding in findings:
        kept_packages = list(finding.affected_packages)
        for waiver in active:
            # normalize(): "BSL-1.1", our name for BUSL-1.1 before 0.6, still works.
            if finding.rule_id not in (waiver.rule_id, normalize(waiver.rule_id)):
                continue
            covered = [
                pkg
                for pkg in kept_packages
                if not waiver.packages or any(fnmatch.fnmatch(pkg, pat) for pat in waiver.packages)
            ]
            if covered:
                waived.append(
                    WaivedFinding(
                        rule_id=finding.rule_id,
                        severity=finding.severity,
                        packages=covered,
                        reason=waiver.reason,
                        expires=waiver.expires,
                    )
                )
                kept_packages = [pkg for pkg in kept_packages if pkg not in covered]
        if kept_packages:
            if len(kept_packages) != len(finding.affected_packages):
                finding = finding.model_copy(update={"affected_packages": kept_packages})
            remaining.append(finding)
    return remaining, waived, warnings


def exit_code_for(findings: list[Finding], fail_on: FailOn) -> int:
    if fail_on == "never":
        return 0
    threshold = SEVERITY_ORDER[fail_on]
    return 1 if any(SEVERITY_ORDER[f.severity] <= threshold for f in findings) else 0
