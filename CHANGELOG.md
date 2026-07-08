# Changelog

## 0.3.0 (cont'd) — No-license handling, rule wizard, codebase reorganization

**No declared license is now a real, context-driven finding, not a buried
afterthought.** Previously, "no LICENSE file / no license field anywhere"
and "a license was declared but not recognized" both collapsed into the
same `unknown`-severity bucket — and `unknown` sorted *below* `info`,
making it the least visible finding LicenseGuard produced. Now:
- `NO-LICENSE-FOUND` is its own canonical id (`core/license_normalize.py`)
  with a real rule (`license_db/rules/no_license.yaml`): CRITICAL under
  `distributed`/`embedded`/`saas`, WARNING under `internal`. Legally, no
  license typically means no usage rights were granted at all.
- `UNRECOGNIZED-LICENSE` replaces the old `"unknown"` canonical id for
  declared-but-unparseable strings — the previous choice of literally
  `"unknown"` collided with the same word being one of the tokens meaning
  "no license found," breaking `normalize()`'s own idempotence guarantee
  for a real (fuzz-discovered) input.
- Severity ordering fixed: `unknown` now outranks `info` (`core/severity.py`,
  newly the single shared source for this — previously defined
  independently and inconsistently in three places).
- `scanner/remote.py`'s SSH-scanned dpkg/rpm/bare-dependency packages (which
  have zero license info by construction) now correctly flow through
  `NO-LICENSE-FOUND` instead of a hardcoded, now-stale `"unknown"` literal.

**New: `licenseguard db add`**, an interactive Y/N wizard
(`rules_wizard.py`) that builds a new license rule without hand-writing
YAML — walks the same condition shapes already used across
`copyleft.yaml`/`commercial.yaml` (disclosure scope, network triggers,
paid-distribution restrictions with company-size tiers, anti-competition,
anti-managed-service). Deterministic template, not an LLM — every question
maps to a `Context` field the engine already evaluates, so the wizard can't
produce a rule the evaluator doesn't already know how to run. Verified by
reconstructing the real SSPL-1.0 rule from scratch and confirming an exact
condition-shape match; validates against the rules database and rolls back
the write if the result wouldn't load cleanly.

**Codebase reorganization** for maintainability: `scanner/codebase.py`
(582 lines mixing 7 scanners + manifest discovery + compose parsing +
ScanCode integration) split into `scanner/manifests.py` (the 7 scanners,
now sharing a `_run_tool()` helper and consistent soft-fail-on-tool-error
behavior — npm/pip previously hard-aborted the whole scan on a tool crash,
inconsistent with the other 5) and a slimmed `scanner/codebase.py`
(orchestration only). `context.py`/`evaluator.py`/`sbom.py`/
`license_normalize.py`/`severity.py` moved into a new `core/` package,
mirroring the existing `scanner/`/`reporter/`/`license_db/` grouping.
`cli.py`'s four `scan *` commands' identical try/except/report/exit
boilerplate collapsed into one `_run_scan_command()` helper. `db_show` now
uses `license_db/loader.py`'s existing (previously uncalled)
`find_rule_by_id` instead of reimplementing the lookup inline.

**New `SYSTEM_DESIGN.md`** documenting the scan → normalize → evaluate →
report pipeline, the condition-matching DSL, the severity model, and
extension points — written for a contributor who didn't build this.

## 0.3.0 — Audit-driven correctness hardening, 4 new ecosystems

Prompted by an internal audit hunting for logic that passed `pytest` but was
subtly overfit to the test suite rather than genuinely general. No hardcoded
test-fixture leakage was found, but several under-tested integration seams
were hiding real bugs — all fixed here, each backed by a new regression test:

**Correctness fixes:**
- Compound/multi-license strings (e.g. `"MIT OR GPL-2.0"`, or Debian's
  multi-file `"AGPL-3.0 OR GD OR ISC OR LGPL-2.0"` declarations) previously
  matched no rule at all and silently degraded to an INFO "uncatalogued"
  finding — the real copyleft exposure was dropped. `find_rules_for_package`
  now evaluates every component independently.
- `normalize()` now handles SPDX shapes it previously returned "unknown"
  for: "or later" trove-classifier phrasing, FSF `+` shorthand, `WITH
  <exception>` clauses, and parenthesized expressions like
  `"(MIT OR Apache-2.0)"`.
- Syft `binary`-type artifacts (e.g. `busybox`) are now tagged
  `ecosystem="os"`, closing a gap where they could reproduce the exact
  false-positive class the 0.2.0 fix targeted (only `apk`/`deb`/`rpm` were
  covered before).
- `scan codebase` now recursively discovers manifests at any depth instead
  of only the project root — a monorepo with nothing at its root (e.g.
  `frontend/package.json`, `backend/requirements.txt` in subdirectories)
  previously returned a silently "clean" scan.
- `scan codebase` now detects Poetry-managed Python projects (resolves the
  venv via `poetry env info --path`) instead of silently falling back to
  scanning whatever's on `PATH`.
- Rule conditions using a numeric operator (`lte`/`lt`/`gte`/`gt`/`eq`/`ne`)
  against a non-numeric Context field now fail at rules-DB load time instead
  of crashing mid-scan the first time a real package reaches that condition.
- Go-monorepo package-pattern matching: added `package_exclude_patterns` to
  `LicenseRule` and excluded `hashicorp/consul/api` from the BSL-1.1 rule —
  confirmed fixing false BSL-1.1 findings on `grafana/grafana`,
  `prometheus`, `influxdb`, and `traefik`.

**New ecosystems** — `scan codebase` now also covers Cargo (Rust, via
`cargo-license`), Bundler (Ruby, via `license_finder`), Composer (PHP, via
`composer licenses`), and NuGet (.NET, via `dotnet-project-licenses`). Cargo
and Bundler were built and verified against real tool output — that testing
caught `license_finder`'s exit-1-on-unapproved-dependencies and
banner-before-JSON behavior. Composer and NuGet are implemented from
documented output shapes only (see the `nuget-composer-scanners-unverified`
known limitation) and parse defensively.

**Testing**: added `tests/test_scanners.py` with `subprocess.run`-mocked
tests pinning each scanner's JSON/CSV → `Package` parsing contract (this
logic was previously only exercised by whatever tool happened to be
installed on the dev machine). Added `scripts/corpus_scan.py`, a repeatable
regression harness over ~30 public Docker Hub images × 5 deployment
scenarios (`tests/fixtures/scenarios/*.yaml`) — the prior release's
real-world verification was ad hoc and unrepeatable.

## 0.2.0 — Per-package modification tracking, in-product transparency

**Behavior change**: `you_distribute_modified_version` no longer applies uniformly to
every package in an SBOM. Previously, setting it to `true` (needed to correctly flag a
forked dependency like n8n) also caused GPL-2.0/GPL-3.0 CRITICAL findings against
unmodified base-OS packages inside Docker images (`busybox`, `bash`, `git`, etc.) —
confirmed on 5 of 9 images tested in 0.1.0 (`mongo`, `redis`, `postgres`, `node`,
`alpine`-based). OS-level packages (`ecosystem: os`) now default to "not modified"
unless explicitly listed in the new `modified_packages` context.yaml field (fnmatch
globs, e.g. `["n8n*"]`). Non-OS packages (npm/pip/go) are unaffected — same behavior
as before.

**If you're upgrading**: re-run your scans. GPL/AGPL CRITICAL findings against
OS-level packages you didn't explicitly list in `modified_packages` will disappear.
If you genuinely did modify an OS-level package, add it to `modified_packages` or
those findings will now be silently missed instead of over-reported.

Also in this release:
- Fixed a pre-existing inconsistency where `scan docker`/`scan k8s` tagged OS packages
  (apk/deb/rpm) as `ecosystem="docker"` instead of `ecosystem="os"`, which was a
  prerequisite for the fix above.
- `licenseguard limitations` command, a terminal banner on every scan, an HTML report
  footer, and a `known_limitations` key in `--json` output — known limitations now
  travel with the tool instead of living only in the README.
- `--json` output shape changed from a bare findings list to
  `{findings, warnings, known_limitations}`.
- Fixed malformed `package.json` silently producing a false-clean scan when
  `license-checker` wasn't installed (now validated before the tool-presence check).
- Added `--version` flag, `.github/` CI workflow and issue template, `LICENSE`,
  `CONTRIBUTING.md`.

## 0.1.0 — Initial release

Deployment-context-aware license compliance scanner.

**Core:**
- CLI (`init`, `doctor`, `history`, `db list`/`db show`, `bundle create`)
- `context.yaml` schema (Pydantic v2) describing deployment model, who pays, who sees the
  UI, whether you compete with the vendor, company size/funding for tier eligibility
- License rules database (YAML): 8 safe licenses, 5 copyleft (GPL-2.0/3.0, AGPL-3.0,
  LGPL-2.1/3.0, MPL-2.0), 6 commercial/source-available families (SUL-1.0, BSL-1.1,
  SSPL-1.0, RSALv2-OR-SSPLv1, Commons-Clause, Elastic-2.0)
- Evaluator: license × context → findings, with deduplication across packages and
  tier-eligibility computation (e.g. n8n Startup/Business/Enterprise by company size)

**Scanners:**
- `scan codebase` — npm (license-checker), pip (pip-licenses), go (go-licenses),
  docker-compose image cross-referencing, optional `--deep` ScanCode text-detection pass
  for vendored/undeclared license text
- `scan docker` — Syft-backed, with ECR/GCR/ACR private-registry detection and
  `--offline` local-daemon-only mode
- `scan ssh` — direct or bastion two-hop (Paramiko), PEM permission checks,
  interactive-only password prompts
- `scan k8s` — kubectl + Syft

**Reporters:** Rich terminal (`--json`/`--quiet`, CI exit codes 0/1/2), self-contained
dark-themed HTML report

**Storage:** local SQLite scan history, air-gapped bundle command

**Testing:** 119 unit tests, 1,300+ hypothesis property-based fuzz executions, verified
against 9 real-world Docker images (n8n, mongo, redis, terraform, elasticsearch, postgres,
python, node, alpine)

**Known limitations at this release** — see `README.md`:
- `you_distribute_modified_version` is a single global context flag applied to every
  package, causing false-positive GPL/AGPL findings against unmodified base-OS packages
  (confirmed on 5 of 9 tested images)
- Go monorepo package-pattern matching can over-match sibling packages under a different
  license (e.g. `hashicorp/consul/api`)
- No version-specific license tracking, no BSL "Change Date" parsing
- npm/pip/go ecosystem coverage only
- No SPDX/CycloneDX export
