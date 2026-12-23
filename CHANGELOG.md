# Changelog

## 0.6.0

**Results will differ from 0.5.** Several rules were wrong; see
[docs/WHAT_BROKE.md](docs/WHAT_BROKE.md) for each bug and its cause.

Added

- Java: `pom.xml` (parents, properties, `dependencyManagement`, BOMs, transitive dependencies) and
  `gradle.lockfile`.
- `obligo scan sbom FILE` for CycloneDX and SPDX JSON.
- Licence by release for 17 relicensed products, read from their git tags, with BSL and FSL change
  dates. Pre-releases are answered from their own tag.
- pnpm multi-document, Yarn Berry, `Pipfile.lock`, `pdm.lock`, `go.mod`, NuGet lock and assets files.
- Development dependencies are judged as internal use, also for Yarn, Cargo and Bundler.
- npm and NuGet packages without usable licence metadata: the licence file inside the package is read.
- Requirements files: `-r` and `-c` are followed inside the scanned directory, UTF-16 is read, and git and
  URL requirements are listed as unknown. Every line a parser does not understand is a warning.
- F# and Visual Basic projects, `Directory.Build.props`, `GlobalPackageReference`.
- `--exclude`. Rules for RSALv2, Elastic-1.0, CockroachDB, FSL and 157 permissive licences.
- An accuracy benchmark with hand-assigned labels (`benchmark/`).

Changed

- Package managers and licence tools are never run. Lockfiles are read as text. The seven external
  licence tools are no longer used.
- A GPL or AGPL **library** in a distributed proprietary product is critical, unmodified or not. The
  same licence on an OS package stays a warning. GPL with the Classpath or a linking exception is info.
- SSPL is critical only when you offer the product itself as a service. AGPL on an unmodified
  standalone server is no longer critical. Commons Clause is a warning unless you sell the software
  as a service.
- The terminal report is a list instead of a table, and `--output` works for it.
- The Business Source License has its SPDX id, `BUSL-1.1`, instead of `BSL-1.1`. Waivers with the old
  id still work.
- For `A OR B`, the milder side is assumed to be chosen and the other is reported as info.
- Missing metadata in images is `unknown`, not "no licence".
- Go modules inside a published program (AGPL code in the Grafana binary) are no longer treated as
  libraries of your product.
- Registry answers are cached for 90 days and failures never. Old caches are discarded.

Fixed

- Crashes on Windows, on malformed manifests and on multi-document pnpm lockfiles.
- SARIF results have locations. SARIF and CycloneDX output validates against the official schemas.
- Names the project marks as private (workspace, git, private index) are no longer sent to public
  registries. [What cannot be told](docs/REFERENCE.md#what-is-read) is listed.
- Paths in a scanned project (requirements, POM parents, links, `rules_dir` of a policy found there) cannot
  lead out of it, and network shares are never contacted.
- `OBLIGO_PUBLIC_HOSTS` declares an internal mirror to be public.
- A licence text is recognised only if nothing was added to it.
- Control characters and `::commands::` in package names do not reach the terminal or CI.
- The GitHub Action installs the code at the ref it is pinned to, instead of the latest release.
- Shell injection through inputs of the GitHub Action.

## 0.5.1 — Linux permission fix

**Fixed: unreadable scan roots crashed with a raw `PermissionError` on
Linux.** `Path.exists()` is not permission-safe on Linux — `stat()` on a
child of a search-denied directory raises `EACCES` (macOS returns `False`),
so the docker-compose detection in `scan_codebase` leaked a traceback
instead of degrading. Caught by the CI matrix's first run on
ubuntu-latest, right after the 0.5.0 release was cut on macOS. Compose
detection now warns and continues on both permission errors and malformed
compose YAML (which would previously also have crashed the scan).

Also the first release under the **Obligo** name (renamed from
LicenseGuard, which was taken on PyPI).

## 0.5.0 — Bare-checkout scanning, policy as code, standard formats, distribution

**Lockfile static scanning — a freshly cloned repo is now scannable.** Every
environment-based scanner (license-checker needs node_modules, pip-licenses
needs a venv, …) now falls back to the ecosystem's lockfile when the
environment is missing: `package-lock.json` (v1/v2/v3), `yarn.lock`,
`pnpm-lock.yaml`, `poetry.lock`, `uv.lock`, pinned `requirements.txt`,
`Cargo.lock`, `Gemfile.lock`, `composer.lock`. Licenses come from
composer.lock directly or the public registries (npm/PyPI/crates.io/
RubyGems) with a persistent `~/.obligo/registry-cache.json`;
`--offline` forbids network and unresolved licenses surface as
unknown-severity findings (never as clean). New `lockfile-fallback-is-static`
known limitation documents the blind spots.

**Policy as code (`.obligo.yaml`)**: auditable waivers ("commercial
license purchased", with required reason and optional expiry — suppressed
findings stay in the report's `waived` key and expired waivers warn),
`fail_on` severity threshold (also `--fail-on critical|warning|unknown|info|never`
on every scan command), and `rules_dir` layering custom rules over the
built-in DB. The `db add` wizard now writes to `~/.obligo/rules/`
instead of inside site-packages (which was read-only on pipx/system
installs and wiped on every upgrade); user rules layer automatically.

**Rules DB roughly doubled (26 → 45)**: EPL-1.0/2.0, CDDL-1.0, EUPL-1.2
(with its network-use trigger), MS-RL, MS-PL, OSL-3.0 (AGPL-style network
clause), LGPL-2.0, MPL-1.1, CC-BY-SA-4.0, CC-BY-4.0, CC-BY-NC-4.0
(non-commercial → critical when customers pay), PolyForm-Noncommercial,
the JSON license's use restriction, Zlib, Python-2.0, Artistic-2.0,
BlueOak, WTFPL, OFL-1.1, Boost (BSL-1.0, disambiguated from Business
Source BSL-1.1), Apache-1.1 — plus ~70 normalizer aliases. The
previously-mis-classified-as-INFO copyleft families (EPL/CDDL/EUPL) now
carry real conditions.

**Standard formats**: `-f cyclonedx` (CycloneDX 1.5 SBOM with purls, feeds
Dependency-Track) and `-f sarif` (SARIF 2.1.0 for GitHub code-scanning
annotations). The `no-sbom-export` limitation is retired.

**Distribution**: PyPI-ready packaging (full metadata, `py.typed`,
`python -m obligo`, hatch-managed single-source version), paramiko
moved to the `[ssh]` extra with a lazy import (`pip install
'obligo[ssh]'`), a composite GitHub Action (`action.yml`), a
batteries-included Dockerfile (syft + pip-licenses + license-checker
preinstalled), and a `.pre-commit-hooks.yaml`.

**CI/quality**: ruff lint job (repo is clean under E/F/W/I/B/UP), coverage
gate (≥75%, currently 77%), Python 3.13 in the matrix, tag-triggered PyPI
trusted-publishing release workflow with tag↔version check, and the
README↔limitations parity claim is now an actual unit test. Storage, HTML
reporter, k8s parsing, and the remote scanner's parsing helpers got their
first direct tests (277 total). Committed `.DS_Store` files removed and
ignored; README/SYSTEM_DESIGN/CONTRIBUTING refreshed to match the real
codebase layout and behavior.

## 0.4.0 — Legal-model correctness, honest partial scans, SSH hardening

**Legal-model fixes — the engine no longer lies in either direction:**
- **Rules now match by name pattern AND declared license id** (union), not
  either/or. A package *declaring* BSL-1.1/SSPL/SUL/Elastic-2.0 under any
  name reaches its commercial rule instead of degrading to an info-level
  "uncatalogued" finding (`license_db/loader.py`).
- **Name patterns are ecosystem-scoped** (new `ecosystems:` field on rules):
  npm's `redis`/`consul`/`mongodb`/`elasticsearch` client libraries are no
  longer swept into the server products' commercial rules — previously a
  false CRITICAL under a competing/managed-service context.
- **Unmodified copyleft distribution is no longer invisible.** GPL/AGPL/LGPL
  rules fire on `distributed`/`embedded` deployments of *unmodified*
  packages (warning/info with linking-review guidance); previously a
  proprietary app shipping a stock GPL library scanned completely clean.
  AGPL also gains the missing modified-distribution critical.
- **SPDX `OR`/`AND`/`WITH` evaluated with real semantics.** `AND` components
  always fire at full severity; an `OR` violation with a provably clean
  alternative branch is downgraded to a warning naming the electable
  license (not dropped — `; `/` / ` strings are ambiguous with Debian
  per-file aggregates); `WITH` exceptions resolve to the base license only
  from an allowlist of known loosening exceptions — `Apache-2.0 WITH
  Commons-Clause` now normalizes to `Apache-2.0 AND Commons-Clause` and
  fires the Commons-Clause commercial rule instead of passing as safe
  Apache-2.0. `X WITH e OR Y` no longer swallows the ` OR Y` alternative.
- **`modified_packages` is now authoritative for every ecosystem** when set
  (previously only OS packages were exempted, so one global flag marked
  every npm/pip GPL dep as "modified").
- Findings carry `declared_licenses` (what affected packages actually
  declared) alongside the rule id; the rules-DB size in `limitations` is
  computed from the loaded DB instead of a hardcoded (and wrong) count.

**Silent-failure fixes — an incomplete scan is no longer indistinguishable
from a clean one:**
- Scanner skips/degradations ("pip-licenses not found — skipping pip scan")
  now land in `SBOM.warnings`: printed in terminal reports and present in
  the JSON payload's `warnings` array, not just a stderr log line.
- New `--strict` flag on every `scan *` command: exit 2 if any part of the
  scan was skipped or degraded — a CI gate can no longer go green on a scan
  that scanned nothing.
- All `json.loads` on tool stdout guarded (npm/pip/cargo/syft/scancode) —
  a stray banner on stdout degrades to a skipped scanner instead of
  crashing the whole scan.
- Subprocess timeouts everywhere: 300s per manifest tool
  (`OBLIGO_TOOL_TIMEOUT`), 600s for syft (`OBLIGO_SYFT_TIMEOUT`),
  1800s for scancode (`OBLIGO_SCANCODE_TIMEOUT`); a missing binary
  behind a shim degrades the same way (124/127 synthetic exits).
- `scan pip` never falls back to inspecting Obligo's own interpreter
  when the project has no venv — that reported Obligo's own
  dependencies as the target's. It now skips loudly.
- Scan-history recording can no longer destroy a successful report: an
  unwritable `~/.obligo/db.sqlite` logs a warning and continues.
- SSH/k8s image scans that can't reach an image emit explicit per-image
  "NOT scanned … findings INCOMPLETE" warnings and the docs/help text now
  state the pull-with-local-syft model plainly.
- npm scoped package keys without a version (`@scope/pkg`) no longer parse
  a garbage version; report/init file writes are explicit UTF-8.

**SSH security hardening:**
- Host keys are verified against system/user `known_hosts` and unknown keys
  are REJECTED by default (was: silently trust-and-store any key on both
  the direct and bastion hops — MITM-harvestable). New
  `--insecure-accept-hostkeys` opt-out with an explicit warning, and a
  clear `ssh-keyscan` hint on rejection.
- Remote file paths from `find` output are `shlex.quote`d before being
  passed to `cat` — a crafted filename on a compromised host could
  previously inject a command into the SSH shell.

## 0.3.0 (cont'd) — No-license handling, rule wizard, codebase reorganization

**No declared license is now a real, context-driven finding, not a buried
afterthought.** Previously, "no LICENSE file / no license field anywhere"
and "a license was declared but not recognized" both collapsed into the
same `unknown`-severity bucket — and `unknown` sorted *below* `info`,
making it the least visible finding Obligo produced. Now:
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

**New: `obligo db add`**, an interactive Y/N wizard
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
- `obligo limitations` command, a terminal banner on every scan, an HTML report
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
