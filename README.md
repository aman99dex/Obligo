# LicenseGuard

LicenseGuard scans codebases, Docker images, remote servers, and Kubernetes
clusters for every package they contain, normalizes each package's license,
and evaluates it against **how you actually deploy the software** — not just
what the license string says.

## Why this exists

Tools like FOSSA, Snyk, and Trivy will tell you a package is licensed under
"SUL" or "BSL-1.1." None of them will tell you that **shipping that package
to customer data centers as part of a paid product violates it**. The
fastest-growing category of licenses — n8n's Sustainable Use License,
HashiCorp's Business Source License, MongoDB/Elasticsearch's SSPL, Redis's
RSALv2/SSPLv1, Elastic License 2.0 — all restrict use based on deployment
topology: who operates the software, where it runs, who pays for it, who can
see its UI. LicenseGuard is the only scanner that models that.

This project exists because a real audit found that a company had forked n8n
and was preparing to ship it to customer infrastructure as a paid product —
a clear SUL §7 violation that no existing scanner would have caught.

## What it's good at

- **Deployment-context evaluation.** A single `context.yaml` describing your
  deployment model (internal / SaaS / distributed / embedded), who pays, who
  sees the UI, whether you compete with the vendor, etc. is evaluated against
  every package's license. The same package can be SAFE under one context and
  CRITICAL under another — and the tool shows you exactly which context field
  triggered the finding.
- **Real commercial license coverage**: SUL-1.0 (n8n, with Startup/Business/
  Enterprise tier eligibility computed from your company size), BSL-1.1
  (Terraform/Vault/Consul/Nomad/Packer, including matching Go's
  `github.com/hashicorp/...` module-path naming), SSPL-1.0 (MongoDB),
  RSALv2/SSPLv1 (Redis 7.4+, matched by package name even when the binary
  carries no license metadata at all), Elastic License 2.0, Commons Clause.
- **Copyleft with the right severity, not a blanket hammer**: GPL/AGPL are
  CRITICAL when your context matches; LGPL is a WARNING (static linking can't
  be detected from metadata alone); MPL is INFO (file-level copyleft only).
- **Four scan surfaces**: local codebases (npm/pip/go/cargo/bundler/composer/
  nuget), Docker images (via Syft — works fully offline, no vulnerability DB
  needed), live servers over SSH (direct or through a bastion two-hop), and
  Kubernetes namespaces.
- **Never silently clean.** Uncatalogued-but-recognized licenses become an
  INFO finding, not silence. Unrecognized license strings become an UNKNOWN
  finding. If SSH can't reach the Docker socket on a remote host, the scan
  prints a loud warning that results may be incomplete instead of reporting
  a false-clean result.
- **Deduplication that scales**: 500 packages tripping the same rule under
  the same context collapse into one finding with a package count, not 500
  redundant rows.
- **Self-contained dark-themed HTML reports**, a Rich terminal UI with
  `--json`/`--quiet` for CI, a local SQLite scan history, and an air-gapped
  bundle command for offline environments.
- **Battle-tested**: 119 unit tests, 1,300+ property-based fuzz executions
  (never crashes on adversarial/unicode/malformed input), and verified against
  9 real-world Docker images including the actual n8n image (correctly flags
  CRITICAL under a distributed+paid context, clean under internal-only).

## Installation

```bash
cd License_AI
uv venv && source .venv/bin/activate
uv pip install -e ".[dev]"
```

External tools LicenseGuard shells out to (nothing is vendored as a Python
dependency, since these are independently-versioned CLI tools):

| Tool | Needed for | Install |
|---|---|---|
| `syft` | Docker image scanning | `brew install syft` |
| `pip-licenses` | Python codebase scanning | `pip install pip-licenses` |
| `license-checker` | npm codebase scanning | `npm install -g license-checker` |
| `go-licenses` | Go codebase scanning (optional — skipped cleanly if absent) | `go install github.com/google/go-licenses@latest` |
| `cargo-license` | Rust codebase scanning (optional) | `cargo install cargo-license` |
| `license_finder` | Ruby codebase scanning (optional) | `gem install license_finder` |
| `composer` | PHP codebase scanning (optional) | `brew install composer` (or see getcomposer.org) |
| `dotnet-project-licenses` | .NET codebase scanning (optional) | `dotnet tool install --global dotnet-project-licenses` |
| `scancode` + `libmagic` | `--deep` vendored-license text detection (optional) | `pip install scancode-toolkit` + `brew install libmagic` |
| `kubectl` | Kubernetes scanning | `brew install kubectl` |
| `docker` | `--offline` local-image scanning | already required for most workflows |

Run `licenseguard doctor` any time to see what's installed and what's missing.

## Quick start

```bash
licenseguard init                                    # writes context.yaml with every field commented
licenseguard db list                                 # every license in the rules database
licenseguard db show SUL-1.0                          # full rule: conditions, remediation, tiers

licenseguard scan codebase ./my-project --context context.yaml
licenseguard scan docker n8nio/n8n:latest --context context.yaml --report report.html
licenseguard scan ssh ubuntu@host --key ./key.pem --context context.yaml
licenseguard scan k8s --namespace production --context context.yaml
```

Exit codes are CI-friendly: **0** if no CRITICAL finding, **1** if any
CRITICAL finding exists, **2** for a tool/usage error (bad args, unreachable
host, missing file). Warnings and info findings never fail the build.

## Command reference

```text
licenseguard init [path] [--force]
licenseguard doctor
licenseguard history [--limit N]
licenseguard db list
licenseguard db show <license-id>
licenseguard bundle create [--output FILE] [--include-syft/--no-syft]

licenseguard scan codebase <path> --context <file> [--deep] [--format terminal|html|json] [--output FILE] [--quiet]
licenseguard scan docker <image> --context <file> [--offline] [--format ...] [--output FILE] [--quiet]
licenseguard scan ssh <user@host> --context <file> [--key PEM] [--target-key PEM]
                       [--bastion user@host] [--port N] [--password]
licenseguard scan k8s [--namespace NS] [--kubeconfig FILE] --context <file>
```

- `--deep` on `scan codebase` runs a slower ScanCode text-detection pass to
  catch license text in vendored/undeclared files that no manifest lists.
  Always surfaces as a WARNING regardless of context, since it's a heuristic
  match, not manifest-declared.
- `--offline` on `scan docker` refuses to contact a registry — it only
  scans images already present in the local Docker daemon.
- `--password` on `scan ssh` never accepts a value; it always prompts
  interactively via `getpass`. `--password secret` is a usage error by design.
- Every scan is recorded to `~/.licenseguard/db.sqlite`; `licenseguard
  history` shows past runs with their finding counts.

## The context.yaml model

The one file every evaluation depends on. Only `deployment_model` and
`company` are required — every other field defaults to a conservative value
so a minimal file still validates:

```yaml
deployment_model: distributed   # internal | saas | distributed | embedded
runs_on_customer_hardware: true
customers_see_ui: false
customers_pay: true
you_are_the_operator: true
you_distribute_modified_version: true
you_compete_with_vendor: false
users_interact_over_network: true
source_is_proprietary: true
you_offer_as_managed_service: false
you_compete_with_elastic: false
modified_packages: ["n8n*"]   # glob patterns for packages you actually modify/distribute
company:
  employee_count: 15
  total_funding_usd: 2000000
```

`modified_packages` scopes `you_distribute_modified_version` to specific packages
(fnmatch globs). Without it, the flag applies globally — but for OS-level packages
(`ecosystem: os`, e.g. Alpine base image contents) it's conservatively treated as
`false` unless the package matches an entry here, so forking n8n doesn't also flag
`busybox`/`bash`/`git` under GPL. Non-OS packages (npm/pip/go) are unaffected by
this distinction and always use the global flag as-is.

A rule's `condition` is a dict of these fields — all keys must match (AND).
Multiple `violations` on one rule are OR'd against each other (this is how
Elastic-2.0 expresses "competes with Elastic OR offers a managed service"
without a bespoke boolean-logic DSL). Numeric fields support operators:
`{company.employee_count: {lte: 20}}`.

## What it deliberately does NOT do

- **No CVE/vulnerability scanning.** Use Trivy or Grype for that — mixing
  license and security concerns in one tool muddies both.
- **No auto-remediation.** It reports; a human decides whether to buy a
  license, fork, or migrate.
- **No credential storage.** SSH keys are referenced by path and never
  logged; `--password` is interactive-only.

## Known limitations (read this before trusting a clean scan)

**Modification tracking is opt-in per package, and conservative by default for
OS packages.** `modified_packages` (added in 0.2.0) lets you scope
`you_distribute_modified_version` to specific packages instead of applying it
globally — OS-level packages (`ecosystem: os`) default to "not modified"
unless explicitly listed, fixing the false positives this used to cause
against `busybox`/`bash`/`git` in `mongo`/`redis`/`postgres`/`node` base
images. The remaining edge case runs the other direction: if you forget to
list a package you genuinely did modify, it now silently under-reports for
that one package instead of over-reporting — a conservative default, but
still worth double-checking `modified_packages` covers everything you
actually changed.

**Go monorepo package-pattern matching is a per-case allowlist, not a
structural fix.** BSL-1.1's patterns (`*/hashicorp/consul/*`, etc.) are
needed because syft reports Go packages by full module path
(`github.com/hashicorp/terraform`), not bare name — but the same glob that
correctly catches Terraform's own internal subpackages also catches sibling
packages published from the same repo under a *different* license. The
confirmed real-world case (`hashicorp/consul/api`, actually MPL-2.0, swept
into a false BSL-1.1 finding in `grafana/grafana`, `prometheus`, `influxdb`,
and `traefik`) is now fixed via an explicit `package_exclude_patterns` entry
on the BSL-1.1 rule. The residual risk runs the other direction: an
as-yet-undiscovered sibling package under a different license would still be
swept in until someone adds it to `package_exclude_patterns` — this closes
known cases, it doesn't prevent new ones.

**Multi-license package declarations can't distinguish "pick one" from "all
apply".** Some packages declare multiple licenses covering *different files*
within the same package (a Debian packaging convention — e.g. `libwmf`'s
copyright file lists AGPL-3, GD, ISC, and LGPL-2 as covering different
components), while others offer a genuine choice between licenses (e.g. `MIT
OR Apache-2.0`). LicenseGuard evaluates every component of a compound license
against the rules database independently and reports whichever ones trigger a
finding (0.3.0+ — previously the compound string matched no rule at all and
silently degraded to an "uncatalogued" info finding). This correctly catches
real obligations either way, including libwmf's genuine AGPL-3.0 file (found
inside the official `ruby` and `rust` Docker images), but a finding's message
still can't say whether "this license applies unless you chose the other
option" or "this license applies to some files regardless of which other
license you also see."

**syft frequently returns no license metadata for compiled binaries.** The
`redis` and `terraform` binaries both come back with `licenses: []` from
syft — there's no embedded license string to normalize. LicenseGuard covers
this for the licenses it knows about via package-*name* pattern matching
(SUL-1.0, BSL-1.1, RSALv2-OR-SSPLv1 all work this way), but any commercial
license not yet in the rules database, on a package syft can't fingerprint
by content, will silently read as "unknown" rather than being caught.

**No version-specific license tracking.** MongoDB, Elasticsearch, and Redis
have all changed licenses across versions (Elasticsearch: Apache-2.0 → SSPL
→ Elastic-2.0 → dual AGPL/Elastic/SSPL). The rules database matches by
package name and reported license string, not by version-to-license
mapping, so it reflects each package's *current* dominant license family,
not necessarily the exact terms of the specific version you're running.

**BSL's "Change Date" time-bomb isn't parsed.** The Business Source License
auto-converts to a GPL-compatible license after a fixed date (typically 4
years). LicenseGuard flags BSL-1.1 packages as commercial-risk unconditionally
and does not check whether a given release has already converted.

**Rules database is a minimum viable set**, not exhaustive: 8 safe licenses,
5 copyleft, 6 commercial families. Real-world scans will surface plenty of
"uncatalogued license" INFO findings for legitimate-but-unmodeled licenses
(this is intentional — see "never silently clean" above — but it does mean
noise scales with codebase diversity).

**Ecosystem coverage**: npm, pip, go, Cargo (Rust), Bundler (Ruby), Composer
(PHP), NuGet (.NET). No pub (Dart) or SPM (Swift) support — neither has a
per-dependency license CLI as mature as pip-licenses/license-checker/
go-licenses, so rather than ship a weak approximation these are still
unsupported. `scan codebase` silently skips ecosystems it doesn't recognize
rather than erroring, which is convenient but means a Dart-heavy monorepo
could return a suspiciously clean result.

**NuGet and Composer scanners are implemented from documented tool behavior,
not live-verified.** The Cargo (`cargo-license`) and Bundler
(`license_finder`) scanners were built and verified against real tool
output — that testing is what caught `license_finder`'s
exit-1-on-unapproved-dependencies and banner-before-JSON behavior, neither
obvious from its docs alone. The NuGet (`dotnet-project-licenses`) and
Composer (`composer licenses`) scanners were written from documented output
shapes only and haven't had the same live verification. Parsing is
defensive — a shape surprise degrades to a warning and an empty result
rather than a crash or a wrong-but-plausible package list — but treat
findings from these two with extra scrutiny until verified against a real
project.

**SSH scanning needs Docker-group access on the remote host** to enumerate
containers. If the SSH user can't reach the Docker socket, the tool prints a
loud "findings may be INCOMPLETE" warning rather than a silent clean scan —
but it still can't see what it can't see. It also doesn't attempt `sudo`.

**`--offline` requires a running local Docker daemon** with the image
already pulled. It cannot fall back to a pre-exported tarball or OCI layout.

**The air-gap bundle excludes ScanCode.** Its dependency tree is large enough
that vendoring a working install is out of scope; the bundle's manifest
documents this explicitly and tells you to `pip download` it separately if
the target environment needs the `--deep` pass.

**No SBOM standard export.** Findings and packages are LicenseGuard's own
JSON shape, not SPDX or CycloneDX — so results can't be fed directly into
Dependency-Track, other SBOM tooling, or the 2025 CISA license-field
requirement without a conversion step.

**Storage is single-user, local SQLite only.** No team dashboard, no
Postgres backend, no way to compare scan history across a team's laptops.

## How to improve it

Roughly in order of value-per-effort:

1. ~~**Per-package modification/distribution tracking.**~~ Done in 0.2.0 —
   see `modified_packages` in the context.yaml model above.
2. **BSL Change Date parsing.** Extract the `Change Date` from a package's
   actual `LICENSE` file (available via syft's file listing or a direct
   fetch) and re-evaluate as the post-conversion license once that date has
   passed.
3. **SPDX + CycloneDX export** alongside the existing JSON, satisfying the
   2025 CISA license-field requirement and enabling Dependency-Track
   ingestion (`POST /api/v1/bom`) as a team storage tier.
4. ~~**More ecosystems**: Composer, NuGet, Bundler, Cargo.~~ Done in
   0.3.0 — same dispatcher pattern as `scan_npm`/`scan_pip`/`scan_go`, now
   in `scanner/manifests.py`. Still missing: pub (Dart), SPM (Swift) — no
   per-dependency license CLI for either as mature as the other seven.
5. **Version-aware license history** for packages known to have relicensed
   (Elasticsearch, Redis, MongoDB): store a version → license-family map per
   rule instead of a single static entry, so a scan can say "this specific
   version is still under the old permissive license" rather than assuming
   the current dominant license applies.
6. **CI/CD templates** (a ready-made GitHub Actions workflow, a pre-commit
   hook) so the exit-code contract this tool already provides gets used
   automatically rather than only via manual invocation.
7. **`sudo` fallback for SSH Docker introspection**, gated behind an explicit
   `--allow-sudo` flag with a printed warning, for hosts where the scanning
   user genuinely has no other way to see container state.
8. **Team storage backend**: Postgres + a minimal web view over the existing
   SQLite schema, so `licenseguard history` becomes a shared dashboard
   instead of a per-laptop file.
9. **Bundle ScanCode for true air-gap parity**, or replace it with a lighter
   pure-Python license-text matcher for the common ~50 license texts, avoiding
   ScanCode's heavy dependency tree entirely for the offline case.
10. **Expand the rules database** beyond the current 19 entries — the biggest
    real-world return is adding whatever source-available licenses your
    actual dependency tree uses that currently show up as "uncatalogued."

## Testing

```bash
pytest tests/ -v                                  # 119 tests
pytest tests/test_fuzz.py -v                       # property-based fuzzing (hypothesis)
pytest tests/ --cov=licenseguard --cov-report=term-missing
```

`tests/test_fuzz.py` fuzzes `normalize()`, `evaluate()`, `Context` validation,
and `context_matches()` against adversarial/unicode/malformed input — these
caught two real bugs (an infinite-recursion path in license normalization and
an unhandled `TypeError` on malformed rule conditions) that no hand-written
test would have found. `tests/test_edge_cases.py` covers malformed manifests,
context.yaml edge cases, and rule-database edge cases by hand.

## Project layout

```text
licenseguard/
├── cli.py                    # Typer app — every command
├── context.py                # Pydantic Context/Company models + loader
├── evaluator.py               # SBOM x Context -> Findings (dedup, tiers, sorting)
├── sbom.py                    # Package/SBOM data model
├── license_normalize.py       # raw license string -> canonical id
├── errors.py                  # LicenseGuardError
├── storage.py                  # SQLite scan history
├── bundle.py                   # air-gap bundle creation
├── license_db/
│   ├── loader.py                # rule loading, validation, context_matches()
│   └── rules/{safe,copyleft,commercial}.yaml
├── scanner/
│   ├── codebase.py              # npm / pip / go / docker-compose / ScanCode
│   ├── docker_image.py          # syft wrapper, registry auth detection
│   ├── remote.py                 # SSH direct + bastion two-hop
│   └── process_list.py           # Kubernetes (kubectl + syft)
├── reporter/
│   ├── terminal.py               # Rich table, --json, exit codes
│   └── html.py + templates/      # self-contained dark-theme report
└── templates/context.yaml.j2     # `licenseguard init` template
```
