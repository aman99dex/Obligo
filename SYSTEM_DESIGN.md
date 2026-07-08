# LicenseGuard system design

This document explains how the pieces fit together — not a spec for what
the product does (see README.md for that), but a map for anyone about to
read or modify the code.

## Pipeline

Every command follows the same four-stage pipeline:

```
   scan            normalize          evaluate           report
┌─────────┐      ┌───────────┐     ┌────────────┐     ┌───────────┐
│ scanner/│ ───▶ │  license_ │ ──▶ │   core/    │ ──▶ │ reporter/ │
│  *.py   │ SBOM │normalize()│ id  │ evaluator.py│Finding│  *.py   │
└─────────┘      └───────────┘     └────────────┘     └───────────┘
                                          ▲
                                          │ Context (context.yaml)
                                          │ + LicenseRule[] (license_db/)
```

1. **Scan** — a `scanner/*.py` module shells out to a real package-manager
   tool (or `syft`, or SSH/kubectl for remote targets) and produces a
   `Package` per dependency, rolled up into an `SBOM`.
2. **Normalize** — `core/license_normalize.py`'s `normalize()` turns
   whatever free-text license string the tool reported into a canonical id
   matching one used in `license_db/rules/*.yaml` (or one of two "we don't
   have a real id" sentinels — see [Severity model](#severity-model)).
3. **Evaluate** — `core/evaluator.py`'s `evaluate()` matches each package's
   license against the rules database, checks each matching rule's
   violation conditions against your `Context` (from `context.yaml`), and
   produces deduplicated `Finding`s.
4. **Report** — `reporter/terminal.py` or `reporter/html.py` renders the
   findings; `storage.py` records the run to SQLite for `licenseguard
   history`.

`licenseguard scan codebase`/`docker`/`ssh`/`k8s` all funnel into this same
pipeline via `cli.py`'s `_run_scan_command` — only step 1 (which scanner
runs) differs per command.

## Package layout

| Path | Responsibility |
|---|---|
| `cli.py` | Typer command declarations and presentation only — no business logic. |
| `core/` | Domain model and pure logic: `context.py` (deployment-context schema), `sbom.py` (Package/SBOM models), `license_normalize.py` (string → canonical id), `evaluator.py` (the matching engine), `severity.py` (the one shared severity ordering/styling table). |
| `license_db/` | `loader.py` (rule schema, YAML loading, the condition-matching DSL) + `rules/*.yaml` (the actual rule data — safe/copyleft/commercial/no_license/custom). |
| `scanner/` | `manifests.py` (7 per-ecosystem tool-shelling scanners), `codebase.py` (manifest discovery + orchestration + compose/vendored scanning), `docker_image.py` (syft), `remote.py` (SSH/bastion), `process_list.py` (kubectl). |
| `reporter/` | `terminal.py` (Rich table / JSON), `html.py` (self-contained HTML report). |
| `rules_wizard.py` | Interactive Y/N rule authoring (`licenseguard db add`). |
| `storage.py` | SQLite scan-history persistence. |
| `bundle.py` | Air-gapped tarball packaging. |
| `limitations.py` | The single source of truth for known limitations, surfaced in the CLI, HTML report, and JSON output. |

Rule of thumb for where new code goes: a new *ecosystem* scanner goes in
`scanner/manifests.py` (see [Extending](#extending-this)); anything that
changes *what counts as a violation* goes in `license_db/`, ideally via the
rule wizard rather than hand-written YAML; anything about *how a package's
license gets identified* goes in `core/license_normalize.py`.

## The condition DSL

A `LicenseRule` (`license_db/loader.py`) has a list of `Violation`s, each
with a `condition: dict`. Matching semantics:

- **Within one condition dict, keys are AND'd.** `{deployment_model:
  distributed, customers_pay: true}` requires both.
- **Across multiple `violations` entries on the same rule, it's OR.** SUL-1.0
  has two independent trigger paths (distribution-to-paying-customers, OR
  OEM/embed-with-UI-access) expressed as two `Violation` entries rather than
  an `any_of` mini-DSL.
- **Each condition value** is either a scalar (equality), a list (membership
  — `deployment_model: [distributed, embedded]`), or a single-key operator
  dict (`{lte: 20}`, from `{lte, lt, gte, gt, eq, ne}` — numeric comparison
  only; `license_db/loader.py`'s `_validate_condition` rejects a numeric
  operator against a non-numeric `Context` field at *load time*, not lazily
  mid-scan).
- **Dotted paths** (`company.employee_count`) walk nested Pydantic models;
  every path referenced anywhere in the rules DB is validated against the
  `Context` schema at load time, so a typo'd field name fails loudly at
  startup instead of silently never triggering.

### Package matching: three mechanisms, checked in order

`find_rules_for_package(rules, package_name, license_id)`:

1. If a rule has `package_patterns` (fnmatch globs against the package
   name, e.g. `*/hashicorp/consul/*` to catch syft's full Go module paths),
   it matches by **name**, not license id — for commercial-license binaries
   that syft often can't fingerprint by content at all (Terraform, Vault,
   n8n).
2. `package_exclude_patterns` on the same rule **veto** a `package_patterns`
   match — e.g. BSL-1.1's glob is broad enough to also catch
   `hashicorp/consul/api` (a real MPL-2.0 sibling package), so that path is
   explicitly excluded. This is a per-case allowlist, not a structural fix —
   a newly discovered sibling needs its own exclude entry.
3. Otherwise, a rule matches by **exact `license_id` equality**.
   `normalize()` joins multi-license declarations with `" OR "` (real dual
   licenses, or Debian's multi-file aggregate declarations) — step 3 splits
   on that and matches each component independently, so a compound id still
   triggers every applicable rule instead of matching nothing.

## Severity model

Five severities, ranked by `core/severity.py`'s `SEVERITY_ORDER` (lower
sorts first / is more urgent): `critical(0) < warning(1) < unknown(2) <
info(3) < safe(4)`. `unknown` deliberately outranks `info` — not recognizing
a license string at all is a bigger blind spot than recognizing a license
that's just not yet in the rules database.

Two "we don't have a real license id" outcomes, kept structurally distinct
because they mean different things (see `core/license_normalize.py`'s
module docstring):

- **`NO-LICENSE-FOUND`** — no license was ever declared (`raw_license` is
  `None`, or a tool's own "we don't know" token like pip-licenses' literal
  `"UNKNOWN"`). This has a real rule,
  `license_db/rules/no_license.yaml`, evaluated exactly like any other
  license: CRITICAL under `distributed`/`embedded`/`saas`, WARNING under
  `internal`. Legally, no license typically means no usage rights were
  granted at all — this is treated as a real, context-driven risk, not
  buried in a generic bucket.
- **`UNRECOGNIZED-LICENSE`** — something *was* declared, `normalize()` just
  doesn't recognize it. Handled generically in `evaluate()` (no dedicated
  rule) as an `unknown`-severity finding. Deliberately not the bare string
  `"unknown"` — that string is also one of the tokens meaning "no license
  found," and reusing it here broke `normalize()`'s own
  `normalize(normalize(x)) == normalize(x)` idempotence guarantee for any
  input that fell into this bucket.

A license recognized by `normalize()` but not present in the rules database
gets `rule_id="uncatalogued"`, severity `info` — "we know what this is,
we just haven't modeled it yet," the lowest-urgency case by design.

## The rules database

`license_db/rules/*.yaml` — every `*.yaml` file in that directory is loaded
(`load_rules()`), duplicate ids across files are rejected, and every
condition's dotted paths/operators are validated against `Context` at load
time. Current files: `safe.yaml` (MIT, Apache-2.0, BSD, ISC, ... —
`violations: []`), `copyleft.yaml` (GPL/AGPL/LGPL/MPL, one rule per license
covering the severity spectrum from CRITICAL whole-codebase disclosure to
INFO file-level), `commercial.yaml` (SUL-1.0, BSL-1.1, SSPL-1.0, Elastic-2.0,
Commons-Clause, CC-BY-NC, PolyForm-Noncommercial, JSON — deployment-
topology-gated restrictions, the category no other scanner models), and
`no_license.yaml` (see above). Wizard-generated rules live OUTSIDE the
package in `~/.licenseguard/rules/custom.yaml` (loader.USER_RULES_DIR) and
are layered over the built-ins on load — site-packages may be read-only and
is wiped on upgrade. A policy file's `rules_dir` layers a third tier on top
(same id = override, new id = append).

### Adding a rule without writing YAML

`licenseguard db add` (`rules_wizard.py`) walks a fixed Y/N decision tree —
does it require source disclosure (and how much), does it trigger on
network use, does it restrict paid distribution (with optional company-size
tiers), does it forbid competing with the vendor, does it restrict
offering this as a managed/network service (and if so, narrowly — only when
formally offered as a product, Elastic-2.0/Commons-Clause-style — or
broadly — any SaaS-style network exposure with proprietary source, no
separate "offered as a product" step needed, SSPL-style) — and generates a
rule using exactly the condition shapes documented above. It's a
template/decision-tree, not an LLM: every question maps directly to a
`Context` field the DSL already understands, so the wizard
can only ever produce a rule the evaluator already knows how to run
(deliberate — see the module docstring in `rules_wizard.py` for why
correctness-critical logic here stays deterministic rather than delegated
to something that can hallucinate a wrong trigger condition). Before
writing, it checks the new id against every already-loaded rule; after
writing, it reloads the whole rules directory and rolls back the write if
that fails — the rules DB can never end up in a state that crashes the next
scan. Hand-written YAML is still the right tool for anything the wizard's
fixed shapes can't express (e.g. a rule needing more than the ~6 condition
patterns above).

## Data models

**`Package`** (`core/sbom.py`): `name`, `version`, `raw_license` (exactly
what the tool reported, or `None`), `license_id` (normalized canonical id —
empty until a scanner or `evaluate()` calls `normalize()`), `ecosystem`
(`npm`/`pip`/`go`/`cargo`/`bundler`/`composer`/`nuget`/`docker`/`os`/`vendored`),
`source`, `path`.

**`SBOM`**: `packages: list[Package]`, `scan_target`, `scanned_at`,
`scanner` (which tool(s) ran, e.g. `"license-checker+pip-licenses"`),
`compose_images`, `warnings`.

**`Context`** (`core/context.py`): `deployment_model`
(`internal`/`saas`/`distributed`/`embedded`), `company` (employee
count/funding, for tier eligibility), and a set of booleans each
corresponding to one rule-trigger concept: `customers_pay`,
`customers_see_ui`, `runs_on_customer_hardware`, `you_are_the_operator`,
`you_distribute_modified_version`, `you_compete_with_vendor`,
`users_interact_over_network`, `source_is_proprietary`,
`you_offer_as_managed_service`, `you_compete_with_elastic`, plus
`modified_packages` (glob patterns scoping
`you_distribute_modified_version` to specific packages — see
`_effective_context` in `core/evaluator.py`).

**`Finding`** (`core/evaluator.py`): `license_id`, `severity`, `message`,
`remediation`, `affected_packages`, `rule_id`, `eligible_tiers`.

## Extending this

- **New ecosystem scanner**: add `scan_<ecosystem>()` to
  `scanner/manifests.py` following the existing shape (check
  `shutil.which`, soft-fail with a warning on missing tool or non-zero
  exit, map the tool's JSON/CSV into `Package` objects via `normalize()`),
  add its manifest filename(s) to `_MANIFEST_FILES` and an entry to
  `_SCANNERS` in `scanner/codebase.py`, extend `Package.ecosystem`'s
  `Literal` in `core/sbom.py`, and add the tool to `cli.py`'s `doctor()`
  tables. **Verify against real tool output before trusting it** — two of
  the seven current scanners (composer, nuget) were built from documented
  formats only and are flagged as such in `limitations.py`; the other five
  were built by actually installing and running the tool, which is what
  caught real surprises (`license_finder`'s exit-1-on-normal-operation and
  banner-before-JSON, syft's `binary` artifact type needing the same `os`
  ecosystem treatment as `apk`/`deb`/`rpm`).
- **New license rule**: run `licenseguard db add` first. Fall back to
  hand-written YAML in `license_db/rules/` only for logic the wizard's
  fixed question set can't express.
- **Known limitations**: `licenseguard/limitations.py`'s `KNOWN_LIMITATIONS`
  list is mirrored into README.md's "Known limitations" section (parity
  enforced by `tests/test_license_db.py::test_readme_limitations_mirror_limitations_py`) and
  surfaced in every scan's terminal banner, the HTML footer, and JSON
  output. Update both when a limitation is fixed or a new one is found —
  this list is what keeps a clean scan from reading as false certainty.
