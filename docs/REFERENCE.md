# Reference

## Commands

```text
obligo scan codebase PATH     lockfiles in a checkout; no package manager is run
obligo scan docker IMAGE      an image, through syft
obligo scan sbom FILE         a CycloneDX or SPDX JSON file made by another tool
obligo scan ssh USER@HOST     containers and packages on a server, optionally via --bastion
obligo scan k8s               images running in a namespace, through kubectl and syft

obligo init                   write a commented context.yaml
obligo doctor                 which optional tools are installed
obligo db list | show ID      the rules
obligo db add                 write a rule by answering questions (~/.obligo/rules/)
obligo limitations            what Obligo cannot see
obligo history                past scans (~/.obligo/db.sqlite)
obligo bundle create          tarball for an air-gapped machine
```

Options shared by the scans: `--context FILE`, `--format terminal|html|json|cyclonedx|sarif`,
`--output FILE`, `--policy FILE`, `--fail-on critical|warning|unknown|info|never`,
`--strict`, `--quiet`. `scan codebase` adds `--offline`, `--exclude DIR` (repeatable, globs
allowed) and `--deep` (ScanCode over the checkout, slow). `obligo scan ssh --help` lists the
SSH options; unknown host keys are refused unless you say otherwise.

Exit codes: **0** nothing at or above the threshold, **1** at least one finding at or above
it (default `critical`), **2** usage or tool error, or an incomplete scan with `--strict`.

## What is read

| Ecosystem | Files | If there is no lockfile |
|---|---|---|
| npm | `package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml`, `yarn.lock` (v1, Berry) | `node_modules` |
| Python | `uv.lock`, `poetry.lock`, `pdm.lock`, `Pipfile.lock`, `*requirements*.txt` with the files they include | `.venv` |
| Go | `go.mod` | |
| Rust | `Cargo.lock` | |
| Ruby | `Gemfile.lock` | |
| PHP | `composer.lock` | |
| .NET | `packages.lock.json`, `*.csproj` (also F#, VB), `packages.config`, central package versions | `obj/project.assets.json` |
| Java | `pom.xml` with parents, properties, BOM imports and transitive dependencies; `gradle.lockfile` | |

Licences the files do not record come from npm, PyPI, RubyGems, NuGet and Maven Central, then
from [deps.dev](https://deps.dev), which is the only source for Go and Rust. For npm and NuGet
packages without usable metadata, the licence file inside the package is read. Answers are cached
in `~/.obligo/registry-cache.json` for 90 days ("declares none" for 7). Failed lookups are
reported and never cached. `--offline` sends nothing at all.

Names of internal packages are kept away from those services as far as the project says which ones
are internal: workspace members, packages from git, a URL or a path, and packages that the lockfile,
or a configuration file inside the scanned directory (`.npmrc`, `.yarnrc.yml`, `pyproject.toml`,
`pip.conf`, `nuget.config`, `Pipfile`), assigns to another registry. They are reported as unknown.
Obligo **cannot tell** when that is written only in your home directory or in environment variables,
nor for Maven and Gradle, `go.mod` without `GOPRIVATE`, images, and SBOMs without a `repository_url`.
There a private name is looked up like any other. Use `--offline` if that matters.

`requirements.txt` does not say which index a package came from, and pip asks all of them. So one
private index in any requirements file or pip setting next to it makes every pip package there unknown.
Two cases are narrower: well-known public mirrors count as public, and for `--find-links` to a directory
in the checkout only the packages in that directory are held back. If your own server only mirrors
public packages, say so: `OBLIGO_PUBLIC_HOSTS=pypi.example.com,npm.example.com`. A lockfile that records
the source of each package (`uv.lock`, `poetry.lock`) avoids the question.

Nothing outside the scanned directory is read on the project's behalf. Absolute paths, network shares and
links that lead out are refused by their spelling, before the system is asked about them. Name a file
with `--policy` or `--context` if it, or a policy's `rules_dir`, is meant to be elsewhere.

`syft` is needed for `scan docker`, `kubectl` for `scan k8s`, `scancode` for `--deep`.
`pip install 'obligo[ssh]'` is needed for `scan ssh`.

## context.yaml

Only `deployment_model` and `company` are required.

| Field | Default | Meaning |
|---|---|---|
| `deployment_model` | | `internal`, `saas`, `distributed` (customers get a copy) or `embedded` (in a device) |
| `company.employee_count`, `company.total_funding_usd` | | decide eligibility for size-based licence tiers |
| `source_is_proprietary` | `true` | you do not publish your source |
| `customers_pay` | `false` | |
| `customers_see_ui` | `false` | customers use the third-party product's own interface |
| `users_interact_over_network` | `false` | triggers AGPL §13 |
| `you_distribute_modified_version` | `false` | you changed a dependency |
| `modified_packages` | `[]` | which ones, as globs; when set, everything else counts as unmodified |
| `you_offer_as_managed_service` | `false` | the third-party product itself is what you sell as a service |
| `you_compete_with_vendor`, `you_compete_with_elastic` | `false` | BSL, FSL and Elastic terms |
| `runs_on_customer_hardware` | `false` | |
| `you_are_the_operator` | `true` | |

## Policy file

`.obligo.yaml` in the scanned directory is picked up automatically.

```yaml
fail_on: warning
rules_dir: ./license-rules        # same id overrides a built-in rule
waivers:
  - rule_id: SUL-1.0
    packages: ["n8n*"]
    reason: "Commercial licence, contract 1234"
    expires: 2027-01-01           # optional; an expired waiver stops applying and says so
```

Waived findings stay in every report, marked as waived.

## Writing a rule

```yaml
- id: EXAMPLE-1.0
  name: Example licence
  risk_tier: commercial           # safe | copyleft | commercial
  package_patterns: []            # globs, only for products whose metadata is missing
  violations:                     # any of these can fire
    - condition:                  # all keys must match
        deployment_model: [saas, distributed]
        company.employee_count: {gt: 20}
      applies_to: any             # any | library | standalone (OS packages, image binaries)
      severity: critical          # critical | warning | info
      message: What is wrong and which clause says so.
      remediation: What to do.
  references: ["https://..."]
```

Conditions are checked against the context schema when rules load, so a misspelt field is an
error, not a rule that never fires.

## CI

GitHub Actions, writing findings to code scanning:

```yaml
- uses: actions/checkout@v5
- run: pipx run obligo scan codebase . -c context.yaml -f sarif -o obligo.sarif --fail-on never
- uses: github/codeql-action/upload-sarif@v3
  with: { sarif_file: obligo.sarif }
```

The repository also contains a composite action (`action.yml`), to be pinned to a release tag
or commit: it installs the code at that ref, not the latest release. There is also a pre-commit hook with the id `obligo`.

## Environment variables

`OBLIGO_REGISTRY_TIMEOUT` (10 s), `OBLIGO_REGISTRY_WORKERS` (24), `OBLIGO_SYFT_TIMEOUT` (600 s),
`OBLIGO_SCANCODE_TIMEOUT` (1800 s), `OBLIGO_PUBLIC_HOSTS` (see [What is read](#what-is-read)).
