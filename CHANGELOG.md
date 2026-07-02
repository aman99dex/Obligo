# Changelog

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
