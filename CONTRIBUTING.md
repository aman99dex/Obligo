# Contributing

## Setup

```bash
uv venv && source .venv/bin/activate
uv pip install -e ".[dev]"
```

External tools some tests/scanners shell out to (see README's install table):
`syft`, `pip-licenses`, `license-checker`, and optionally `go-licenses`,
`scancode` + `libmagic`, `kubectl`.

## Running tests

```bash
pytest tests/ -v                                        # full suite
pytest tests/test_fuzz.py -v                             # property-based fuzzing only
pytest tests/ --cov=licenseguard --cov-report=term-missing
```

## Adding or changing a license rule

Rules live in `licenseguard/license_db/rules/{safe,copyleft,commercial}.yaml`, loaded and
validated by `licenseguard/license_db/loader.py`. Each entry:

```yaml
- id: EXAMPLE-1.0
  name: "Human-readable name"
  risk_tier: safe | copyleft | commercial
  package_patterns: ["pkgname", "pkgname-*"]   # fnmatch globs; empty [] matches by license id instead
  violations:
    - condition: {deployment_model: [saas, distributed], customers_pay: true}
      severity: critical | warning | info
      message: "..."
      remediation: "..."
  references: ["https://..."]
```

- A single `condition` dict is AND across its keys. Multiple `violations` entries on one
  rule are OR'd against each other.
- Every dotted field path in a condition (e.g. `company.employee_count`) is validated
  against the `Context` model at load time — a typo fails loudly instead of silently
  never triggering.
- Add a corresponding test in `tests/test_evaluator.py` for any new rule: at minimum one
  case that triggers it and one that doesn't.
- Run `pytest tests/ -v` before opening a PR — the full suite (270+ tests) and `ruff check` must stay green.

## Adding a new scanner ecosystem

Follow the existing dispatcher pattern in `licenseguard/scanner/codebase.py`
(`scan_npm`/`scan_pip`/`scan_go`): detect the manifest file, shell out to an
ecosystem-appropriate license tool, parse its output into `Package` objects, register the
detection in `scan_codebase()`'s dispatch logic.

## Reporting a false positive / false negative

Use the "False positive / false negative finding" issue template — it asks for exactly
what's needed to reproduce and diagnose a wrong finding.
