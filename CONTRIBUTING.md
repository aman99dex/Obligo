# Contributing

```bash
uv venv && uv pip install -e ".[dev]"
pytest tests/ -q
ruff check . && ruff format --check .
```

No external tool is needed for the tests, and they do not use the network.

**Wrong result?** Open an issue with the package, its version, your `context.yaml` and what you expected.
A link to the licence text settles most cases.

**Changing a rule.** Quote the clause the change relies on, or link to it, and add a test in
`tests/test_evaluator.py` with one case that fires and one that does not. The rule format is in
[docs/REFERENCE.md](docs/REFERENCE.md#writing-a-rule). If the change is about a judgement the benchmark
covers, run `python benchmark/run.py --only obligo --details`.

**Changing a parser.** Add a test with a snippet from a real lockfile and compare the package list with
what the package manager itself prints.

**Licence history.** `license_history.yaml` is generated. Edit `scripts/license_history.py` and run it.

The design is described in [docs/DESIGN.md](docs/DESIGN.md).
