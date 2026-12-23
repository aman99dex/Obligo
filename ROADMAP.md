# Roadmap

Open, most useful first:

1. **Read licence files of PyPI and crates.io packages too**, as is done for npm and NuGet when
   metadata says nothing. Vague PyPI classifiers cause most of the remaining wrong answers in the
   [benchmark](benchmark/README.md).
2. **Per-package linking facts.** Let `context.yaml` say "this one runs as a separate process",
   instead of a waiver.
3. **`go.sum`/build-list awareness.** go.mod lists test-only modules of dependencies too.
4. **Notice file generation.** Most findings that remain after triage are "ship the licence text".
5. **Scheduled refresh of `license_history.yaml`**, opening a pull request when a tag's licence
   file changes.

Not planned: vulnerability scanning, automatic fixes, a server or dashboard.
