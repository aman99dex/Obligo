# Obligo — next changes (working plan for the 0.6.x cycle)

Detailed implementation plan for the next work sessions. The README's
"Roadmap" section is the short public version; this file is the executable
one. Items are ordered by value-per-effort. Delete sections as they ship
and fold a summary into CHANGELOG.md.

## Session bootstrap (read first)

- Repo: https://github.com/aman99dex/Obligo — package/CLI/module `obligo`,
  local venv at `.venv` (`uv pip install -e ".[dev]" --python .venv/bin/python`).
- Verify loop: `.venv/bin/python -m pytest tests/ -q` (278 tests, ~8s) and
  `uvx ruff check obligo tests` — both must stay green; CI enforces a 75%
  coverage floor (currently 77%).
- Conventions that bite if forgotten:
  - README's "Known limitations" section is GENERATED from
    `obligo/limitations.py` and enforced by
    `tests/test_license_db.py::test_readme_limitations_mirror_limitations_py`
    — change the Python list, regenerate the section, never hand-edit.
  - `git tag` is configured to sign (`tag.gpgSign=true`) — always
    `git tag -m "..." vX.Y.Z`. Pushing a `v*` tag IS the release (PyPI
    trusted publishing + GitHub Release are fully automated).
  - Version lives ONLY in `obligo/__init__.py` (hatch reads it); the release
    workflow fails if tag ≠ `__version__`.
  - New scanners must degrade loudly, never crash: warn-and-skip on tool
    problems, warnings land in `SBOM.warnings` (captured from the
    `obligo.scanner` logger namespace), `Path.exists()` is NOT
    permission-safe on Linux (see 0.5.1).

---

## 1. Java support — Maven first, Gradle after (the biggest coverage gap)

Java is the largest ecosystem Obligo cannot see at all (not even
representable in the SBOM model). Follow the lockfile-scanner pattern, not
the tool-shelling pattern — most Java projects won't have a license CLI
installed, and registry metadata is good.

**Design:**
- Add `"maven"` to `Package.ecosystem` Literal (`obligo/core/sbom.py`) and
  to `_PURL_TYPES` in `obligo/reporter/standards.py` (`pkg:maven/group/artifact@v`
  — note purl uses `group/artifact` namespace/name).
- New parser in `obligo/scanner/lockfiles.py` (or a sibling `maven.py`):
  - `pom.xml`: parse `<dependencies>` with `xml.etree` — collect
    groupId/artifactId/version. Resolve `${property}` versions from
    `<properties>` and `${project.version}`; skip (and count in the
    warning) versions that stay unresolved or live in a parent POM.
  - `gradle.lockfile` (Gradle dependency locking): lines like
    `group:artifact:version=classpath,compileClasspath,...` — trivial parse.
  - Optionally `build.gradle(.kts)`: only literal `"group:artifact:version"`
    string coordinates via regex; anything dynamic is skipped loudly.
- Registry license lookup (extend `_REGISTRY_LOOKUPS`):
  fetch `https://repo1.maven.org/maven2/{group with / for .}/{artifact}/{version}/{artifact}-{version}.pom`
  and read `<licenses><license><name>` — beware: many POMs inherit licenses
  from a parent POM; follow `<parent>` one level (cap the depth, warn past it).
- Manifest discovery: add `pom.xml` / `build.gradle` / `build.gradle.kts`
  to `_MANIFEST_FILES` in `obligo/scanner/codebase.py` with a scanner that
  goes straight to the static path (no env-based tool exists to try first).
- `doctor`: no new binary needed — note Maven support is registry-backed.
- Update the `limited-ecosystems` limitation text + README regeneration.

**Tests:** realistic pom.xml fixtures (properties, parent-managed version,
scoped deps), gradle.lockfile fixture, mocked registry POM responses
(including parent-inheritance), purl shape (`pkg:maven/org.apache/foo@1.0`).

**Acceptance:** a bare Spring-Boot-style checkout (pom.xml only) reports
its dependency licenses online, and offline reports them as
unknown-severity findings — never silently clean.

## 2. Release automation gaps found after 0.5.1 (small, do alongside #1)

- **GHCR publish job in `.github/workflows/release.yml`**: the Docker image
  was pushed manually for 0.5.1 and will silently go stale. Add a job:
  build + push `ghcr.io/aman99dex/obligo:{version,latest}` on tag, using
  `GITHUB_TOKEN` with `packages: write` permission. Keep the OCI source
  label (it's in the Dockerfile).
- **Moving `v1` tag for the GitHub Action**: README/action docs say
  `uses: aman99dex/Obligo@v1` but no `v1` tag exists. Add a release-workflow
  step that force-moves `v1` to the released tag (standard Action practice).
- **Dependabot** (`.github/dependabot.yml`): weekly `github-actions` +
  `pip` update PRs — cheap hygiene.

## 3. BSL "Change Date" parsing

BSL-1.1 converts to an open license after its Change Date; Obligo currently
flags BSL unconditionally (documented limitation `bsl-change-date-unparsed`).

**Design:** when a BSL-1.1 finding fires for a package with a known source
(docker image path / go module), attempt to fetch its LICENSE text (syft
already lists file locations; for the common HashiCorp case a static table
of product → change-date-per-version may be more honest than fetching).
Start with the static table: `license_db/bsl_change_dates.yaml`
(product pattern → version → change date + converted license), consulted in
the evaluator before firing the BSL rule; a past change date downgrades the
finding to info naming the converted license. Keep the "table may be stale"
caveat in the finding message and the limitation entry.

## 4. Version-aware license history

Elasticsearch/Redis/MongoDB relicensed at known version boundaries; the
rules DB reflects only the current family (limitation
`no-version-specific-tracking`).

**Design:** optional `version_ranges:` on a rule:
```yaml
version_ranges:
  - below: "7.4"        # pep440-ish / semver compare on Package.version
    treat_as: BSD-3-Clause
```
Evaluator: if the package version matches a range, evaluate as `treat_as`
instead of the rule itself. Needs a tolerant version comparator (packages
report "7.2.4", "v7.2.4", "7.2.4-alpine" — strip and best-effort compare,
fall back to current behavior on unparseable versions, never crash).
Seed data: Redis (<7.4 BSD-3-Clause), Elasticsearch (<7.11 Apache-2.0),
MongoDB (<4.0 AGPL-3.0 → SSPL after), Terraform (<1.6 MPL-2.0).

## 5. Live-verify the NuGet and Composer scanners

Documented as unverified (`nuget-composer-scanners-unverified`). Needs a
machine with the .NET SDK and PHP/composer (or a throwaway Docker
container: `mcr.microsoft.com/dotnet/sdk`, `composer:2`). Capture REAL
tool output into `tests/` fixtures replacing the assumed-shape ones, fix
whatever field names differ, then delete the limitation entry (and
regenerate README).

## 6. Smaller backlog (grab-bag, any order)

- **`obligo scan sbom <file>`**: evaluate an EXISTING CycloneDX/SPDX JSON
  file against a context — lets people reuse SBOMs from other tools and
  makes Obligo composable with syft/trivy output.
- **HTML report for waived findings**: `waived` entries currently render in
  terminal/JSON only; add them to `reporter/templates/report.html.j2`.
- **`--fail-on` in the GitHub Action README example** table of inputs is
  documented; consider a `sarif-upload: true` convenience that chains the
  codeql upload step (composite actions can't `uses:` conditionally —
  document the two-step pattern instead if not feasible).
- **sudo fallback for SSH Docker introspection** behind `--allow-sudo`.
- **Registry cache TTL**: `~/.obligo/registry-cache.json` grows forever and
  never expires; add a max-age (licenses rarely change per-version, so 90d
  is fine) and a size cap.
- **Team storage tier**: Postgres backend + shared dashboard (largest item
  here; spec before building).

## Explicitly out of scope (decided, don't revisit without cause)

- CVE/vulnerability scanning (Trivy/Grype exist; mixing muddies both).
- Auto-remediation.
- Dart/Swift ecosystems until their license tooling matures (documented
  limitation).
