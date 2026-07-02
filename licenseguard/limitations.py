"""
Single source of truth for LicenseGuard's known limitations — mirrored in
README.md's "Known limitations" section, the `licenseguard limitations`
command, every scan's terminal banner, the HTML report footer, and JSON
output. A compliance tool that hides its own blind spots is worse than one
that has none and says so — this list exists to travel with the tool into
the hands of users who never read the README.
"""

from pydantic import BaseModel


class Limitation(BaseModel):
    id: str
    summary: str
    detail: str


KNOWN_LIMITATIONS: list[Limitation] = [
    Limitation(
        id="global-context-flag",
        summary="Context is global, not per-package",
        detail=(
            "`you_distribute_modified_version` is one flag applied to every package "
            "in the SBOM. If you fork n8n but ship Alpine's `busybox` unmodified, the "
            "tool can't tell those apart — it will correctly flag your n8n fork *and* "
            "will also flag `busybox`/`bash`/`git` under GPL-2.0/GPL-3.0 in the same "
            "scan. Treat GPL/AGPL findings against OS-level packages you clearly "
            "didn't touch as a prompt for human judgment, not an automatic blocker."
        ),
    ),
    Limitation(
        id="go-monorepo-overmatch",
        summary="Go monorepo package-pattern matching can over-match",
        detail=(
            "BSL-1.1's patterns (`*/hashicorp/consul/*`, etc.) are needed because "
            "syft reports Go packages by full module path, not bare name — but the "
            "same glob that correctly catches Terraform's own internal subpackages "
            "also catches sibling packages published from the same repo under a "
            "different license (e.g. `hashicorp/consul/api`, which is actually "
            "MPL-2.0). Deliberate over-flag-for-review tradeoff, not an oversight."
        ),
    ),
    Limitation(
        id="missing-binary-license-metadata",
        summary="syft frequently returns no license metadata for compiled binaries",
        detail=(
            "The `redis` and `terraform` binaries both come back with `licenses: []` "
            "from syft. LicenseGuard covers known cases via package-name pattern "
            "matching, but any commercial license not yet in the rules database, on "
            "a package syft can't fingerprint by content, will silently read as "
            '"unknown" rather than being caught.'
        ),
    ),
    Limitation(
        id="no-version-specific-tracking",
        summary="No version-specific license tracking",
        detail=(
            "MongoDB, Elasticsearch, and Redis have all changed licenses across "
            "versions. The rules database reflects each package's current dominant "
            "license family, not necessarily the exact terms of the specific version "
            "you're running."
        ),
    ),
    Limitation(
        id="bsl-change-date-unparsed",
        summary='BSL\'s "Change Date" time-bomb isn\'t parsed',
        detail=(
            "The Business Source License auto-converts to a GPL-compatible license "
            "after a fixed date (typically 4 years). LicenseGuard flags BSL-1.1 "
            "packages as commercial-risk unconditionally and does not check whether "
            "a given release has already converted."
        ),
    ),
    Limitation(
        id="rules-db-not-exhaustive",
        summary="Rules database is a minimum viable set, not exhaustive",
        detail=(
            "8 safe licenses, 5 copyleft, 6 commercial families. Real-world scans "
            'will surface "uncatalogued license" INFO findings for legitimate-but-'
            "unmodeled licenses — intentional (never silently clean), but noise "
            "scales with codebase diversity."
        ),
    ),
    Limitation(
        id="limited-ecosystems",
        summary="Ecosystem coverage: npm, pip, go only",
        detail=(
            "No Composer (PHP), NuGet (.NET), Bundler (Ruby), Cargo (Rust), pub "
            "(Dart), or SPM (Swift) support yet — `scan codebase` silently skips "
            "ecosystems it doesn't recognize rather than erroring, so a Rust-heavy "
            "monorepo could return a suspiciously clean result."
        ),
    ),
    Limitation(
        id="ssh-needs-docker-group",
        summary="SSH scanning needs Docker-group access on the remote host",
        detail=(
            "If the SSH user can't reach the Docker socket, the tool prints a loud "
            '"findings may be INCOMPLETE" warning rather than a silent clean scan — '
            "but it still can't see what it can't see. It also doesn't attempt sudo."
        ),
    ),
    Limitation(
        id="offline-requires-local-daemon",
        summary="--offline requires a running local Docker daemon",
        detail="Cannot fall back to a pre-exported tarball or OCI layout.",
    ),
    Limitation(
        id="airgap-bundle-excludes-scancode",
        summary="The air-gap bundle excludes ScanCode",
        detail=(
            "Its dependency tree is too large to vendor; the bundle's manifest "
            "documents this and tells you to `pip download` it separately if the "
            "target environment needs the --deep pass."
        ),
    ),
    Limitation(
        id="no-sbom-export",
        summary="No SBOM standard export",
        detail=(
            "Findings and packages are LicenseGuard's own JSON shape, not SPDX or "
            "CycloneDX, so results can't be fed directly into Dependency-Track or "
            "other SBOM tooling without a conversion step."
        ),
    ),
    Limitation(
        id="single-user-storage",
        summary="Storage is single-user, local SQLite only",
        detail="No team dashboard, no Postgres backend, no cross-laptop history.",
    ),
]
