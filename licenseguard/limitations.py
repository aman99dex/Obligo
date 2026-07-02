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
        summary="Modification tracking is opt-in per package for OS packages",
        detail=(
            "`modified_packages` (0.2.0+) scopes `you_distribute_modified_version` "
            "to specific packages instead of applying it globally — OS-level packages "
            "default to 'not modified' unless explicitly listed. The remaining edge "
            "case runs the other direction: forgetting to list a package you did "
            "modify now silently under-reports for that one package instead of "
            "over-reporting. Double-check `modified_packages` covers everything you "
            "actually changed."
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
            "MPL-2.0). Deliberate over-flag-for-review tradeoff, not an oversight. "
            "Confirmed in real-world testing: grafana/grafana, prometheus, influxdb, "
            "and traefik all import hashicorp/consul/api for service discovery and "
            "get incorrectly swept into a BSL-1.1 finding as a result."
        ),
    ),
    Limitation(
        id="multi-license-and-vs-or",
        summary="Multi-license package declarations are treated as OR, not AND",
        detail=(
            "Some packages declare multiple licenses covering *different files* "
            "within the same package (a Debian packaging convention — e.g. "
            "`libwmf`'s copyright file lists AGPL-3, GD, ISC, and LGPL-2 as covering "
            "different components). LicenseGuard joins these with 'OR' semantics "
            "(pick any one), which is imprecise for what's actually an 'AND' "
            "aggregate. In practice this errs toward flagging real restrictive "
            "components (as with libwmf's genuine AGPL-3.0 file) rather than hiding "
            "them, but the OR framing in the finding message doesn't capture the "
            "nuance that only some files carry that license."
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
