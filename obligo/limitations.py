"""
What Obligo gets wrong or cannot see. The single source for the
`obligo limitations` command, the scan banner, the HTML footer, JSON output
and docs/LIMITATIONS.md, which a test keeps identical to `as_markdown()`:

    python -c "from obligo.limitations import as_markdown; print(as_markdown(), end='')"
"""

from pydantic import BaseModel


class Limitation(BaseModel):
    id: str
    summary: str
    detail: str


KNOWN_LIMITATIONS: list[Limitation] = [
    Limitation(
        id="not-legal-advice",
        summary="Obligo is not legal advice",
        detail=(
            "It applies one published reading of each licence to the facts in your context.yaml. "
            "Licence texts leave room for argument and your contracts may change the answer. Use "
            "it to find what a lawyer should look at, not to replace one."
        ),
    ),
    Limitation(
        id="declared-licences",
        summary="Licences are what packages declare, not what every file says",
        detail=(
            "Registries hold what the author typed. A package that declares MIT and vendors a GPL "
            "file scans as MIT. Licence texts are read only for npm and NuGet packages with unusable "
            "metadata, and only if the file is one common licence and nothing else. A restriction written as a title-case heading or inside the copyright line can be missed. Elsewhere, metadata that just says 'see "
            "LICENSE' is reported as unknown unless deps.dev has identified the file. `--deep` runs ScanCode over the checkout, not over the "
            "dependencies."
        ),
    ),
    Limitation(
        id="library-use-is-assumed",
        summary="A GPL library is assumed to be part of your program",
        detail=(
            "A runtime dependency is treated as linked into the application. If you only run it "
            "as a separate process, the critical finding is wrong for you: waive it. The reverse "
            "holds for OS packages and image binaries, which are treated as separate programs. In an "
            "image, Go modules inside a published program are recognised as that program's own. "
            "Libraries of other languages inside someone else's program are not."
        ),
    ),
    Limitation(
        id="modified-packages",
        summary="Obligo only knows about modifications you tell it about",
        detail=(
            "Forks have to be listed in `modified_packages`. When the list is set, everything not "
            "on it counts as unmodified. When it is not, `you_distribute_modified_version` applies "
            "to every package except OS packages."
        ),
    ),
    Limitation(
        id="dev-dependencies",
        summary="Development dependencies are not always recognisable",
        detail=(
            "npm, pnpm, Poetry, uv, Composer, Maven and Gradle record them. For yarn.lock, "
            "Cargo.lock and Gemfile.lock they are derived from the manifests next to the lockfile. "
            "requirements.txt, go.mod and NuGet do not say, so everything there counts as shipped, "
            "which can turn a test tool into a false alarm."
        ),
    ),
    Limitation(
        id="ambiguous-joins",
        summary="Some licence lists do not say whether they mean 'and' or 'or'",
        detail=(
            "SPDX expressions are evaluated exactly. Lists joined with '; ', '/' or a comma, "
            "including repeated PyPI classifiers, are read as a choice. When they really mean "
            "'different files, different licences', the finding is too mild."
        ),
    ),
    Limitation(
        id="version-history-coverage",
        summary="Version-aware licences cover 17 products",
        detail=(
            "license_history.yaml covers well-known products that changed licence, read from "
            "their release tags. A pre-release between two licences whose tag is not in the data is "
            "unknown. A product outside it is judged by its declared licence or by "
            "name. Distribution packages with backports carry the upstream version's answer. "
            "Enterprise builds under a separate contract are not covered."
        ),
    ),
    Limitation(
        id="binaries-without-metadata",
        summary="A binary with no licence metadata is unknown unless its name is known",
        detail=(
            "syft reports no licence for most compiled programs. Known product names are resolved "
            "through the version history or a rule; any other is reported as unknown, never as "
            "clean."
        ),
    ),
    Limitation(
        id="ecosystems",
        summary="No Dart, Swift, Elixir, Conan, vcpkg or Conda support",
        detail=(
            "Projects in those ecosystems produce no packages. A Gradle project needs a "
            "gradle.lockfile, a NuGet one packages.lock.json or a completed restore, and Go "
            "reads go.mod, not the build graph. A manifest with nothing resolvable next to it "
            "produces a warning; `--strict` makes that fail the build."
        ),
    ),
    Limitation(
        id="static-resolution",
        summary="Unlocked dependencies are not resolved",
        detail=(
            "Obligo never runs a package manager. Version ranges without a lockfile are reported "
            "as skipped. Maven versions are computed from the POMs, without profiles, "
            "version ranges or settings.xml repositories. A dependency on a local directory is "
            "taken for your own code and is not listed."
        ),
    ),
    Limitation(
        id="ssh-needs-docker-group",
        summary="SSH scanning needs Docker access on the remote host",
        detail=(
            "If the SSH user cannot reach the Docker socket, containers are missing from the "
            "result and a warning says so. Obligo does not try sudo."
        ),
    ),
    Limitation(
        id="airgap-bundle",
        summary="The air-gap bundle excludes ScanCode and Python dependencies",
        detail=(
            "`obligo bundle create` packs Obligo and syft. ScanCode, needed for `--deep`, and the "
            "Python packages Obligo imports have to be transferred separately with `pip download`."
        ),
    ),
]


def as_markdown() -> str:
    entries = "\n".join(f"## {lim.summary}\n\n{lim.detail}\n" for lim in KNOWN_LIMITATIONS)
    return f"# Known limitations\n\nGenerated from `obligo/limitations.py`.\n\n{entries}"
