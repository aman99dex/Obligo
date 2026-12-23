"""How the 120 "random" packages in packages.yaml were chosen, with their source
repositories. Prints them, and how they differ from packages.yaml.

    python benchmark/sample.py           # fetches 15 repositories, about 1 GB

Nothing in the repositories is executed. The Maven part resolves petclinic's
dependencies through Maven Central.
"""

import random
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

from obligo.scanner import lockfiles
from obligo.scanner.maven import resolve_pom

SEED = 20261224
REPOSITORIES = {
    "n8n-io/n8n": "91a7bacd9065e26a3ed40c547470dd4bc2bf0753",
    "axios/axios": "c044b62edc4eca49a19928a12cd480d706054e9f",
    "mastodon/mastodon": "aa681189f3ef03f319cdb8674c3bdb623f6da4f1",
    "vuejs/core": "82ff518935300ae62411c7c9e89ebb648ee3b61f",
    "babel/babel": "82e6e99b5d33e4e058474c8eb1e61a7c356661c3",
    "koel/koel": "daaaeb3ae088d6ef664e6a2b3578f6126983e8da",
    "python-poetry/poetry": "2ff8206a5117bd6cc945eb024426497224580d87",
    "fastapi/full-stack-fastapi-template": "7578e890e346fad139e34ce8900fd6b72ef7ccb1",
    "pallets/flask": "49943b5a94413a530761350f04e896f76e8d620e",
    "prometheus/prometheus": "3633f9285bfd15eb22404b45e8875e5a92dae9fa",
    "grafana/k6": "b1c03a003d43c1ce29e10b65124a2dd504e2955d",
    "BurntSushi/ripgrep": "3e85c6c148fdce38a99ceeb9d2780dc7b03b4a4f",
    "astral-sh/ruff": "c43b2afd786a3169a2dae50238f41932bfa81474",
    "spring-projects/spring-petclinic": "3be767b4d6ebde5e331302c546d31a3e6884737c",
    "jellyfin/jellyfin": "59f9204b97a17bd77375e411ae707b0aeaf0b7cb",
}
# ecosystem -> (how many, lockfiles)
SOURCES = {
    "npm": (20, ["n8n/pnpm-lock.yaml", "axios/package-lock.json", "mastodon/yarn.lock",
                 "core/pnpm-lock.yaml", "babel/yarn.lock", "koel/pnpm-lock.yaml"]),
    "pip": (20, ["poetry/poetry.lock", "full-stack-fastapi-template/uv.lock", "flask/uv.lock"]),
    "go": (15, ["prometheus/go.mod", "k6/go.mod"]),
    "cargo": (15, ["ripgrep/Cargo.lock", "ruff/Cargo.lock"]),
    "maven": (15, ["spring-petclinic/pom.xml"]),
    "bundler": (12, ["mastodon/Gemfile.lock"]),
    "composer": (12, ["koel/composer.lock"]),
    "nuget": (11, ["jellyfin/**/*.csproj"]),
}  # fmt: skip


def checkout(repository: str, commit: str, target: Path) -> None:
    git = ["git", "-C", str(target), "-c", "core.symlinks=false", "-c", "core.longpaths=true"]
    target.mkdir()
    subprocess.run([*git, "init", "-q"], check=True)
    url = f"https://github.com/{repository}"
    subprocess.run([*git, "fetch", "-q", "--depth", "1", url, commit], check=True)
    subprocess.run([*git, "checkout", "-q", "FETCH_HEAD"], check=True)


def packages(ecosystem: str, path: Path) -> list[tuple[str, str]]:
    if ecosystem == "maven":
        return [(name, version) for name, version, _ in resolve_pom(path, path.parent, True)]
    parsers = dict(lockfiles.LOCKFILES[ecosystem])
    parser = parsers.get(path.name) or parsers["*.[cfv][sb]proj"]
    return [(p.name, p.version) for p in parser(path) if p.public is not False]


def main() -> None:
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        root = Path(sys.argv[1] if len(sys.argv) > 1 else folder)  # existing checkouts
        if len(sys.argv) == 1:
            for repository, commit in REPOSITORIES.items():
                checkout(repository, commit, root / repository.split("/")[1])
        rnd = random.Random(SEED)
        chosen = set()
        for ecosystem, (count, globs) in SOURCES.items():
            files = [file for glob in globs for file in sorted(root.glob(glob))]
            pool = {p for file in files for p in packages(ecosystem, file) if p[1]}
            chosen |= {(ecosystem, *p) for p in rnd.sample(sorted(pool), count)}
    labelled = yaml.safe_load(Path(__file__).with_name("packages.yaml").read_text("utf-8"))
    expected = {(p["ecosystem"], p["name"], p["version"]) for p in labelled if p["set"] == "random"}
    for package in sorted(chosen):
        print(*package)
    print(f"{len(chosen & expected)} of {len(expected)} are the ones in packages.yaml")
    for package in sorted(chosen ^ expected):
        print("  only", "here:" if package in chosen else "in packages.yaml:", *package)


if __name__ == "__main__":
    main()
