"""Write the lockfiles under fixtures/ from packages.yaml. Only needed after
editing packages.yaml; the result is checked in.

npm and Composer copy each package's own licence field into the lockfile, so
those two are fetched from the registries. The other formats have no such field.
"""

import json
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import yaml

HERE = Path(__file__).parent


def fetch(url):
    return json.loads(urllib.request.urlopen(url, timeout=60).read())


def npm(packages):
    def entry(p):
        manifest = fetch(
            f"https://registry.npmjs.org/{urllib.parse.quote(p['name'], safe='')}/{p['version']}"
        )
        info = {"version": p["version"], "resolved": manifest["dist"]["tarball"]}
        if isinstance(manifest.get("license"), str):
            info["license"] = manifest["license"]
        return f"node_modules/{p['name']}", info

    with ThreadPoolExecutor(8) as pool:
        entries = dict(pool.map(entry, packages))
    deps = {p["name"]: p["version"] for p in packages}
    root = {"name": "bench", "version": "1.0.0", "dependencies": deps}
    lock = {**root, "lockfileVersion": 3, "packages": {"": root, **entries}}
    del lock["dependencies"]
    return {"package.json": dumps(root), "package-lock.json": dumps(lock)}


def composer(packages):
    def entry(p):
        versions = fetch(f"https://repo.packagist.org/p2/{p['name']}.json")["packages"][p["name"]]
        merged = {}  # each entry only lists what differs from the one before
        for version in versions:
            merged = {**merged, **version}
            if version["version"].lstrip("v") == p["version"].lstrip("v"):
                break
        keep = ("name", "version", "source", "dist", "type", "license")
        return {k: merged[k] for k in keep if k in merged}

    with ThreadPoolExecutor(8) as pool:
        entries = list(pool.map(entry, packages))
    require = {p["name"]: p["version"] for p in packages}
    lock = {"packages": entries, "packages-dev": []}
    return {"composer.json": dumps({"require": require}), "composer.lock": dumps(lock)}


def pip(packages):
    return {"requirements.txt": "".join(f"{p['name']}=={p['version']}\n" for p in packages)}


def go(packages):
    lines = "".join(f"\t{p['name']} {p['version']}\n" for p in packages)
    return {"go.mod": f"module example.test/bench\n\ngo 1.23\n\nrequire (\n{lines})\n"}


def cargo(packages):
    index = "registry+https://github.com/rust-lang/crates.io-index"
    crates = "".join(
        f'\n[[package]]\nname = "{p["name"]}"\nversion = "{p["version"]}"\nsource = "{index}"\n'
        for p in packages
    )
    return {"Cargo.lock": f"version = 3\n{crates}"}


def bundler(packages):
    specs = "".join(f"    {p['name']} ({p['version']})\n" for p in packages)
    deps = "".join(f"  {p['name']}\n" for p in packages)
    head = "GEM\n  remote: https://rubygems.org/\n  specs:\n"
    return {"Gemfile.lock": f"{head}{specs}\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n{deps}"}


def nuget(packages):
    entries = {p["name"]: {"type": "Direct", "resolved": p["version"]} for p in packages}
    return {"packages.lock.json": dumps({"version": 1, "dependencies": {"net8.0": entries}})}


def maven(packages):
    def dependency(p):
        group, artifact = p["name"].split(":")
        return (
            f"    <dependency><groupId>{group}</groupId><artifactId>{artifact}</artifactId>"
            f"<version>{p['version']}</version></dependency>\n"
        )

    return {
        "pom.xml": '<project xmlns="http://maven.apache.org/POM/4.0.0">\n'
        "  <modelVersion>4.0.0</modelVersion>\n  <groupId>example.test</groupId>\n"
        "  <artifactId>bench</artifactId>\n  <version>1</version>\n  <dependencies>\n"
        f"{''.join(map(dependency, packages))}  </dependencies>\n</project>\n"
    }


def dumps(data):
    return json.dumps(data, indent=1, ensure_ascii=False) + "\n"


def main():
    projects = {}
    for package in yaml.safe_load((HERE / "packages.yaml").read_text(encoding="utf-8")):
        # A lockfile holds one version of a package, so a second one goes to
        # a second project.
        for number in (1, 2):
            project = projects.setdefault((package["ecosystem"], number), {})
            if project.setdefault(package["name"], package) is package:
                break
    for (ecosystem, number), packages in projects.items():
        if not packages:
            continue
        target = HERE / "fixtures" / f"{ecosystem}-{number}"
        target.mkdir(parents=True, exist_ok=True)
        for name, content in globals()[ecosystem](list(packages.values())).items():
            (target / name).write_text(content, encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
