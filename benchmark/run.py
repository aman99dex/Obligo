"""
Accuracy benchmark: Obligo, syft and Trivy against hand-labelled answers.

    python benchmark/run.py             # all three tools (needs Docker)
    python benchmark/run.py --only obligo
    python benchmark/run.py --details   # also list every miss

Part 1, identification: given bare lockfiles, which licence does each tool
report for each package? syft and Trivy run with their default settings plus,
for syft, every "search remote licences" switch, because Obligo queries
registries too and it would be unfair to compare that with an offline syft.

Part 2, verdicts: given the right licence and a deployment, is the use allowed?
Trivy is the context-free baseline: it gives one severity per licence.
"""

import argparse
import json
import re
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

import yaml

from obligo.core.context import Company, Context
from obligo.core.evaluator import evaluate
from obligo.core.license_normalize import NO_LICENSE_FOUND, UNRECOGNIZED_LICENSE, normalize
from obligo.core.sbom import SBOM, Package
from obligo.license_db.history import effective_license
from obligo.license_db.loader import load_rules
from obligo.scanner import registry
from obligo.scanner.codebase import scan_codebase
from obligo.scanner.sbom_file import parse_purl

HERE = Path(__file__).parent
SYFT = "anchore/syft:v1.58.0"
TRIVY = "aquasec/trivy:0.77.0"
# Not SPDX ids. A tool that says "something custom" has got these right.
CUSTOM = {"PROPRIETARY", "PUBLIC-DOMAIN"}


# --- scoring ----------------------------------------------------------------


def ids(expression):
    """Set of ids. Operators are not compared: syft reports a flat list."""
    parts = re.split(r" (?:OR|AND) |[()]", expression)
    # Obligo keeps linking exceptions in the id; the labels leave them out.
    names = {re.sub(r"-with-(classpath|GCC)-exception$", "", p.strip()) for p in parts}
    return names - {"", UNRECOGNIZED_LICENSE, NO_LICENSE_FOUND}


def outcome(label, accepted, reported):
    """correct | wrong | silent. `reported` is the tool's licence strings."""
    reported = [r for r in reported if r]
    text = reported[0] if len(reported) == 1 else " AND ".join(f"({r})" for r in reported)
    found = ids(normalize(text)) if text else set()
    for option in (label, *accepted):
        wanted = ids(option)
        if option == "NONE":
            if not text:
                return "correct"
        elif wanted <= CUSTOM:
            if text and (
                not found or (option == "PUBLIC-DOMAIN" and "public domain" in text.lower())
            ):
                return "correct"
        elif found == wanted - CUSTOM:
            return "correct"
    # A custom string for a package that has an SPDX id identifies nothing.
    return "wrong" if found else "silent"


# --- tools ------------------------------------------------------------------


def docker(image, args, mounts, env=()):
    command = ["docker", "run", "--rm"]
    for host, inside in mounts:
        command += ["-v", f"{host}:{inside}"]
    for variable in env:
        command += ["-e", variable]
    result = subprocess.run([*command, image, *args], capture_output=True, encoding="utf-8")
    if result.returncode:
        raise RuntimeError(f"{image} failed: {result.stderr.strip()[-600:]}")
    return json.loads(result.stdout)


def per_ecosystem(scan):
    """{project directory: result}, one container per project so that one
    failing registry does not take the other ecosystems down with it."""
    results = {}
    for project in sorted((HERE / "fixtures").iterdir()):
        try:
            results[project.name] = scan(project)
        except RuntimeError as exc:
            print(f"! {project.name}: {exc}", file=sys.stderr)
            FAILED.add((scan.__name__, project.name.rsplit("-", 1)[0]))
    return results.values()


FAILED = set()  # (tool, ecosystem) that could not be measured


def key(ecosystem, name, version):
    name = name.lower() if ecosystem in ("nuget", "pip") else name
    name = re.sub(r"[-_.]+", "-", name) if ecosystem == "pip" else name
    return ecosystem, name, (version or "").removeprefix("v")


def run_obligo():
    # Every tool starts without cached answers, so the times are comparable.
    registry._CACHE_PATH = Path(tempfile.mkdtemp()) / "cache.json"
    answers = {}
    for package in scan_codebase(HERE / "fixtures").packages:
        # The declared text, unless Obligo itself concluded something else.
        licence = effective_license(package)
        concluded = licence not in (normalize(package.raw_license), UNRECOGNIZED_LICENSE)
        text = licence if concluded else package.raw_license
        answers[key(package.ecosystem, package.name, package.version)] = [text]
    return answers


def run_syft():
    remote = ("GOLANG_SEARCH_REMOTE_LICENSES", "JAVA_USE_NETWORK", "PYTHON_SEARCH_REMOTE_LICENSES",
              "JAVASCRIPT_SEARCH_REMOTE_LICENSES")  # fmt: skip

    def syft(project):
        env = [f"SYFT_{name}=true" for name in remote]
        return docker(SYFT, ["-q", "dir:/w", "-o", "json"], [(project, "/w:ro")], env)

    answers = {}
    for artifact in (a for data in per_ecosystem(syft) for a in data["artifacts"]):
        if parsed := parse_purl(artifact.get("purl") or ""):
            values = [lic.get("spdxExpression") or lic.get("value") for lic in artifact["licenses"]]
            answers.setdefault(key(*parsed), []).extend(values)
    return answers


def run_trivy_command(args, mounts):
    cache = ("obligo-bench-trivy", "/root/.cache")
    return docker(TRIVY, [*args, "-q", "-f", "json"], [*mounts, cache])


def run_trivy():
    def trivy(project):
        command = ["fs", "--scanners", "license", "--list-all-pkgs", "/w"]
        return run_trivy_command(command, [(project, "/w:ro")])

    answers = {}
    for result in (r for data in per_ecosystem(trivy) for r in data.get("Results") or []):
        for package in result.get("Packages") or []:
            if parsed := parse_purl((package.get("Identifier") or {}).get("PURL") or ""):
                answers.setdefault(key(*parsed), []).extend(package.get("Licenses") or [])
    return answers


# --- part 1 -----------------------------------------------------------------


def identification(tools, details):
    packages = yaml.safe_load((HERE / "packages.yaml").read_text(encoding="utf-8"))
    rows, misses = [], []
    for tool, run in tools.items():
        started = time.perf_counter()
        answers = run()
        seconds = time.perf_counter() - started
        tally = {}
        for package in packages:
            if (tool, package["ecosystem"]) in FAILED:
                continue
            reported = answers.get(
                key(package["ecosystem"], package["name"], package["version"]), []
            )
            result = outcome(package["license"], package.get("also_accept", []), reported)
            for group in (package["set"], package["ecosystem"]):
                tally.setdefault(group, []).append(result)
            if result != "correct":
                shown = ", ".join(str(r) for r in reported if r)[:90] or "-"
                misses.append(
                    f"{tool:7} {result:7} {package['ecosystem']} {package['name']} {package['version']}: "
                    f"is {package['license']}, got {shown}"
                )
        rows.append((tool, tally, seconds))

    print("| tool | set | n | correct | wrong | silent | precision | recall |")
    print("|---|---|---|---|---|---|---|---|")
    for tool, tally, _ in rows:
        for group in ("random", "hard"):
            print(f"| {tool} | {group} | {summary(tally[group])} |")
    ecosystems = list(dict.fromkeys(p["ecosystem"] for p in packages))
    print("\nRecall by ecosystem, both sets\n")
    print("| tool | " + " | ".join(ecosystems) + " | time |")
    print("|---" * (len(ecosystems) + 2) + "|")
    for tool, tally, seconds in rows:
        cells = [
            f"{tally[e].count('correct')}/{len(tally[e])}" if e in tally else "failed"
            for e in ecosystems
        ]
        print(f"| {tool} | " + " | ".join(cells) + f" | {seconds:.0f} s |")
    if details:
        print("\n" + "\n".join(misses))


def summary(results):
    right, wrong = results.count("correct"), results.count("wrong")
    precision = f"{right / (right + wrong):.1%}" if right + wrong else "n/a"
    return (
        f"{len(results)} | {right} | {wrong} | {results.count('silent')} | {precision} "
        f"| {right / len(results):.1%}"
    )


# --- part 2 -----------------------------------------------------------------


def verdicts(with_trivy, details):
    cases = yaml.safe_load((HERE / "verdicts.yaml").read_text(encoding="utf-8"))
    contexts = cases["contexts"]
    rules = load_rules()
    results = {"obligo": [], "trivy": []}
    for case in cases["cases"]:
        package = Package(
            name=case["name"],
            version=case.get("version"),
            raw_license=case.get("license"),
            # As in a scan: metadata that is silent is unknown, not "no licence".
            license_id=normalize(case["license"]) if "license" in case else UNRECOGNIZED_LICENSE,
            ecosystem=case["ecosystem"],
            source="benchmark",
            dev=case.get("dev", False),
        )
        sbom = SBOM(
            packages=[package], scan_target="-", scanned_at=datetime.now(timezone.utc), scanner="-"
        )
        settings = {**contexts[case["context"]], **case.get("with", {})}
        context = Context(
            company=Company(employee_count=50, total_funding_usd=5_000_000), **settings
        )
        blocked = any(f.severity == "critical" for f in evaluate(sbom, context, rules))
        results["obligo"].append((case, blocked))

    if with_trivy:
        severities = trivy_severities({ids_text(c["true_license"]) for c in cases["cases"]})
        for case in cases["cases"]:
            # A choice of licences is as restrictive as its mildest option.
            options = [
                max(severities.get(i, 2) for i in ids(option))
                for option in ids_text(case["true_license"]).split(" OR ")
            ]
            results["trivy"].append((case, min(options) >= 3))

    print("\n| tool | cases | right | missed violations | false alarms | precision | recall |")
    print("|---|---|---|---|---|---|---|")
    for tool, outcomes in results.items():
        if not outcomes:
            continue
        hit = sum(c["blocked"] and b for c, b in outcomes)
        missed = sum(c["blocked"] and not b for c, b in outcomes)
        false = sum(b and not c["blocked"] for c, b in outcomes)
        right = len(outcomes) - missed - false
        print(
            f"| {tool} | {len(outcomes)} | {right} | {missed} | {false} "
            f"| {hit / max(1, hit + false):.1%} | {hit / max(1, hit + missed):.1%} |"
        )
        if details:
            for case, blocked in outcomes:
                if blocked != case["blocked"]:
                    kind = "missed" if case["blocked"] else "false alarm"
                    print(f"  {tool} {kind}: {case['id']}")


def ids_text(expression):
    return re.sub(r"[()]", "", expression)


def trivy_severities(expressions):
    """{licence id: 0..4} as `trivy sbom --scanners license` rates them."""
    order = {"UNKNOWN": 2, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
    # Trivy knows SPDX spellings only.
    spelling = {"BSL-1.1": "BUSL-1.1"}
    wanted = sorted({i for expression in expressions for i in ids(expression)})
    components = [
        {
            "type": "library", "name": f"p{n}", "version": "1", "purl": f"pkg:npm/p{n}@1",
            "bom-ref": f"p{n}", "licenses": [{"license": {"name": spelling.get(licence, licence)}}],
        }
        for n, licence in enumerate(wanted)
    ]  # fmt: skip
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1, "components": components}
    with tempfile.TemporaryDirectory() as directory:
        (Path(directory) / "bom.json").write_text(json.dumps(bom), encoding="utf-8")
        data = run_trivy_command(
            ["sbom", "--scanners", "license", "/w/bom.json"], [(directory, "/w:ro")]
        )
    rated = {}
    for result in data["Results"]:
        for found in result.get("Licenses") or []:
            rated[wanted[int(found["PkgName"][1:])]] = order[found["Severity"]]
    return rated


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--only", choices=["obligo", "syft", "trivy"])
    parser.add_argument("--details", action="store_true", help="list every miss")
    options = parser.parse_args()
    tools = {"obligo": run_obligo, "syft": run_syft, "trivy": run_trivy}
    if options.only:
        tools = {options.only: tools[options.only]}
    identification(tools, options.details)
    if (HERE / "verdicts.yaml").exists():
        verdicts("trivy" in tools, options.details)


if __name__ == "__main__":
    main()
