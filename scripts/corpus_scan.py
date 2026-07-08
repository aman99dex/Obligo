#!/usr/bin/env python3
"""
Repeatable regression harness over a fixed corpus of public Docker images.

Not part of `pytest tests/` — it needs network access and a working `syft`
install, unlike the fast (~13s) unit suite. Run it directly:

    python scripts/corpus_scan.py [--output results.json]

Each image is scanned once via `scan_docker_image` and the resulting SBOM is
evaluated against all 5 scenario fixtures under tests/fixtures/scenarios/ —
cheap, since evaluate() is pure and doesn't re-hit the network. A failure on
any single image is logged and does not abort the run: the crash-safety of
the scan itself is exactly what this harness exists to check.

Deliberately excludes the 20 cloned OSS repos used in prior manual
verification (express, axios, lodash, flask, requests, gin, etc.) — cloning
arbitrary GitHub repos is a different trust boundary than pulling public,
pre-approved Docker Hub images, and needs a fresh per-repo decision rather
than being folded silently into an automated script.
"""

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from licenseguard.core.context import load_context  # noqa: E402
from licenseguard.core.evaluator import evaluate  # noqa: E402
from licenseguard.license_db.loader import load_rules  # noqa: E402
from licenseguard.scanner.docker_image import scan_docker_image  # noqa: E402

IMAGES = [
    "nginx:latest",
    "mysql:latest",
    "mariadb:latest",
    "rabbitmq:latest",
    "grafana/grafana:latest",
    "prom/prometheus:latest",
    "influxdb:latest",
    "cassandra:latest",
    "couchdb:latest",
    "neo4j:latest",
    "jenkins/jenkins:lts",
    "wordpress:latest",
    "drupal:latest",
    "ghost:latest",
    "minio/minio:latest",
    "hashicorp/vault:latest",
    "hashicorp/consul:latest",
    "traefik:latest",
    "haproxy:latest",
    "memcached:latest",
    "zookeeper:latest",
    "golang:latest",
    "eclipse-temurin:latest",
    "ruby:latest",
    "php:latest",
    "rust:latest",
    "adminer:latest",
    "mongo-express:latest",
    "httpd:latest",
]

SCENARIOS_DIR = Path(__file__).parent.parent / "tests" / "fixtures" / "scenarios"


def _severity_counts(findings) -> dict:
    counts = {"critical": 0, "warning": 0, "info": 0, "unknown": 0}
    for f in findings:
        counts[f.severity] += 1
    return counts


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", default=None, help="path to write the JSON summary")
    args = parser.parse_args()

    rules = load_rules()
    scenarios = {p.stem: load_context(p) for p in sorted(SCENARIOS_DIR.glob("*.yaml"))}
    if not scenarios:
        print(f"No scenario fixtures found under {SCENARIOS_DIR}", file=sys.stderr)
        return 2

    results = {}
    failures = {}

    for image in IMAGES:
        print(f"scanning {image} ...", flush=True)
        try:
            sbom = scan_docker_image(image)
        except Exception as exc:  # noqa: BLE001 - crash-safety is what's under test
            print(f"  FAILED: {exc}", flush=True)
            failures[image] = str(exc)
            continue

        results[image] = {"package_count": len(sbom.packages), "scenarios": {}}
        for scenario_name, ctx in scenarios.items():
            try:
                findings = evaluate(sbom, ctx, rules)
                results[image]["scenarios"][scenario_name] = _severity_counts(findings)
            except Exception as exc:  # noqa: BLE001
                print(f"  FAILED evaluating {scenario_name}: {exc}", flush=True)
                results[image]["scenarios"][scenario_name] = {"error": str(exc)}

    summary = {
        "run_at": datetime.now(timezone.utc).isoformat(),
        "images_scanned": len(results),
        "images_failed": len(failures),
        "failures": failures,
        "results": results,
    }

    print("\n=== Summary (critical findings per scenario) ===")
    header = ["image"] + list(scenarios.keys())
    print(" | ".join(header))
    for image, data in results.items():
        row = [image] + [
            str(data["scenarios"].get(s, {}).get("critical", "?")) for s in scenarios
        ]
        print(" | ".join(row))
    if failures:
        print(f"\n{len(failures)} image(s) failed to scan: {', '.join(failures)}")

    if args.output:
        Path(args.output).write_text(json.dumps(summary, indent=2))
        print(f"\nFull summary written to {args.output}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
