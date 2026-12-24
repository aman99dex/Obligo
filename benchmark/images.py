"""Scan real images and compare the main product's licence with the label.

    python benchmark/images.py        # needs syft; pulls about 1.5 GB

Labels were read from the licence file of each release's git tag. "syft says" is
the licence in syft's own output, which Obligo starts from. The deployment
is "we sell this product as a managed service", unmodified.
"""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from test_formats import validate  # noqa: E402

CONTEXT = """
deployment_model: saas
customers_pay: true
users_interact_over_network: true
source_is_proprietary: true
you_offer_as_managed_service: true
you_compete_with_vendor: true
company: {employee_count: 50, total_funding_usd: 5000000}
"""

# image, component name, licence, is reselling it as a service blocked?
IMAGES = [
    ("redis:7.2.5-alpine", "redis", "BSD-3-Clause", False),
    ("redis:7.4.1-alpine", "redis", "RSALv2 OR SSPL-1.0", True),
    ("redis:8.0.0-alpine", "redis", "RSALv2 OR SSPL-1.0 OR AGPL-3.0", False),
    ("hashicorp/terraform:1.5.7", "terraform", "MPL-2.0", False),
    ("hashicorp/terraform:1.6.6", "terraform", "BUSL-1.1", True),
    ("hashicorp/vault:1.13.12", "vault", "MPL-2.0", False),
    ("hashicorp/vault:1.13.13", "vault", "BUSL-1.1", True),
    ("mongo:7.0.14", "mongodb-org-server", "SSPL-1.0", True),
    ("grafana/grafana:10.4.0", "grafana", "AGPL-3.0", False),
    ("postgres:16-alpine", "postgresql", "PostgreSQL", False),
]


def scan(image, context, fmt, out):
    command = ["obligo", "scan", "docker", f"registry:{image}", "-c", context, "-f", fmt]
    subprocess.run([*command, "-o", out, "--fail-on", "never", "-q"], check=True, stdout=sys.stderr)
    return Path(out).read_text(encoding="utf-8")


def licences(component):
    entries = component.get("licenses") or []
    texts = [e.get("expression") or e["license"].get("id") or e["license"]["name"] for e in entries]
    return " AND ".join(texts).replace("LicenseRef-", "")


def is_product(package, name):
    # A Go binary is listed by module path: github.com/hashicorp/vault
    return package == name or package.startswith("github.com/") and package.endswith(f"/{name}")


def same(found, label):
    def parts(text):
        text = text.replace("-only", "").replace("-or-later", "")
        return set(text.replace("(", "").replace(")", "").split(" OR "))

    return parts(found) == parts(label)


def main():
    work = Path(tempfile.mkdtemp())
    context = work / "context.yaml"
    context.write_text(CONTEXT, encoding="utf-8")
    print("| image | licence | syft says | Obligo says | right | resale | right |")
    print("|---|---|---|---|---|---|---|")
    failures = 0
    for image, name, label, blocked in IMAGES:
        bom = json.loads(scan(image, str(context), "cyclonedx", str(work / "bom.json")))
        report = json.loads(scan(image, str(context), "json", str(work / "out.json")))
        sarif = json.loads(scan(image, str(context), "sarif", str(work / "out.sarif")))
        html = scan(image, str(context), "html", str(work / "out.html"))
        validate(bom, "bom-1.5.schema.json")
        validate(sarif, "sarif-2.1.0.json")
        assert "</html>" in html

        raw = json.loads(
            subprocess.run(
                ["syft", "-q", f"registry:{image}", "-o", "json"], check=True, capture_output=True
            ).stdout
        )
        said = {
            lic.get("spdxExpression") or lic["value"][:20]
            for a in raw["artifacts"]
            if is_product(a["name"], name)
            for lic in a["licenses"]
        }
        found = sorted({licences(c) for c in bom["components"] if is_product(c["name"], name)})
        critical = any(
            f["severity"] == "critical" and any(is_product(p, name) for p in f["affected_packages"])
            for f in report["findings"]
        )
        right = len(found) == 1 and same(found[0], label)
        failures += (not right) + (critical != blocked)
        print(
            f"| {image} | {label} | {', '.join(sorted(said)) or 'nothing'} "
            f"| {', '.join(found) or 'nothing'} | {'yes' if right else '**no**'} "
            f"| {'blocked' if critical else 'allowed'} | {'yes' if critical == blocked else '**no**'} |",
            flush=True,
        )
        if image == "redis:7.4.1-alpine":
            command = ["obligo", "scan", "docker", f"registry:{image}", "-c", str(context)]
            subprocess.run([*command, "--fail-on", "never"], check=True, stdout=sys.stderr)
    print(
        f"\n{failures} wrong. All CycloneDX and SARIF files are valid against the official schemas."
    )


if __name__ == "__main__":
    main()
