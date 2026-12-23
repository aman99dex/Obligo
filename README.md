# Obligo

[![PyPI](https://img.shields.io/pypi/v/obligo)](https://pypi.org/project/obligo/)
[![Python](https://img.shields.io/pypi/pyversions/obligo)](https://pypi.org/project/obligo/)
[![CI](https://github.com/aman99dex/Obligo/actions/workflows/test.yml/badge.svg)](https://github.com/aman99dex/Obligo/actions/workflows/test.yml)

A licence scanner that asks how you deploy before it tells you what is wrong.

A GPL library on an internal server owes nothing. The same library in a closed product you sell is a
problem. Redis 7.2 may be resold as a service, 7.4 may not, and in 8.0 you can choose the AGPL.
Obligo combines three things most scanners keep apart: the licence, the **version** and your
**deployment**.

## An example

You use Redis 7.4.1 as a cache behind your product. In `context.yaml`:

```yaml
deployment_model: saas
customers_pay: true
source_is_proprietary: true
company: {employee_count: 50, total_funding_usd: 5000000}
```

```text
$ obligo scan docker redis:7.4.1-alpine -c context.yaml
UNKNOWN  UNRECOGNIZED-LICENSE  github.com/tianon/gosu
    No licence could be determined: none is recorded locally and no registry supplied one. Manual
    review needed.

20 packages: 0 critical, 0 warning, 0 info, 1 unknown — exit 0
```

Now the product you sell *is* Redis, hosted. Add `you_offer_as_managed_service: true` and the same
command exits with 1 (first finding shown):

```text
CRITICAL  RSALv2  redis
    RSALv2 does not allow making the software's functionality available to third parties as a
    service.
    redis 7.4.1: RSALv2 OR SSPL-1.0 (https://github.com/redis/redis/blob/7.4.0/LICENSE.txt)
    Fix: Purchase a Redis commercial license, use a BSD-licensed fork (e.g. Valkey), or stay on
    Redis 7.2, which is still BSD-3-Clause.
```

The image itself carries no licence information for `redis`. Obligo knows it from the licence file in
Redis's git tags, as it does for 16 other products that changed licence. With `redis:7.2.5-alpine` the
same scan has nothing critical.

## Install

```bash
pipx install obligo
obligo init                                   # writes a commented context.yaml
obligo scan codebase . --context context.yaml
```

Python 3.10 or newer, on Linux, macOS and Windows. Image scans also need
[syft](https://github.com/anchore/syft).

## Use

```bash
obligo scan codebase . -c context.yaml                          # lockfiles; runs no package manager
obligo scan docker redis:7.4.1 -c context.yaml                  # an image, through syft
obligo scan sbom bom.json -c context.yaml                       # CycloneDX or SPDX from another tool
obligo scan codebase . -c context.yaml -f sarif -o obligo.sarif # GitHub code scanning
```

Reads npm, pnpm, Yarn, pip, Poetry, uv, PDM, Pipenv, Go, Cargo, Bundler, Composer, NuGet, Maven and
Gradle projects. Prints to the terminal or writes HTML, JSON, CycloneDX 1.5 and SARIF 2.1.0. Exit
code 1 means a finding at or above `--fail-on` (default `critical`); `--strict` also fails an
incomplete scan. Accepted risks go into `.obligo.yaml` as waivers with a reason and an expiry date.

[docs/REFERENCE.md](https://github.com/aman99dex/Obligo/blob/main/docs/REFERENCE.md) has every command, context field, file format and the rule syntax.

## How good is it

Measured on 201 packages from eight ecosystems whose licences were assigned by reading the licence
files: 120 drawn at random, 81 chosen because they are awkward. Each tool gets the same lockfiles.

| | right, random | right, awkward | wrong answers | no answer |
|---|---|---|---|---|
| Obligo 0.6 | **98.3%** | **86.4%** | 7 | 6 |
| syft 1.58, registry lookups on | 66.7% | 56.8% | 6 | 69 |
| Trivy 0.77, without the 26 Maven packages | 30.5% | 28.6% | 0 | 123 |

This setup favours Obligo: syft and Trivy are built for installed trees and images, and on a bare
lockfile they support fewer ecosystems. Where syft does look licences up (npm, PyPI, Go, Maven,
Composer) it gets 126 of 140 right and Obligo 132. When Trivy names a licence, it is right.

On 41 hand-labelled questions of the form "is this licence allowed in this deployment?", Obligo
matches 40 labels and reports the last one as unknown. The labels cite the licence texts, but have
the same author as the rules, so take that as a consistency check. Trivy's fixed severity per licence, the usual
alternative, matches 19.

A first scan of n8n (2,552 packages) takes about 14 s, a repeated one 1 s.
[Method, all results and every miss](https://github.com/aman99dex/Obligo/blob/main/benchmark/README.md); one command reproduces them.

## Before you trust a clean scan

- **This is not legal advice.** Obligo applies one published reading of each licence to the facts you give it.
- It reports what packages declare. It does not read the source of your dependencies.
- It assumes a runtime library is part of your program. If you only execute it, waive the finding.
- What it could not determine is reported as `unknown` or as a warning, never as clean.

The full list is in [docs/LIMITATIONS.md](https://github.com/aman99dex/Obligo/blob/main/docs/LIMITATIONS.md), and `obligo limitations` prints it.

## Read more

[Design](https://github.com/aman99dex/Obligo/blob/main/docs/DESIGN.md) and [decisions](https://github.com/aman99dex/Obligo/tree/main/docs/adr) · [What broke, and why](https://github.com/aman99dex/Obligo/blob/main/docs/WHAT_BROKE.md) ·
[The project explained from zero](https://github.com/aman99dex/Obligo/blob/main/LEARN.md) · [Changelog](https://github.com/aman99dex/Obligo/blob/main/CHANGELOG.md) · [Roadmap](https://github.com/aman99dex/Obligo/blob/main/ROADMAP.md) ·
[Contributing](https://github.com/aman99dex/Obligo/blob/main/CONTRIBUTING.md)

MIT licensed.
