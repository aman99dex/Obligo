# Benchmark

```bash
pip install -e .
python benchmark/run.py --details     # accuracy; syft and Trivy run in Docker
bash benchmark/speed.sh               # time on real repositories
python benchmark/images.py            # real images; needs syft and `pip install -e ".[dev]"`
```

The numbers below are from [a GitHub-hosted runner](https://github.com/aman99dex/Obligo/actions/runs/51442370188)
on 2026-12-23 (UTC). Registries change, so a rerun can differ by a package or two.

## 1. Which licence does this package have?

`packages.yaml` has 201 packages. 120 were drawn with a fixed seed from the lockfiles of 15 open
source repositories. 81 were chosen because their licence is awkward: dual licences, licences that
changed between versions, commercial terms, missing or contradicting metadata. Labels were assigned
by reading the licence file inside the published package or, where it has none, in the upstream
repository. Each label has its source URL. No tool's output was used. `sample.py` lists the repositories
and commits and repeats the draw of the 120.

`fixtures/` has one project per ecosystem with exactly these packages. Every tool starts
without cached answers. syft runs with all its "search remote licences" options on.

The answer is right if its set of SPDX ids equals the label's. AND/OR is not compared, because syft
reports a flat list. Suffixes such as `-only` and exceptions are ignored. For packages under
commercial terms, any "non-standard" answer is right. All answers pass through the same normalizer.
Reporting the licence of bundled third-party files as well counts as wrong, for every tool.

| tool | set | n | correct | wrong | silent | precision | recall |
|---|---|---|---|---|---|---|---|
| Obligo | random | 120 | 118 | 1 | 1 | 99.2% | 98.3% |
| Obligo | hard | 81 | 70 | 6 | 5 | 92.1% | 86.4% |
| syft | random | 120 | 80 | 1 | 39 | 98.8% | 66.7% |
| syft | hard | 81 | 46 | 5 | 30 | 90.2% | 56.8% |
| Trivy | random | 105 | 32 | 0 | 73 | 100.0% | 30.5% |
| Trivy | hard | 70 | 20 | 0 | 50 | 100.0% | 28.6% |

Correct answers by ecosystem:

| tool | npm | pip | go | cargo | maven | bundler | composer | nuget | time |
|---|---|---|---|---|---|---|---|---|---|
| Obligo | 37/39 | 32/36 | 22/23 | 20/22 | 25/26 | 17/18 | 16/16 | 19/21 | 5 s |
| syft | 36/39 | 30/36 | 19/23 | 0/22 | 25/26 | 0/18 | 16/16 | 0/21 | 21 s |
| Trivy | 36/39 | 0/36 | 0/23 | 0/22 | not measured | 0/18 | 16/16 | 0/21 | 6 s |

Read this before quoting it:

- syft and Trivy take most licences from installed packages. On a bare lockfile they have no source for
  the ecosystems with zeros. In an installed tree or an image they would do better, and Obligo
  does not compete there: for images it uses syft.
- Trivy's Maven run failed because Maven Central answered its requests with HTTP 429, on two different
  networks. Those 26 packages are left out of its rows.
- With 120 packages, 98.3% has a 95% confidence interval of about 94% to 99.5%.
- The benchmark was used to improve Obligo. In the
  [first run](https://github.com/aman99dex/Obligo/actions/runs/51427581466) it scored 97.5% and 82.7%.
  The misses led to reading licence files inside npm and NuGet packages. No rule or alias was added for
  a single package, but these are no longer unseen data.

**A second check on packages it had not seen.** After the improvements above were finished, a separate review pass drew
49 other packages from the lockfiles of axios, excalidraw, vue, poetry, pydantic, ripgrep, bat, traefik,
discourse, monica, gson, shiro, zulip and Bravo and read their licence files. 47 could be scored and
45 were right (95.7%). Most are plain MIT or Apache packages, so this says little about hard cases. It was
part of the work on this project, not an external audit. The later fixes changed none of the 45 answers rerun; the 4 Composer packages were not rerun.

Where Obligo is wrong: PyPI classifiers that name a family but no version (psycopg2, packaging,
text-unidecode, docutils), a POM saying "LGPL" without a version (jasperreports), an incomplete gemspec
(rdoc), and a Go module with a bundled BSD package (aws-sdk-go). Where it has no answer: three packages
whose licence file mixes several licences (n8n-workflow, @fullcalendar/premium-common, MediatR 13), one
with no licence information at all (Ignore), and two crates deps.dev calls "non-standard" (ring,
slint).

## 2. Is this use allowed?

`verdicts.yaml` has 41 cases: a package and version, a deployment, and whether the licence allows it,
with a link to the clause or the licensor's FAQ. 16 are not allowed. A tool "blocks" with a critical
finding, or for Trivy with severity HIGH or CRITICAL. Trivy is given the correct licence in each
case, since it is only asked to judge. For a choice of licences its mildest rating counts.

| tool | cases | right | missed violations | false alarms | precision | recall |
|---|---|---|---|---|---|---|
| Obligo | 41 | 40 | 1 | 0 | 100.0% | 93.8% |
| Trivy | 41 | 19 | 10 | 12 | 33.3% | 37.5% |

- The miss is an npm package without any licence statement. That is reported as unknown, not as critical.
- **The labels and the rules have the same author.** This shows that the rules do what the cited texts
  say, and it catches regressions. It is not an independent audit.
- One label was changed after the first run (Elasticsearch 7.10.2). The licence file it cites had been
  misread. The case is marked in the data.
- Trivy does not claim to answer this question. The row shows what a fixed severity per licence can do.

## 3. Speed

| repository | packages | first run | cached |
|---|---|---|---|
| n8n-io/n8n n8n@1.70.0 | 2552 | 17.5 s | 1.3 s |
| mastodon/mastodon v4.3.1 | 2166 | 11.3 s | 0.9 s |
| prometheus/prometheus v3.0.0 | 1964 | 7.6 s | 0.7 s |
| babel/babel v7.26.0 | 1467 | 10.9 s | 2.6 s |
| astral-sh/ruff 0.8.0 | 959 | 4.1 s | 0.8 s |
| jellyfin/jellyfin v10.10.3 | 83 | 1.3 s | 0.6 s |
| pallets/flask 3.1.0 | 81 | 0.9 s | 0.5 s |
| apache/kafka 3.9.0 | 16 | 1.8 s | 0.8 s |

Kafka's 16 are not its dependencies: its Gradle build has no lockfile, so Obligo sees little of it and
prints a warning.

## 4. Package lists against the real tools

Checked by hand on 2026-12-24, in containers, not part of the scripts:

| project | reference | same |
|---|---|---|
| spring-petclinic | `mvn dependency:list` | 158 of 158 artifacts, versions and test scope |
| Jellyfin.Server | `dotnet list package --include-transitive` | 99 of 99, from the lock file and from `project.assets.json` |
| koel | `composer licenses` | 229 of 229 packages and licences |


## 5. Images

Ten official images, scanned for a product that competes with the vendor by reselling the software as a
service. The `licence` and `resale` labels come from the vendors' licence files.

| image | licence | syft says | Obligo says | resale allowed | Obligo agrees |
|---|---|---|---|---|---|
| redis:7.2.5-alpine | BSD-3-Clause | nothing | right | yes | yes |
| redis:7.4.1-alpine | RSALv2 OR SSPL-1.0 | nothing | right | no | yes |
| redis:8.0.0-alpine | RSALv2 OR SSPL-1.0 OR AGPL-3.0 | nothing | right | yes | yes |
| hashicorp/terraform:1.5.7 | MPL-2.0 | nothing | right | yes | yes |
| hashicorp/terraform:1.6.6 | BUSL-1.1 | nothing | right | no | yes |
| hashicorp/vault:1.13.12 | MPL-2.0 | nothing | right | yes | yes |
| hashicorp/vault:1.13.13 | BUSL-1.1 | nothing | right | no | yes |
| mongo:7.0.14 | SSPL-1.0 | a file hash | right | no | yes |
| grafana/grafana:10.4.0 | AGPL-3.0 | nothing | right | yes | yes |
| postgres:16-alpine | PostgreSQL | nothing | nothing | yes | yes, but only because unknown does not block |

Nine of these are in Obligo's hand-picked version history, so this shows that the history works on real
images. PostgreSQL is not in it, and is what to expect for any other compiled program: `unknown`. Every
CycloneDX and SARIF file written here is validated against the official schema.
