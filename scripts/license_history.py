#!/usr/bin/env python3
"""
Regenerates obligo/license_db/license_history.yaml from primary sources.

For every stable release tag of each product below, fetch the licence file AT
THAT TAG from GitHub, classify its text, and run-length encode the result over
the sorted versions. Nothing in the output is typed in by hand: relicensing
dates remembered by people are wrong often enough (HashiCorp backported BSL to
Vault 1.13.13 while the later-numbered 1.14.8 stayed MPL) that only the file
shipped in the tag is worth trusting.

Pre-releases are recorded one by one where the release before and the release
after them have different licences (terraform 1.6.0-alpha20230719 is MPL, 1.6.0
is BUSL): their number alone does not say which side they are on. So are those
whose own licence file gives a change date, which need not be their release's.

    python scripts/license_history.py            # needs `gh auth login`

Always reads refs/tags/<tag>, never the bare name: mongodb/mongo has a BRANCH
called r3.6.8 with a different licence from the TAG r3.6.8.
"""

import json
import re
import subprocess
import sys
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import date
from pathlib import Path

from obligo.license_db.history import parse_version

OUT = Path(__file__).parent.parent / "obligo" / "license_db" / "license_history.yaml"

# (product, repo, tag regex with one version group, licence files in order of
#  preference, package names, ecosystems)
PRODUCTS = [
    ("Redis", "redis/redis", r"^(\d+\.\d+\.\d+)$", ["LICENSE.txt", "COPYING"],
     ["redis", "redis-server", "redis-tools"], ["os", "docker"]),
    ("Elasticsearch", "elastic/elasticsearch", r"^v([6-9]\.\d+\.\d+)$", ["LICENSE.txt"],
     ["elasticsearch"], ["os", "docker"]),
    ("Kibana", "elastic/kibana", r"^v([6-9]\.\d+\.\d+)$", ["LICENSE.txt"],
     ["kibana"], ["os", "docker"]),
    ("MongoDB", "mongodb/mongo", r"^r([3-9]\.\d+\.\d+)$",
     ["LICENSE-Community.txt", "GNU-AGPL-3.0.txt"],
     ["mongodb", "mongo", "mongodb-org", "mongodb-org-server", "mongodb-org-mongos",
      "mongodb-org-shell"], ["os", "docker"]),
    ("Grafana", "grafana/grafana", r"^v([6-9]\.\d+\.\d+|1\d\.\d+\.\d+)$", ["LICENSE"],
     ["grafana", "github.com/grafana/grafana"], ["os", "docker", "go"]),
    *(
        (name.capitalize(), f"hashicorp/{name}", r"^v(\d+\.\d+\.\d+)$", ["LICENSE"],
         [name, f"github.com/hashicorp/{name}"], ["os", "docker", "go"])
        for name in ("terraform", "vault", "consul", "nomad", "packer", "vagrant",
                     "boundary", "waypoint")
    ),
    ("CockroachDB", "cockroachdb/cockroach", r"^v(\d+\.\d+\.\d+)$", ["LICENSE", "licenses/BSL.txt"],
     ["cockroach", "cockroachdb", "github.com/cockroachdb/cockroach"], ["os", "docker", "go"]),
    ("Sentry", "getsentry/sentry", r"^(\d+\.\d+\.\d+)$", ["LICENSE.md", "LICENSE"],
     ["sentry"], ["pip"]),
    ("MaxScale", "MariaDB-corporation/MaxScale", r"^maxscale-(\d+\.\d+\.\d+)$",
     ["LICENSE.TXT", "COPYRIGHT"], ["maxscale"], ["os", "docker"]),
    ("n8n", "n8n-io/n8n", r"^n8n@(\d+\.\d+\.\d+)$", ["LICENSE.md", "LICENSE"],
     ["n8n"], ["npm", "docker", "os"]),
]  # fmt: skip

# Tags whose version was never published as a download, so their licence file
# (it dropped the x-pack notice) describes something nobody can run:
# https://artifacts.elastic.co/downloads/kibana/kibana-7.3.3-linux-x86_64.tar.gz is a 404.
UNRELEASED = {("Kibana", f"7.3.{patch}") for patch in (3, 4, 5, 6)}


def _classify(text: str) -> str | None:
    """Licence expression for one licence file, most specific test first."""
    t = re.sub(r"\s+", " ", text)
    has = lambda pattern: re.search(pattern, t, re.I)  # noqa: E731
    if has(r"RSALv2\)?\s*;?\s*or \(b\).*AGPL"):
        return "RSALv2 OR SSPL-1.0 OR AGPL-3.0"
    if has("Redis Source Available License v2"):
        return "RSALv2 OR SSPL-1.0"
    if has("triple license under"):
        return "Elastic-2.0 OR SSPL-1.0 OR AGPL-3.0"
    if has("dual license under the Server Side Public License"):
        return "Elastic-2.0 OR SSPL-1.0"
    if has("x-pack"):
        # Source is Apache-2.0 outside x-pack, but the DEFAULT binaries and
        # images bundle x-pack under the Elastic License; only "-oss"
        # artifacts are plain Apache-2.0.
        return "Apache-2.0 AND Elastic-1.0"
    if has("CockroachDB Software License Agreement|^CockroachDB Software License"):
        return "CockroachDB-Software-License"
    if has(
        r"Licensed Work:|variously licensed under the Business Source|governed by the Business Source"
    ):
        return "BUSL-1.1"
    if fsl := has(r"Functional Source License, Version (1\.\d), Apache 2\.0"):
        return f"FSL-{fsl[1]}-ALv2"
    if has("Server Side Public License"):
        return "SSPL-1.0"
    if has("Commons Clause"):
        return "Apache-2.0 AND Commons-Clause"
    if has("Sustainable Use License"):
        return "SUL-1.0"
    # Before AGPL: MPL-2.0 names the AGPL in its "Secondary License" clause.
    if has("Mozilla Public License"):
        return "MPL-2.0"
    if has("GNU AFFERO GENERAL PUBLIC LICENSE|it under the terms of the GNU Affero"):
        return "AGPL-3.0"
    if has("variously licensed under the Apache"):
        return "Apache-2.0"
    if has(r"Apache License,? Version 2\.0"):
        return "Apache-2.0"
    if has("GNU GENERAL PUBLIC LICENSE (as published by the Free Software Foundation, )?Version 2"):
        return "GPL-2.0"
    if has("Permission is hereby granted, free of charge"):
        return "MIT"
    if has("Redistribution and use in source and binary forms"):
        return "BSD-3-Clause" if has("Neither the name|names? of") else "BSD-2-Clause"
    return None


def _change_license(text: str) -> str | None:
    m = re.search(r"Change License:\s*(.+)", text)
    if not m:
        return None
    for needle, spdx in (
        ("MPL", "MPL-2.0"),
        ("Mozilla", "MPL-2.0"),
        ("Apache", "Apache-2.0"),
        ("General Public License", "GPL-2.0"),
    ):
        if needle in m.group(1):
            return spdx
    return None


def _raw(repo: str, tag: str, path: str) -> str | None:
    url = f"https://raw.githubusercontent.com/{repo}/refs/tags/{tag}/{path}"
    for attempt in range(3):
        try:
            with urllib.request.urlopen(url, timeout=30) as response:
                text = response.read().decode("utf-8", errors="replace")
            break
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return None
            if attempt == 2:
                raise
        except (urllib.error.URLError, TimeoutError):
            if attempt == 2:
                raise
    if re.fullmatch(r"[\w./-]+", text.strip()):  # git symlink: file holds a path
        return _raw(repo, tag, text.strip())
    return text


def _tags(repo: str) -> dict[str, date]:
    """tag -> publication date (GitHub release date, else tag/commit date)."""
    owner, name = repo.split("/")
    dates: dict[str, date] = {}
    for kind, args, node in (
        (
            "refs",
            'refPrefix:"refs/tags/",first:100',
            "name target{... on Tag{tagger{date} target{... on Commit{committedDate}}} ... on Commit{committedDate}}",
        ),
        ("releases", "first:100", "tagName publishedAt"),
    ):
        cursor = ""
        while True:
            after = f',after:"{cursor}"' if cursor else ""
            query = (
                f'{{repository(owner:"{owner}",name:"{name}"){{{kind}({args}{after})'
                f"{{pageInfo{{hasNextPage endCursor}} nodes{{{node}}}}}}}}}"
            )
            out = subprocess.run(
                ["gh", "api", "graphql", "-f", f"query={query}"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                check=True,
            )
            page = json.loads(out.stdout)["data"]["repository"][kind]
            for n in page["nodes"]:
                if kind == "releases":
                    stamp, tag = n["publishedAt"], n["tagName"]
                else:
                    target, tag = n["target"], n["name"]
                    stamp = (
                        (target.get("tagger") or {}).get("date")
                        or target.get("committedDate")
                        or (target.get("target") or {}).get("committedDate")
                    )
                if stamp:
                    dates[tag] = date.fromisoformat(stamp[:10])
            if not page["pageInfo"]["hasNextPage"]:
                break
            cursor = page["pageInfo"]["endCursor"]
    return dates


def _anniversary(day: date, years: int) -> str:
    if (day.month, day.day) == (2, 29):
        day = day.replace(month=3, day=1)
    return day.replace(year=day.year + years).isoformat()


_PRE_RE = r"(\d+\.\d+(?:\.\d+)?)([-.]?(?:alpha|beta|rc|m\d|preview|dev|pre|snapshot)[\w.-]*)$"


def _prereleases(
    repo: str, tag_re: str, dates: dict[str, date], files: list[str], runs: list[dict]
):
    """The facts of each pre-release between two licences or with a change date."""
    prefix = tag_re.split("(", 1)[0]
    ends = [(parse_version(run["from"]) or (0,) * 4, run["key"]["license"]) for run in runs]
    wanted = []
    for tag in sorted(dates):
        m = re.match(prefix + _PRE_RE, tag, re.I)
        if not m or m[2].endswith("-int"):  # Redis's internal test builds
            continue
        base = parse_version(m[1]) or (0,) * 4
        before = [lic for low, lic in ends if low < base]
        upto = [lic for low, lic in ends if low <= base]
        between = bool(before) and before[-1] != upto[-1]
        if between or upto and upto[-1].startswith(("BUSL", "FSL")):
            wanted.append((base, m[1] + m[2], tag, between))
    wanted.sort()
    with ThreadPoolExecutor(24) as pool:
        facts = list(pool.map(lambda w: _inspect(repo, w[2], dates[w[2]], files), wanted))
    return [
        {
            "version": version,
            **{k: v for k, v in fact.items() if k != "source"},
            "source": fact["source"],
        }
        for (_, version, _tag, between), fact in zip(wanted, facts, strict=True)
        if fact and (between or "change_date" in fact)
    ]


def _inspect(repo: str, tag: str, published: date | None, files: list[str]) -> dict | None:
    result = None
    for path in files:
        text = _raw(repo, tag, path)
        if text is None:
            continue
        license_id = _classify(text)
        if license_id is None:
            print(f"  ?? {repo}@{tag}:{path} not classified: {text[:80]!r}", file=sys.stderr)
            continue
        if result is None:
            result = {
                "license": license_id,
                "source": f"https://github.com/{repo}/blob/{tag}/{path}",
            }
        if license_id.startswith("FSL-"):
            # "effective on the second anniversary of the date we make the
            # Software available"
            if published and re.search(r"second anniversary\s+of\s+the\s+date\s+we\s+make", text):
                result["change_date"] = _anniversary(published, 2)
                result["change_license"] = "Apache-2.0"
            break
        if license_id != "BUSL-1.1" or result["license"] != "BUSL-1.1":
            break
        explicit = re.search(r"Change Date:\s*(\d{4}-\d{2}-\d{2})", text)
        change_license = _change_license(text)
        if explicit:
            result["change_date"] = explicit.group(1)
        elif re.search(r"Change Date:\s*Four years from the date", text) and published:
            result["change_date"] = _anniversary(published, 4)
        if change_license:
            result["change_license"] = change_license
            result["source"] = f"https://github.com/{repo}/blob/{tag}/{path}"
            break
    return result


def main() -> int:
    lines = [
        "# GENERATED by scripts/license_history.py - do not edit by hand.",
        "# Licence of each release, read from the licence file in that release's git tag.",
        "# `from`/`through` are the first and last release checked in a run of identical",
        "# results; `source` is the licence file at `from`. `change_date` on a BUSL-1.1",
        "# or FSL entry is the date it converts to `change_license`: the explicit date in",
        "# the file, or publication date + 4 years (HashiCorp) or + 2 years (FSL) where",
        "# the file says so. `prereleases` lists those between two different licences,",
        "# and those with a change date of their own.",
        f"generated: {date.today().isoformat()}",
        "products:",
    ]
    for product, repo, tag_re, files, names, ecosystems in PRODUCTS:
        dates = _tags(repo)
        versions = []
        for tag in dates:
            m = re.match(tag_re, tag)
            if m and (product, m.group(1)) not in UNRELEASED:
                versions.append((tuple(int(p) for p in m.group(1).split(".")), m.group(1), tag))
        versions.sort()
        with ThreadPoolExecutor(24) as pool:
            jobs = [pool.submit(_inspect, repo, v[2], dates[v[2]], files) for v in versions]
            facts = [job.result() for job in jobs]
        runs: list[dict] = []
        checked = 0
        for (_, version, _tag), fact in zip(versions, facts, strict=True):
            if fact is None:
                continue
            checked += 1
            key = {k: v for k, v in fact.items() if k != "source"}
            if runs and runs[-1]["key"] == key:
                runs[-1]["through"] = version
            else:
                runs.append(
                    {"key": key, "from": version, "through": version, "source": fact["source"]}
                )
        print(f"{product}: {checked}/{len(versions)} tags classified, {len(runs)} runs")
        lines += [
            f"  - product: {product}",
            f"    names: {json.dumps(names)}",
            f"    ecosystems: {json.dumps(ecosystems)}",
            f"    tags_checked: {checked}",
            "    releases:",
        ]
        for run in runs:
            fields = {
                "from": run["from"],
                "through": run["through"],
                **run["key"],
                "source": run["source"],
            }
            lines.append(
                "      - {" + ", ".join(f"{k}: {json.dumps(v)}" for k, v in fields.items()) + "}"
            )
        if early := _prereleases(repo, tag_re, dates, files, runs):
            lines.append("    prereleases:")
            lines += [
                "      - {" + ", ".join(f"{k}: {json.dumps(v)}" for k, v in fields.items()) + "}"
                for fields in early
            ]
    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
