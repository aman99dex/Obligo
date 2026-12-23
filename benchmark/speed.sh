#!/usr/bin/env bash
# Scan time on real repositories: first run (nothing cached), then again.
# Clones into a temporary directory; nothing from the repositories is executed.
set -euo pipefail
work=$(mktemp -d)
export HOME="$work/home" && mkdir "$HOME"
cat > "$work/context.yaml" <<'YAML'
deployment_model: distributed
customers_pay: true
company: {employee_count: 50, total_funding_usd: 5000000}
YAML

printf '| repository | packages | first run | cached | critical | warning | unknown |\n|---|---|---|---|---|---|---|\n'
while read -r repo tag; do
  dir="$work/${repo##*/}"
  git -c advice.detachedHead=false clone -q --depth 1 --branch "$tag" "https://github.com/$repo" "$dir"
  times=()
  rm -rf "$HOME/.obligo"
  for _ in 1 2; do
    start=$(date +%s.%N)
    obligo scan codebase "$dir" -c "$work/context.yaml" -f json -o "$work/out.json" --fail-on never > /dev/null
    times+=("$(date +%s.%N | awk -v s="$start" '{printf "%.1f s", $1 - s}')")
  done
  obligo scan codebase "$dir" -c "$work/context.yaml" -f cyclonedx -o "$work/bom.json" --fail-on never > /dev/null
  python - "$work" "$repo $tag" "${times[@]}" <<'PY'
import json, sys
work, name, first, cached = sys.argv[1:]
findings = json.load(open(f"{work}/out.json"))["findings"]
count = len(json.load(open(f"{work}/bom.json"))["components"])
hit = lambda s: len({p for f in findings if f["severity"] == s for p in f["affected_packages"]})
print(f"| {name} | {count} | {first} | {cached} | {hit('critical')} | {hit('warning')} | {hit('unknown')} |")
PY
done <<'REPOS'
n8n-io/n8n n8n@1.70.0
babel/babel v7.26.0
mastodon/mastodon v4.3.1
prometheus/prometheus v3.0.0
astral-sh/ruff 0.8.0
apache/kafka 3.9.0
jellyfin/jellyfin v10.10.3
pallets/flask 3.1.0
REPOS
