#!/usr/bin/env bash
# Fetches the GitHub dependency-graph SBOM of every repo in repos.txt into
# "$EXP_DIR/corpus-github". GITHUB_TOKEN is optional (raises the rate limit).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
out="${EXP_DIR:?set EXP_DIR}/corpus-github"
mkdir -p "$out"
auth=()
[ -n "${GITHUB_TOKEN:-}" ] && auth=(-H "Authorization: Bearer ${GITHUB_TOKEN}")
grep -v '^\s*#' "$here/repos.txt" | grep -v '^\s*$' | while read -r repo; do
  f="$out/${repo//\//_}.github-sbom.json"
  code=$(curl -sS -w '%{http_code}' -o "$f.tmp" "${auth[@]}" \
    -H 'Accept: application/vnd.github+json' -H 'User-Agent: generic-research-client' \
    "https://api.github.com/repos/${repo}/dependency-graph/sbom")
  if [ "$code" = 200 ]; then
    python3 -I -c 'import json,sys; json.dump(json.load(open(sys.argv[1]))["sbom"], open(sys.argv[2],"w"))' "$f.tmp" "$f"
    echo "$repo: $(python3 -I -c 'import json,sys; print(len(json.load(open(sys.argv[1]))["packages"]))' "$f") packages"
  else
    echo "$repo: HTTP $code (skipped)"
  fi
  rm -f "$f.tmp"
done
