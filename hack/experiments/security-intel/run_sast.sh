#!/usr/bin/env bash
# E10 source security analysis. Read-only: no tool is allowed to fix code.
#   Bandit  -> Python experiment scripts (hack/experiments)
#   Semgrep -> JavaScript/TypeScript (ui/src, ui/e2e, ui/packages, runtime fixture)
#   gosec   -> Go backend
# Needs: bandit, semgrep, gosec, python3. Output: $OUT/sast/.
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../../.." && pwd)"
OUT="${OUT:?set OUT}"
d="$OUT/sast"; mkdir -p "$d"
: > "$d/steps.txt"

bandit -r "$repo/hack/experiments" -f json -o "$d/bandit.json" -q; echo "bandit=exit_$?" >> "$d/steps.txt"
# Registry rulesets are fetched at run time; their content is recorded by version only.
( cd "$repo" && semgrep scan --metrics=off --json --output "$d/semgrep.json" \
    --config p/javascript --config p/typescript \
    ui/src ui/e2e ui/packages hack/experiments/security-intel/runtime/app ); echo "semgrep=exit_$?" >> "$d/steps.txt"
( cd "$repo/backend" && gosec -fmt json -out "$d/gosec.json" -no-fail -quiet ./... ); echo "gosec=exit_$?" >> "$d/steps.txt"

python3 -I "$here/analyze_sast.py" "$d" "$repo"
cat "$d/steps.txt"
