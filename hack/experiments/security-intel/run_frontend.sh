#!/usr/bin/env bash
# E9 BOMHort frontend dependency analysis on the committed ui/package-lock.json.
# Dependency versions are never changed: npm ci installs exactly the lockfile,
# with --ignore-scripts so no downloaded package code runs. The lockfile is
# checked to be byte-identical afterwards.
# Needs: node/npm, trivy, python3. Output: $OUT/frontend/.
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../../.." && pwd)"
OUT="${OUT:?set OUT}"
d="$OUT/frontend"; mkdir -p "$d/sbom"
ui="$repo/ui"
status() { echo "$1=$2" >> "$d/steps.txt"; }
: > "$d/steps.txt"
status started_at "$(date -u +%FT%TZ)"

before=$(sha256sum "$ui/package-lock.json" | cut -d' ' -f1)
( cd "$ui" && npm ci --ignore-scripts --no-audit --no-fund > "$d/npm-ci.log" 2>&1 ) && status npm_ci ok || status npm_ci failed
# npm audit / outdated exit non-zero when they find something; that is a result, not a failure.
( cd "$ui" && npm audit --json > "$d/npm-audit.json" 2>"$d/npm-audit.err" ); status npm_audit "exit_$?"
( cd "$ui" && npm outdated --json --long > "$d/npm-outdated.json" 2>"$d/npm-outdated.err" ); status npm_outdated "exit_$?"
# Same command with --all: does npm outdated cover transitive dependencies when asked?
( cd "$ui" && npm outdated --all --json --long > "$d/npm-outdated-all.json" 2>"$d/npm-outdated-all.err" ); status npm_outdated_all "exit_$?"
# Cryptographic check by the npm CLI: registry signatures and provenance attestations of installed packages.
( cd "$ui" && npm audit signatures > "$d/npm-audit-signatures.txt" 2>&1 ); status npm_audit_signatures "exit_$?"
( cd "$ui" && npm sbom --sbom-format cyclonedx --package-lock-only > "$d/sbom/bomhort-ui.cdx.json" 2>"$d/npm-sbom.err" ) && status npm_sbom_cdx ok || status npm_sbom_cdx failed
( cd "$ui" && npm sbom --sbom-format spdx --package-lock-only > "$d/sbom-spdx.json" 2>>"$d/npm-sbom.err" ) && status npm_sbom_spdx ok || status npm_sbom_spdx failed
trivy fs --quiet --scanners vuln,license --format json --output "$d/trivy-fs.json" "$ui/package-lock.json" 2>"$d/trivy-fs.err" && status trivy_fs ok || status trivy_fs failed
after=$(sha256sum "$ui/package-lock.json" | cut -d' ' -f1)
[ "$before" = "$after" ] && status lockfile_unchanged yes || status lockfile_unchanged NO
echo "$before" > "$d/lockfile.sha256"

# Existing evaluators (E2 distance, E4 publication/provenance, E6 native status,
# E7 hash/provenance) on the same SBOM, unchanged, with their own cache.
export EXP_DIR="$d/pilot"; mkdir -p "$EXP_DIR/results"
mkdir -p "$EXP_DIR/corpus-ui" && cp "$d/sbom/bomhort-ui.cdx.json" "$EXP_DIR/corpus-ui/" 2>/dev/null
python3 -I "$repo/hack/experiments/dependency-intel/pilot.py" --corpus=corpus-ui --hash-corpus=corpus-ui \
  > "$EXP_DIR/results/run.log" 2>&1 && status pilot ok || status pilot failed

python3 -I "$here/compare_frontend.py" "$d"
# Registry-metadata validation of the distance results and independent tarball hashing.
python3 -I "$here/validate_versions.py" "$d" "$repo" --hash > "$d/registry_validation.log" 2>&1 \
  && status registry_validation ok || status registry_validation failed
# Minimal reproduction of the stale-metadata control (no network: cache hit only).
EXP_PILOT="$repo/hack/experiments/dependency-intel/pilot.py" python3 -I "$here/test_stale_cache.py" -v > "$d/test_stale_cache.log" 2>&1 \
  && status test_stale_cache ok || status test_stale_cache failed
trivy version --format json > "$d/trivy-version.json" 2>/dev/null || true
status finished_at "$(date -u +%FT%TZ)"
cat "$d/steps.txt"
