# 06 Reproduction guide

Every command below is copied from the scripts or workflows at the stated
commit. Results depend on the day's registry and advisory data.

## Phase 1: E1–E6 and offline regression (`exp01`, commit `6bce529`)

Requirements: `bash`, `curl`, Python 3 (standard library only). Optional
`GITHUB_TOKEN` raises the dependency-graph rate limit.

```bash
git checkout exp01
export EXP_DIR=/tmp/exp
bash hack/experiments/dependency-intel/fetch_corpus.sh
python3 -I hack/experiments/dependency-intel/pilot.py --corpus=corpus-github
python3 -I hack/experiments/dependency-intel/report.py live_corpus-github
```

Skip E6 (registry cross-check, the slowest part): add `--skip-crosscheck`.
Limit E6 per ecosystem: `E6_CAP=N` (uncommitted pilot version).

Offline regression, from the workflow's `airgap` job:

```bash
export EXP_DIR=/tmp/exp-airgap
mkdir -p "$EXP_DIR/corpus" "$EXP_DIR/results"
git ls-files '*.cdx.json' '*.spdx.json' '*.spdx3.json' | while read -r f; do
  cp "$f" "$EXP_DIR/corpus/$(echo "$f" | tr '/' '_')"
done
python3 -I hack/experiments/dependency-intel/pilot.py --corpus=corpus --offline-sim --skip-crosscheck
```

CI: push to `exp01` (path filter `hack/experiments/dependency-intel/**`) or
dispatch `exp-dependency-intel` manually.

## E7 five-repository corpus (committed on `exp01` in `aebfd60`; run by `exp-dependency-intel.yml`)

```bash
bash hack/experiments/dependency-intel/fetch_hash_corpus.sh   # needs npm >= 9.5
python3 -I hack/experiments/dependency-intel/pilot.py --corpus=corpus-github
```

## Phase 2: E8–E13 (`exp02-security-intel`, commit `592e52a`)

Requirements: Docker with Compose, Node 22 + npm, Go (version from
`backend/go.mod`), Python 3. **Run E11/E12 only on a throwaway host**: it
uses the default compose project, ports 8080/8090/8123/9000, writes `.env`
and runs `docker compose down -v`.

```bash
git checkout exp02-security-intel
export OUT=$PWD/out
bash hack/experiments/security-intel/install_tools.sh trivy syft semgrep bandit gosec
bash hack/experiments/security-intel/run_runtime.sh     # E8, needs docker
bash hack/experiments/security-intel/run_frontend.sh    # E9 (+ E2/E4/E6/E7 on the UI lockfile)
bash hack/experiments/security-intel/run_sast.sh        # E10, needs go
bash hack/experiments/security-intel/run_stack.sh       # E11 + E12, throwaway host only
python3 -I hack/experiments/security-intel/controls.py  # E13
python3 -I hack/experiments/security-intel/report.py "$OUT"
```

From `592e52a`, `run_runtime.sh` also runs `sbom_inventory.py` and
`runtime_identity.py`, and `run_frontend.sh` runs `validate_versions.py --hash`
(downloads tarballs and hashes the bytes; never extracts them) and the
stale-metadata reproduction:

```bash
EXP_PILOT=hack/experiments/dependency-intel/pilot.py python3 -I hack/experiments/security-intel/test_stale_cache.py -v
```

CI: push to `exp02-security-intel` or dispatch `exp-security-intel`.

## Safety properties of the scripts
- `npm ci --ignore-scripts`; lockfile hash checked before and after.
- Runtime containers execute only `node --version` / `cat /etc/os-release`
  with `--network none`.
- Package code never runs. From `592e52a`, `validate_versions.py --hash` downloads
  tarballs and hashes their bytes only (never extracted, installed or executed);
  the pilot's E7 uses registry metadata.
- Scanner binaries are SHA-256 verified; Docker images by digest.
- ZAP baseline is passive and targets only `localhost`.

## Retrieving CI evidence
Artifacts require a signed-in GitHub account with access to the fork. See
[evidence/RUN_INDEX.md](evidence/RUN_INDEX.md) for names, digests and
expiry dates.
