# Security and dependency intelligence experiment (E8-E13)

Experiment only, on branch `exp02-security-intel` of a personal fork. Not
production code and not intended for upstream as is. It continues the
identifiers of `../dependency-intel` (E1-E7) and reuses its evaluators
unchanged, except for one additive output (`publication_detail_*.json`).

| id | question | where |
|---|---|---|
| E8 | Do Trivy/Syft SBOMs name the Node.js runtime and its exact version? Where else is the version (CPE, properties, image ENV)? Which image vulnerabilities belong to Debian, to npm's bundled packages, or to Node.js itself? | `run_runtime.sh`, `analyze_runtime.py`, `runtime_identity.py`, `runtime/` |
| — | SBOM normalisation: records, file records, valid PURLs, exact versions, unique identities, runtime components; generator variants | `sbom_inventory.py` |
| E9 | On BOMHort's own ui lockfile: npm audit, npm outdated (default and `--all`), npm sbom, Trivy fs, E2/E4/E6/E7; validation against npm registry metadata; independent tarball SHA-512; `npm audit signatures` | `run_frontend.sh`, `compare_frontend.py`, `validate_versions.py` |
| E10 | SAST: Bandit (Python experiments), Semgrep (TS/JS), gosec (Go backend) | `run_sast.sh`, `analyze_sast.py` |
| E11 | DAST: OWASP ZAP baseline against a disposable local BOMHort | `run_stack.sh` |
| E12 | Which of nine signals does BOMHort's API expose per component, by record kind? Request/response evidence for an unknown SBOM id on four routes | `run_stack.sh`, `probe_bomhort.py` |
| E13 | Controlled positive/negative cases with expectations fixed in code | `controls.py` |
| — | Minimal reproduction of the stale-metadata control (no network) | `test_stale_cache.py` |

`report.py` writes `REPORT.md`, `results.json` and one CSV per experiment. It
only reads step outputs; raw outputs stay in the per-job artifacts
(`e8-runtime`, `e9-frontend` including the raw registry responses, `e10-sast`,
`e11-e13-stack` including every API response).

## Rules this experiment keeps

- Never changes the ui lockfile (hash checked before and after) and never runs
  package install scripts (`npm ci --ignore-scripts`). The runtime fixture app
  is never started; containers run only `node --version` with no network.
- Package tarballs downloaded for hashing are read as bytes only: never
  extracted, installed or executed.
- Every image is pinned by digest, every action by commit SHA, every binary
  download by SHA-256, Python scanners by exact version. Each job records
  commit, run id, attempt, tool versions, scanner DB timestamps and UTC
  start/finish times.
- A tool that fails or does not run is reported as UNAVAILABLE, not as zero.
- Raw scanner findings are reported as raw; none is presented as a confirmed
  vulnerability.
- Production code and behaviour are not changed. Findings about BOMHort (stale
  evidence, unknown-SBOM 200) are documented for maintainers.
- `run_stack.sh` uses the default compose project and fixed ports and deletes
  its volumes at the end: run it only on a throwaway host such as the CI runner.

## Running

```bash
export OUT=$PWD/out
bash hack/experiments/security-intel/install_tools.sh trivy syft semgrep bandit gosec
bash hack/experiments/security-intel/run_runtime.sh
bash hack/experiments/security-intel/run_frontend.sh
bash hack/experiments/security-intel/run_sast.sh
bash hack/experiments/security-intel/run_stack.sh        # throwaway host only
python3 -I hack/experiments/security-intel/controls.py
python3 -I hack/experiments/security-intel/report.py "$OUT"
EXP_PILOT=hack/experiments/dependency-intel/pilot.py python3 -I hack/experiments/security-intel/test_stale_cache.py -v
```

CI: `.github/workflows/exp-security-intel.yml` runs on pushes to
`exp02-security-intel` and on manual dispatch. Results: the
`security-intel-report` artifact and the run summary.

## Reproducibility across runs (from the job summaries)

| | run 47882296855 attempt 1 | attempt 2 (re-run) | run 47914343201 |
|---|---|---|---|
| commit | f0f390d | f0f390d | a24a430 |
| E8, E9, E10, E12 counts and all 42 control outcomes | identical | identical | identical |
| ZAP UI CSP instances / API CORS instances | 2 / 5 | 2 / 4 | 4 / 5 |
| API ready / ingestion drained (s) | 145 / 362 | 123 / 338 | 159 / 376 |
| `image_digest` values | differ per run (fixture images are rebuilt) | | |
| gosec version recorded | `dev` | `dev` | `v2.30.0` |

Attempt 1's artifacts are no longer listed by the GitHub API after the re-run;
its job summary remains readable at
`https://github.com/codingnoobno1/BOMHort/actions/runs/47882296855/attempts/1`.
Earlier runs are not overwritten by later ones.
