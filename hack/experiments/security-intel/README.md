# Security and dependency intelligence experiment (E8-E13)

Experiment only, on branch `exp02-security-intel` of a personal fork. Not
production code and not intended for upstream as is. It continues the
identifiers of `../dependency-intel` (E1-E7) and reuses its evaluators
unchanged, except for one additive output (`publication_detail_*.json`).

| id | question | where |
|---|---|---|
| E8 | Do Trivy/Syft SBOMs name the Node.js runtime and its exact version? What do endoflife.date and the official schedule say? | `run_runtime.sh`, `analyze_runtime.py`, `runtime/` |
| E9 | On BOMHort's own ui lockfile: npm audit, npm outdated, npm sbom, Trivy fs, and E2/E4/E6/E7, joined by exact name@version | `run_frontend.sh`, `compare_frontend.py` |
| E10 | SAST: Bandit (Python experiments), Semgrep (TS/JS), gosec (Go backend) | `run_sast.sh`, `analyze_sast.py` |
| E11 | DAST: OWASP ZAP baseline against a disposable local BOMHort | `run_stack.sh` |
| E12 | Which of nine signals does BOMHort's API expose per component? | `run_stack.sh`, `probe_bomhort.py` |
| E13 | Controlled positive/negative cases with expectations fixed in code | `controls.py` |

`report.py` writes `REPORT.md`, `results.json` and one CSV per experiment.

## Rules this experiment keeps

- Never changes the ui lockfile (hash checked before and after) and never runs
  package install scripts (`npm ci --ignore-scripts`). The runtime fixture app
  is never started; containers run only `node --version` with no network.
- Every image is pinned by digest, every action by commit SHA, every binary
  download by SHA-256, Python scanners by exact version.
- A tool that fails or does not run is reported as UNAVAILABLE, not as zero.
- `run_stack.sh` uses the default compose project and fixed ports and deletes
  its volumes at the end: run it only on a throwaway host such as the CI runner.

## Running

CI: `.github/workflows/exp-security-intel.yml` runs on pushes to
`exp02-security-intel` and on manual dispatch. Results: the
`security-intel-report` artifact and the run summary. Locally see section 6 of
the generated report.
