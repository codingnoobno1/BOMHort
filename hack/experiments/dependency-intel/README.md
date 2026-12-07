# Dependency-intelligence pilot (exp01, experiment only)

Measures, on a fixed public SBOM corpus, how much of #509 / #510 / #529 the
proposed sources can answer before any BOMHort code is written. Nothing here is
used by the services; it is not meant for upstream as is.

| Id | Question | Source |
|---|---|---|
| E1 | PURLs per type: exact version, range, unknown license, and how many reach the only resolver path that downloads a version list today (`depsdev.defaultVersion`: unknown license and no version) | SBOMs |
| E2 | Latest version and distance (current / patch / minor / major / unknown / not evaluated) with the reason for every unknown | deps.dev `GetPackage` |
| E3 | Go major-version blind spot: does a `/v(N+1)` module exist? | deps.dev `GetPackage` |
| E4 | `publishedAt` and `isDeprecated` from the call the license resolver already makes | deps.dev `v3alpha/versionbatch` |
| E5 | End-of-life match: hand-kept map + endoflife.date PURL identifiers, OS cycle from the `distro` qualifier | endoflife.date `/api/v1/products/full` |
| E6 | Does deps.dev `isDeprecated` agree with registry-native yanked / retracted / deprecated? | crates.io, PyPI, npm, proxy.golang.org |
| air-gap | With deps.dev unreachable, is every lookup `not_evaluated` and none `current`? | — |

Only definite answers (200, 404) are cached; timeouts, refused connections,
429 and 5xx are reported as `not_evaluated` and retried on the next run.

```bash
export EXP_DIR=/tmp/exp
bash hack/experiments/dependency-intel/fetch_corpus.sh
python3 -I hack/experiments/dependency-intel/pilot.py --corpus=corpus-github
python3 -I hack/experiments/dependency-intel/report.py live_corpus-github
```

CI: `.github/workflows/exp-dependency-intel.yml` runs on push to `exp01` and
on manual dispatch; results are in the job summary and the uploaded artifacts.
Limits: one day's data, a simple numeric version comparison, and the GitHub
dependency graph as the only SBOM generator.
