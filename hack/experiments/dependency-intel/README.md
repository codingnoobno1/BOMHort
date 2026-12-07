# Dependency-intelligence pilot (exp01, experiment only)

Measures, on a fixed public SBOM corpus, how much of #509 / #510 / #529 the
proposed sources can answer before any BOMHort code is written. Nothing here is
used by the services; it is not meant for upstream as is.

**Documentation:** [docs/00_RESEARCH_OVERVIEW.md](docs/00_RESEARCH_OVERVIEW.md)
consolidates E1–E12, the offline regression, CI evidence and the proposals.
Mentors: start at [docs/10_COVER_LETTER_REFERENCES.md](docs/10_COVER_LETTER_REFERENCES.md).
Phase 2 (E8–E13) code is on branch `exp02-security-intel`
(`hack/experiments/security-intel/`).

| Id | Question | Source |
|---|---|---|
| E1 | PURLs per type: exact version, range, unknown license, and how many reach the only resolver path that downloads a version list today (`depsdev.defaultVersion`: unknown license and no version) | SBOMs |
| E2 | Latest version and distance (current / patch / minor / major / unknown / not evaluated) with the reason for every unknown | deps.dev `GetPackage` |
| E3 | Go major-version blind spot: does a `/v(N+1)` module exist? | deps.dev `GetPackage` |
| E4 | `publishedAt`, `isDeprecated` and build provenance (`slsaProvenances[]`, `attestations[]`) per exact version. Note: the license resolver sends only unknown-license packages to this call, so #529 needs its own pass | deps.dev `v3alpha/versionbatch` |
| E5 | End-of-life match: hand-kept map + endoflife.date PURL identifiers, OS cycle from the `distro` qualifier | endoflife.date `/api/v1/products/full` |
| E6 | Does deps.dev `isDeprecated` agree with registry-native status? crates.io `yanked`, PyPI `yanked` (+ reason), npm `deprecated`, Go `retract` and module `// Deprecated:`, NuGet `listed: false` and catalog `deprecation`. Every version deps.dev flags is checked, plus known positive/negative controls | crates.io, PyPI, npm, proxy.golang.org, api.nuget.org |
| E7 | #516: does the SBOM's hash match the registry's? Does npm's own provenance flag agree with deps.dev, and does the attested source repository match the one the package declares? Includes a flipped-hash control | registry.npmjs.org, deps.dev |
| air-gap | With deps.dev unreachable, is every lookup `not_evaluated` and none `current`? | — |

E7 corpus: `fetch_hash_corpus.sh` runs `npm sbom --package-lock-only` on the
lockfiles of the repos in `hash-repos.txt` (commit recorded) and on BOMHort's
`ui/`. Those hashes come from lockfile `integrity` values, so E7 measures
whether the check is feasible and what it costs, not how common tampering is.
Only npm is checked for now; PyPI and Maven need SBOMs that carry their hashes.

Only definite answers (200, 404) are cached; timeouts, refused connections,
429 and 5xx are reported as `not_evaluated` and retried on the next run.

```bash
export EXP_DIR=/tmp/exp
bash hack/experiments/dependency-intel/fetch_corpus.sh
bash hack/experiments/dependency-intel/fetch_hash_corpus.sh   # E7, needs npm >= 9.5
python3 -I hack/experiments/dependency-intel/pilot.py --corpus=corpus-github
python3 -I hack/experiments/dependency-intel/report.py live_corpus-github
```

CI: `.github/workflows/exp-dependency-intel.yml` runs on push to `exp01` and
on manual dispatch; results are in the job summary and the uploaded artifacts.
Limits: one day's data, a simple numeric version comparison, and the GitHub
dependency graph as the only SBOM generator.
