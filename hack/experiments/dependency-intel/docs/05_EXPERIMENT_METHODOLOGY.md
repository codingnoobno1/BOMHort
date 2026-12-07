# 05 Experiment methodology

## Principles

1. **Measure before proposing.** Each proposal in [proposals/](proposals/)
   cites the experiment that supports it.
2. **Every failure has a state.** Lookups end as `ok`, `not_found` or
   `not_evaluated` ([`pilot.py` `outcome()`](../pilot.py)). Timeouts, refused
   connections, 429 and 5xx are never classified as `current` or `clean`.
3. **Controls with known answers.** Positive and negative controls (E13 and
   the tamper control in E7) show the checks can return both answers.
4. **No downloaded package code runs.** `npm ci --ignore-scripts`; runtime
   containers run only `node --version` with `--network none`;
   the pilot's E7 uses registry metadata; from `592e52a` an independent check
   downloads tarballs and hashes their bytes only (never extracted or run).
5. **Pinned inputs where possible, recorded where not.** Actions by commit
   SHA, base images by digest, scanner binaries by version and SHA-256.
   Registry and advisory data cannot be pinned and are valid for the run date.
6. **Disagreement is not ground truth.** Scanner differences are reported as
   differences, not as false positives or negatives.

## Execution environment

| Item | Phase 1 (`exp01`) | Phase 2 (`exp02-security-intel`) |
|---|---|---|
| Workflow | [`exp-dependency-intel.yml`](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/.github/workflows/exp-dependency-intel.yml) | [`exp-security-intel.yml`](https://github.com/codingnoobno1/BOMHort/blob/f0f390d2d7714b4804a8d690cac94169ef0321b8/.github/workflows/exp-security-intel.yml) |
| Runner | `ubuntu-latest` | `ubuntu-latest` (reported Ubuntu 26.04.1 LTS) |
| Token | `contents: read` | `contents: read` |
| Runs | [RUN_INDEX](evidence/RUN_INDEX.md) | [RUN_INDEX](evidence/RUN_INDEX.md) |
| Tool versions | Python on runner | [TOOL_VERSIONS](evidence/TOOL_VERSIONS.md) |

## Data sources

| Source | Endpoint | Used in |
|---|---|---|
| GitHub dependency graph | `GET /repos/{repo}/dependency-graph/sbom` | E1 corpus |
| deps.dev | `v3` GetPackage, `v3alpha` versionbatch | E2, E3, E4, E6, E7 |
| endoflife.date | `/api/v1/products/full`, Node.js release schedule | E5, E8 |
| Node.js release schedule | `nodejs/Release` `schedule.json` | E8 |
| Registries | crates.io, pypi.org, registry.npmjs.org, proxy.golang.org, api.nuget.org | E6, E7 |
| Scanners | npm audit, Trivy, Syft, Semgrep, Bandit, gosec, OWASP ZAP | E8–E11 |
| BOMHort API | disposable compose stack on the runner | E12 |

## Corpus identity

- **E1–E6 corpus:** GitHub dependency-graph SBOMs of the 12 repositories in
  [`repos.txt`](../repos.txt), fetched at run time. The dependency graph is
  not pinned to a commit, so the corpus can drift between runs: run 1 had
  4,971 unique PURLs, run 2 had 4,973.
- **E7 hash corpus:** `npm sbom --package-lock-only` on lockfiles fetched at
  a recorded commit ([`fetch_hash_corpus.sh`](../fetch_hash_corpus.sh), not
  yet committed on `exp01` and not run in CI, see [RUN_INDEX](evidence/RUN_INDEX.md)).
- **E9 corpus:** BOMHort `ui/package-lock.json`, sha256
  `d13a66c9232e4137fa4a19aa0dc148bcc4cebb3b8712698aed3a0d50021110f5`.
- **E8 corpus:** four digest-pinned `node:*-bookworm-slim` images.

## Denominator rules

Each figure states its unit, because the units differ:

| Unit | Meaning | Used by |
|---|---|---|
| component entry | One package entry in one SBOM | E1 (9,598) |
| unique PURL | PURL without qualifiers/subpath, deduplicated across SBOMs | E1, E2, E5 |
| exact version | `(system, name, version)` sent to versionbatch | E4, E6 |
| Go module path | Module probed for `/v(N+1)` | E3 |
| installed package | `name@version` node in a package-lock | E9 |
| component record | One element returned by `/api/v1/sboms/{id}/dependencies` | E12 |
