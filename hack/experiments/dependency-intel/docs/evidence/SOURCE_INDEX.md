# Source index (commit-pinned)

`P` = BOMHort production code at
[`6bce529`](https://github.com/codingnoobno1/BOMHort/tree/6bce5290ded00cc9a855579d38d1a8d0d4d71471)
(identical production code to upstream `82e3301`).
`X` = experiment code at
[`f0f390d`](https://github.com/codingnoobno1/BOMHort/tree/f0f390d2d7714b4804a8d690cac94169ef0321b8)
on `exp02-security-intel`.

## BOMHort production (P)

| Path | Lines | Referenced for |
|---|---|---|
| [backend/cmd/api-gateway/vuln_filter.go](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/backend/cmd/api-gateway/vuln_filter.go#L237-L280) | 237–280 | `/vulnerabilities` handler, no existence check |
| [backend/cmd/api-gateway/main.go](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/backend/cmd/api-gateway/main.go#L232) | 232, 388–406, 409–429, 432, 485, 828 | SBOM routes, 404 handling, version-skew |
| [backend/internal/clickhouse/queries_search.go](https://github.com/codingnoobro1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/backend/internal/clickhouse/queries_search.go#L40) | 40 | `QuerySBOMVulnerabilities` |
| [backend/cmd/parsing-worker/registry_resolvers.go](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/backend/cmd/parsing-worker/registry_resolvers.go#L72) | 72, 155, 161, 177, 195 | Resolver chain, unknown-license gate |
| [backend/internal/depsdev/resolver.go](https://github.com/codingnoobro1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/backend/internal/depsdev/resolver.go#L271) | 51, 87, 154, 271 | deps.dev client, `defaultVersion` |
| [backend/internal/clickhouse/queries_registry_cache.go](https://github.com/codingnoobro1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/backend/internal/clickhouse/queries_registry_cache.go#L10) | 10–32 | Cache load ignores `fetched_at` |
| [db/migrations/002_create_sbom_packages.up.sql](https://github.com/codingnoobro1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/db/migrations/002_create_sbom_packages.up.sql) | all | Package storage, no hash column |
| [db/migrations/013_create_registry_license_cache.up.sql](https://github.com/codingnoobro1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/db/migrations/013_create_registry_license_cache.up.sql) | all | Cache schema with `fetched_at` |
| [db/migrations/014_create_document_store.up.sql](https://github.com/codingnoobro1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/db/migrations/014_create_document_store.up.sql) | header | Original-document reference |
| [db/migrations/024_add_package_license_sources.up.sql](https://github.com/codingnoobro1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/db/migrations/024_add_package_license_sources.up.sql) | header | Source/reason precedent |
| [db/migrations/032_image_identity.up.sql](https://github.com/codingnoobro1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/db/migrations/032_image_identity.up.sql) | all | `image_digest` is per SBOM |
| [backend/pkg/dto/api.go](https://github.com/codingnoobro1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/backend/pkg/dto/api.go#L71) | 71, 364 | `image_digest` in API DTOs |

## Phase 1 experiment code (`exp01`)

| Path | Commit | Note |
|---|---|---|
| [pilot.py](https://github.com/codingnoobro1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/hack/experiments/dependency-intel/pilot.py) | `6bce529` | E1–E6 as run in CI run 2 |
| [report.py](https://github.com/codingnoobro1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/hack/experiments/dependency-intel/report.py) | `6bce529` | Job summary |
| [fetch_corpus.sh](https://github.com/codingnoobro1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/hack/experiments/dependency-intel/fetch_corpus.sh), [repos.txt](https://github.com/codingnoobro1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/hack/experiments/dependency-intel/repos.txt) | `6bce529` | E1 corpus |
| [.github/workflows/exp-dependency-intel.yml](https://github.com/codingnoobro1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/.github/workflows/exp-dependency-intel.yml) | `6bce529` | Phase 1 workflow |
| `pilot.py` E6 NuGet + Go module deprecation, E7 `integrity()` | uncommitted on `exp01`; committed copy in [X](https://github.com/codingnoobro1/BOMHort/blob/f0f390d2d7714b4804a8d690cac94169ef0321b8/hack/experiments/dependency-intel/pilot.py) | |
| `fetch_hash_corpus.sh`, `hash-repos.txt` | uncommitted on `exp01`; committed in [X](https://github.com/codingnoobro1/BOMHort/blob/f0f390d2d7714b4804a8d690cac94169ef0321b8/hack/experiments/dependency-intel/fetch_hash_corpus.sh) but not called by `exp-security-intel.yml` | E7 five-repo corpus |

## Phase 2 experiment code (X)

| Path | Experiment |
|---|---|
| [run_runtime.sh](https://github.com/codingnoobro1/BOMHort/blob/f0f390d2d7714b4804a8d690cac94169ef0321b8/hack/experiments/security-intel/run_runtime.sh), [analyze_runtime.py](https://github.com/codingnoobro1/BOMHort/blob/f0f390d2d7714b4804a8d690cac94169ef0321b8/hack/experiments/security-intel/analyze_runtime.py), [runtime/](https://github.com/codingnoobro1/BOMHort/tree/f0f390d2d7714b4804a8d690cac94169ef0321b8/hack/experiments/security-intel/runtime) | E8 |
| [run_frontend.sh](https://github.com/codingnoobro1/BOMHort/blob/f0f390d2d7714b4804a8d690cac94169ef0321b8/hack/experiments/security-intel/run_frontend.sh), [compare_frontend.py](https://github.com/codingnoobro1/BOMHort/blob/f0f390d2d7714b4804a8d690cac94169ef0321b8/hack/experiments/security-intel/compare_frontend.py) | E9 |
| [run_sast.sh](https://github.com/codingnoobro1/BOMHort/blob/f0f390d2d7714b4804a8d690cac94169ef0321b8/hack/experiments/security-intel/run_sast.sh), [analyze_sast.py](https://github.com/codingnoobro1/BOMHort/blob/f0f390d2d7714b4804a8d690cac94169ef0321b8/hack/experiments/security-intel/analyze_sast.py) | E10 |
| [run_stack.sh](https://github.com/codingnoobro1/BOMHort/blob/f0f390d2d7714b4804a8d690cac94169ef0321b8/hack/experiments/security-intel/run_stack.sh) | E11, E12 |
| [probe_bomhort.py](https://github.com/codingnoobro1/BOMHort/blob/f0f390d2d7714b4804a8d690cac94169ef0321b8/hack/experiments/security-intel/probe_bomhort.py) | E12 |
| [controls.py](https://github.com/codingnoobro1/BOMHort/blob/f0f390d2d7714b4804a8d690cac94169ef0321b8/hack/experiments/security-intel/controls.py) | E13 |
| [install_tools.sh](https://github.com/codingnoobro1/BOMHort/blob/f0f390d2d7714b4804a8d690cac94169ef0321b8/hack/experiments/security-intel/install_tools.sh) | tools |
| [report.py](https://github.com/codingnoobro1/BOMHort/blob/f0f390d2d7714b4804a8d690cac94169ef0321b8/hack/experiments/security-intel/report.py) | report |
| [.github/workflows/exp-security-intel.yml](https://github.com/codingnoobro1/BOMHort/blob/f0f390d2d7714b4804a8d690cac94169ef0321b8/.github/workflows/exp-security-intel.yml) | workflow |

Report fixes (rule/CWE columns, gosec version, lifecycle category, Go cache
path) are in [`a24a430`](https://github.com/codingnoobro1/BOMHort/commit/a24a430a562e56d6bc6d6f038da44597eebf7c9c).

## Upstream issues

| Issue | Link |
|---|---|
| #509 | https://github.com/seebom-labs/BOMHort/issues/509 |
| #510 | https://github.com/seebom-labs/BOMHort/issues/510 |
| #529 | https://github.com/seebom-labs/BOMHort/issues/529 |
| #516 | https://github.com/seebom-labs/BOMHort/issues/516 |
