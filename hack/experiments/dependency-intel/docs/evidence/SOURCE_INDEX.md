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
| [backend/internal/clickhouse/queries_search.go](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/backend/internal/clickhouse/queries_search.go#L40) | 40 | `QuerySBOMVulnerabilities` |
| [backend/cmd/parsing-worker/registry_resolvers.go](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/backend/cmd/parsing-worker/registry_resolvers.go#L72) | 72, 155, 161, 177, 195 | Resolver chain, unknown-license gate |
| [backend/internal/depsdev/resolver.go](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/backend/internal/depsdev/resolver.go#L271) | 51, 87, 154, 271 | deps.dev client, `defaultVersion` |
| [backend/internal/clickhouse/queries_registry_cache.go](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/backend/internal/clickhouse/queries_registry_cache.go#L10) | 10–32 | Cache load ignores `fetched_at` |
| [db/migrations/002_create_sbom_packages.up.sql](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/db/migrations/002_create_sbom_packages.up.sql) | all | Package storage, no hash column |
| [db/migrations/013_create_registry_license_cache.up.sql](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/db/migrations/013_create_registry_license_cache.up.sql) | all | Cache schema with `fetched_at` |
| [db/migrations/014_create_document_store.up.sql](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/db/migrations/014_create_document_store.up.sql) | header | Original-document reference |
| [db/migrations/024_add_package_license_sources.up.sql](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/db/migrations/024_add_package_license_sources.up.sql) | header | Source/reason precedent |
| [db/migrations/032_image_identity.up.sql](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/db/migrations/032_image_identity.up.sql) | all | `image_digest` is per SBOM |
| [backend/internal/sbom/parse.go](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/backend/internal/sbom/parse.go#L120-L143) | 40–47, 120–143 | Format dispatch; protobom only with `USE_PROTOBOM=true` |
| [backend/internal/cyclonedx/parser.go](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/backend/internal/cyclonedx/parser.go#L349-L364) | 232–243, 349–364 | Every top-level component becomes a package row, regardless of `type` |
| [backend/internal/spdx/parser.go](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/backend/internal/spdx/parser.go#L182) | 182, 360 | `isFileArtifact` filters file-like packages |
| [backend/cmd/api-gateway/main.go (licenses)](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/backend/cmd/api-gateway/main.go#L485-L498) | 485–498 | `/licenses`: no existence check, 200 `[]` for unknown id |
| [backend/pkg/dto/api.go](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/backend/pkg/dto/api.go#L71) | 71, 364 | `image_digest` in API DTOs |

## Phase 1 experiment code (`exp01`)

| Path | Commit | Note |
|---|---|---|
| [pilot.py](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/hack/experiments/dependency-intel/pilot.py) | `6bce529` | E1–E6 as run in CI run 2 |
| [report.py](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/hack/experiments/dependency-intel/report.py) | `6bce529` | Job summary |
| [fetch_corpus.sh](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/hack/experiments/dependency-intel/fetch_corpus.sh), [repos.txt](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/hack/experiments/dependency-intel/repos.txt) | `6bce529` | E1 corpus |
| [.github/workflows/exp-dependency-intel.yml](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/.github/workflows/exp-dependency-intel.yml) | `6bce529` | Phase 1 workflow |
| `pilot.py` E6 NuGet + Go module deprecation, E7 `integrity()` | committed on `exp01` in `aebfd60`; also in [X](https://github.com/codingnoobno1/BOMHort/blob/f0f390d2d7714b4804a8d690cac94169ef0321b8/hack/experiments/dependency-intel/pilot.py) | |
| `fetch_hash_corpus.sh`, `hash-repos.txt` | committed on `exp01` in `aebfd60`; also in [X](https://github.com/codingnoobno1/BOMHort/blob/f0f390d2d7714b4804a8d690cac94169ef0321b8/hack/experiments/dependency-intel/fetch_hash_corpus.sh) but not called by `exp-security-intel.yml` | E7 five-repo corpus |

## Phase 2 experiment code (X)

| Path | Experiment |
|---|---|
| [run_runtime.sh](https://github.com/codingnoobno1/BOMHort/blob/f0f390d2d7714b4804a8d690cac94169ef0321b8/hack/experiments/security-intel/run_runtime.sh), [analyze_runtime.py](https://github.com/codingnoobno1/BOMHort/blob/f0f390d2d7714b4804a8d690cac94169ef0321b8/hack/experiments/security-intel/analyze_runtime.py), [runtime/](https://github.com/codingnoobno1/BOMHort/tree/f0f390d2d7714b4804a8d690cac94169ef0321b8/hack/experiments/security-intel/runtime) | E8 |
| [run_frontend.sh](https://github.com/codingnoobno1/BOMHort/blob/f0f390d2d7714b4804a8d690cac94169ef0321b8/hack/experiments/security-intel/run_frontend.sh), [compare_frontend.py](https://github.com/codingnoobno1/BOMHort/blob/f0f390d2d7714b4804a8d690cac94169ef0321b8/hack/experiments/security-intel/compare_frontend.py) | E9 |
| [run_sast.sh](https://github.com/codingnoobno1/BOMHort/blob/f0f390d2d7714b4804a8d690cac94169ef0321b8/hack/experiments/security-intel/run_sast.sh), [analyze_sast.py](https://github.com/codingnoobno1/BOMHort/blob/f0f390d2d7714b4804a8d690cac94169ef0321b8/hack/experiments/security-intel/analyze_sast.py) | E10 |
| [run_stack.sh](https://github.com/codingnoobno1/BOMHort/blob/f0f390d2d7714b4804a8d690cac94169ef0321b8/hack/experiments/security-intel/run_stack.sh) | E11, E12 |
| [probe_bomhort.py](https://github.com/codingnoobno1/BOMHort/blob/f0f390d2d7714b4804a8d690cac94169ef0321b8/hack/experiments/security-intel/probe_bomhort.py) | E12 |
| [controls.py](https://github.com/codingnoobno1/BOMHort/blob/f0f390d2d7714b4804a8d690cac94169ef0321b8/hack/experiments/security-intel/controls.py) | E13 |
| [install_tools.sh](https://github.com/codingnoobno1/BOMHort/blob/f0f390d2d7714b4804a8d690cac94169ef0321b8/hack/experiments/security-intel/install_tools.sh) | tools |
| [report.py](https://github.com/codingnoobno1/BOMHort/blob/f0f390d2d7714b4804a8d690cac94169ef0321b8/hack/experiments/security-intel/report.py) | report |
| [.github/workflows/exp-security-intel.yml](https://github.com/codingnoobno1/BOMHort/blob/f0f390d2d7714b4804a8d690cac94169ef0321b8/.github/workflows/exp-security-intel.yml) | workflow |

Added in [`592e52a`](https://github.com/codingnoobno1/BOMHort/commit/592e52a7b22743925c95d299b95e61cfd67ef782): [sbom_inventory.py](https://github.com/codingnoobno1/BOMHort/blob/592e52a7b22743925c95d299b95e61cfd67ef782/hack/experiments/security-intel/sbom_inventory.py), [runtime_identity.py](https://github.com/codingnoobno1/BOMHort/blob/592e52a7b22743925c95d299b95e61cfd67ef782/hack/experiments/security-intel/runtime_identity.py), [validate_versions.py](https://github.com/codingnoobno1/BOMHort/blob/592e52a7b22743925c95d299b95e61cfd67ef782/hack/experiments/security-intel/validate_versions.py), [test_stale_cache.py](https://github.com/codingnoobno1/BOMHort/blob/592e52a7b22743925c95d299b95e61cfd67ef782/hack/experiments/security-intel/test_stale_cache.py); updated `run_runtime.sh`, `run_frontend.sh`, `run_stack.sh`, `probe_bomhort.py`, `report.py`, workflow.

Report fixes (rule/CWE columns, gosec version, lifecycle category, Go cache
path) are in [`a24a430`](https://github.com/codingnoobno1/BOMHort/commit/a24a430a562e56d6bc6d6f038da44597eebf7c9c).

## Upstream issues

| Issue | Link |
|---|---|
| #509 | https://github.com/seebom-labs/BOMHort/issues/509 |
| #510 | https://github.com/seebom-labs/BOMHort/issues/510 |
| #529 | https://github.com/seebom-labs/BOMHort/issues/529 |
| #516 | https://github.com/seebom-labs/BOMHort/issues/516 |
