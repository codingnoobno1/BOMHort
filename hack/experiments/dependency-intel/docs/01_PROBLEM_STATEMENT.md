# 01 Problem statement

All source references are pinned to commit
[`6bce529`](https://github.com/codingnoobno1/BOMHort/tree/6bce5290ded00cc9a855579d38d1a8d0d4d71471)
(`exp01`). The production code at that commit is the same as upstream
`82e3301`; the two `exp01` commits only add experiment files.

## What BOMHort does today

| Capability | Where | Notes |
|---|---|---|
| Software inventory per SBOM | [`db/migrations/002_create_sbom_packages.up.sql`](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/db/migrations/002_create_sbom_packages.up.sql) | Names, versions, PURLs and licenses as parallel arrays, one row per SBOM |
| Vulnerability matching (OSV and advisory feeds) | parsing-worker, `vulnerabilities` table | Exposed at `/api/v1/sboms/{id}/vulnerabilities` |
| License resolution for unknown licenses | [`registry_resolvers.go`](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/backend/cmd/parsing-worker/registry_resolvers.go) | npm, NuGet, deps.dev, Packagist, PyPI, ClearlyDefined, GitHub |
| Registry cache with fetch time | [`013_create_registry_license_cache.up.sql`](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/db/migrations/013_create_registry_license_cache.up.sql) | `fetched_at` stored; see [findings/CACHE_FRESHNESS.md](findings/CACHE_FRESHNESS.md) |
| Container image identity | [`032_image_identity.up.sql`](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/db/migrations/032_image_identity.up.sql) | `image_ref`, `image_digest` per SBOM, not per package |
| Version skew between projects | [`api-gateway/main.go:828`](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/backend/cmd/api-gateway/main.go#L828) | Compares projects with each other, not with upstream (as stated in #509) |

## What is missing

The distinction matters: some capabilities do not exist; others exist inside a
component but are not stored or exposed.

| Gap | Exists internally? | Exposed in API? | Evidence |
|---|---|---|---|
| Latest stable version | Partly. [`depsdev.Resolver.defaultVersion`](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/backend/internal/depsdev/resolver.go#L271) fetches deps.dev's default version, but only to resolve a license for a PURL that has no version and an unknown license, and the version is not stored | No | E1 (248 of 4,973 PURLs reach this path), E12 |
| Ecosystem-aware version distance | No | No | E2, E3, E12 |
| End-of-life evaluation | No | No | E5, E8, E12 |
| Runtime identity coverage | Depends on the SBOM generator; BOMHort ingests what it is given | Runtime components appear only if the SBOM lists them | E8 |
| Evidence freshness | `fetched_at` stored in `registry_license_cache`, not used when the cache is loaded ([`queries_registry_cache.go:10`](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/backend/internal/clickhouse/queries_registry_cache.go#L10)) | No | [findings/CACHE_FRESHNESS.md](findings/CACHE_FRESHNESS.md) |
| Explicit unknown / not-evaluated state | License sources are recorded (`package_license_sources`, migration 024); no equivalent for other signals. An unknown SBOM id returns 200 with `[]` on `/vulnerabilities` and `/licenses`, 404 on `/dependencies` and `/detail` | No | [findings/NONEXISTENT_SBOM_API.md](findings/NONEXISTENT_SBOM_API.md) |
| Dependency intelligence in API and UI | No | No | E12 |
| Publication status (deprecated, yanked, retracted, unlisted) | No | No | E4, E6, E12 |
| Component-level digest check | Package checksums are not parsed into the model or stored in `sbom_packages`. When the original-document store is configured (migration 014 keeps a reference to the original bytes in a blob store), the checksums survive in raw form only | No | E7, E12; search for `checksum`/`hashes` in `backend/` at `6bce529` finds only SBOM file content hashes |
| Provenance discovery | No | No | E4, E7, E12 |
| Cryptographic provenance verification | No | No | Not tested by any experiment |

An absent API field was not taken as proof that nothing exists internally:
E12 records which keys the API returns, and the table above was checked
against the source. The one place where a "latest version" value is computed
today (`defaultVersion`) is used for licenses only.

## Why a vulnerability match is not enough

E9 measured this on BOMHort's own frontend: npm audit and Trivy report no
known vulnerability for any of the 402 installed packages, yet 211 of them
(52.49%) are behind deps.dev's default version, 53 by at least one major
version. "No vulnerability" and "up to date" are different questions, and
BOMHort can currently answer only the first.

E8 shows the same for runtimes: Node.js 16 and 18 are past end of life, which
no CVE expresses, and whether BOMHort could see this depends on whether the
SBOM generator recorded the runtime at all.

## Scope boundary

These experiments do not claim BOMHort is insecure. E10 and E11 are raw scanner
output that has not been triaged; they are documented because the
experiment specification asked for them and because they show which questions
dependency intelligence does not answer.
