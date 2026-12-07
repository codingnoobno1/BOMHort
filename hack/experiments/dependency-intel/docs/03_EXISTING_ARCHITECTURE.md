# 03 Existing architecture

Pinned to [`6bce529`](https://github.com/codingnoobno1/BOMHort/tree/6bce5290ded00cc9a855579d38d1a8d0d4d71471).
Only the parts relevant to dependency intelligence are described.

## Services (from `docker-compose.yml`)

`clickhouse`, `originals-init`, `api-gateway`, `ingestion-watcher`,
`parsing-worker`, `ui`, `cve-refresher`, `mcp-server`.

```mermaid
flowchart LR
  SRC[SBOM_SOURCE_DIR / S3] --> IW[ingestion-watcher<br/>content hash dedup]
  IW --> Q[(ingestion_queue)]
  Q --> PW[parsing-worker]
  PW -->|unknown licenses only| RR[registry resolvers<br/>npm, NuGet, deps.dev,<br/>Packagist, PyPI, ClearlyDefined, GitHub]
  RR <--> RLC[(registry_license_cache<br/>registry, package, spdx_id, fetched_at)]
  PW --> SP[(sbom_packages<br/>names, versions, purls, licenses,<br/>license sources, image_digest)]
  PW --> V[(vulnerabilities)]
  CR[cve-refresher] --> V
  SP & V --> GW[api-gateway]
  GW --> UI[Angular UI]
  GW --> MCP[mcp-server, read-only]
```

## Components that dependency intelligence would build on

| Component | Source | Reuse potential |
|---|---|---|
| Registry resolver chain | [`registry_resolvers.go:72`](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/backend/cmd/parsing-worker/registry_resolvers.go#L72) `buildRegistryResolvers` | Rate limiting, HTTP clients and PURL parsing per ecosystem already exist |
| Resolver gating | [`registry_resolvers.go:155`](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/backend/cmd/parsing-worker/registry_resolvers.go#L155) `applyRegistryResolvers` skips any package whose license is known (`isUnknownLicense`, lines 161/177/195) | A version/publication pass must run independently of this gate (E1: only 248 of 4,973 PURLs reach the deps.dev package call) |
| deps.dev client | [`depsdev/resolver.go`](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/backend/internal/depsdev/resolver.go): `ResolveBatch` (L154, `v3alpha` versionbatch, up to 5,000 per call), `defaultVersion` (L271, `v3` GetPackage) | Same endpoints the experiments used for E2–E4 |
| License cache table | [`013_create_registry_license_cache.up.sql`](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/db/migrations/013_create_registry_license_cache.up.sql) | Pattern for an evidence cache; lacks expiry and state, see [findings/CACHE_FRESHNESS.md](findings/CACHE_FRESHNESS.md) |
| License provenance | migration 024 `package_license_sources` | Precedent for recording where a value came from and why it is missing |
| Image identity | [`032_image_identity.up.sql`](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/db/migrations/032_image_identity.up.sql) | `image_digest` is per SBOM; not a component digest |

## Read API relevant to the experiments

| Route | Handler | Unknown SBOM id |
|---|---|---|
| `GET /api/v1/sboms` | [`main.go:232`](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/backend/cmd/api-gateway/main.go#L232) | n/a |
| `GET /api/v1/sboms/{id}/dependencies` | [`main.go:388`](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/backend/cmd/api-gateway/main.go#L388) | 404 `{"error":"SBOM not found"}` via `clickhouse.ErrSBOMNotFound` (source; observed in CI run 47922156059) |
| `GET /api/v1/sboms/{id}/detail` | [`main.go:409`](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/backend/cmd/api-gateway/main.go#L409) | 404 `{"error":"SBOM not found"}` (source; observed in CI run 47922156059) |
| `GET /api/v1/sboms/{id}/vulnerabilities` | [`vuln_filter.go:237`](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/backend/cmd/api-gateway/vuln_filter.go#L237) | 200 with `[]` (observed in all four phase 2 runs) |
| `GET /api/v1/sboms/{id}/licenses` | [`main.go:485`](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/backend/cmd/api-gateway/main.go#L485-L498) | 200 with `[]` (no existence check; observed in CI run 47922156059) |

## Where new intelligence would attach

```mermaid
flowchart TB
  PW[parsing-worker after insert] -->|enqueue distinct purl@version| EJ[evidence job]
  EJ --> DD[deps.dev GetPackage / versionbatch]
  EJ --> REG[registry-native status<br/>npm, PyPI, crates.io, Go proxy, NuGet]
  EJ --> EOL[endoflife.date products]
  DD & REG & EOL --> EC[(evidence cache)]
  EC --> GW[api-gateway joins on read]
```

This attachment point is a proposal, not an existing component; see
[proposals/EVIDENCE_CACHE_DESIGN.md](proposals/EVIDENCE_CACHE_DESIGN.md).
