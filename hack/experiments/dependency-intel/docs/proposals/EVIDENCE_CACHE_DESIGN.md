# Proposal: evidence cache and refresh

**Status: proposal for discussion. Schema changes need maintainer approval.**

## Problem
- The pilot cache serves old answers without age (E13 `stale_cache` failed).
- BOMHort's `registry_license_cache` stores `fetched_at` but never reads it
  ([CACHE_FRESHNESS](../findings/CACHE_FRESHNESS.md)).
- Different evidence kinds change at different rates.
- A failed lookup must surface as `not_evaluated`, never as clean
  ([offline regression](../experiments/OFFLINE_REGRESSION.md)).

## Logical flow

```mermaid
flowchart LR
  ING[SBOM ingestion] --> NORM[identity normalisation:<br/>package records with PURL only]
  NORM --> KEYS[distinct package / package@version / product keys]
  KEYS --> CHK{cache row fresh?}
  CHK -- yes --> READ[serve]
  CHK -- no / missing --> JOB[refresh job<br/>batched, rate-limited]
  JOB --> SRC[deps.dev, registries,<br/>endoflife.date]
  SRC -->|200 / 404| W[(evidence_cache)]
  SRC -->|timeout, 429, 5xx| F[record refresh failure,<br/>keep old value]
  W --> READ
  F --> READ
  READ --> EVAL[per-signal evaluation<br/>at read time]
```

## Table sketch (one possible shape)

| Column | Type | Note |
|---|---|---|
| `kind` | LowCardinality(String) | `latest`, `publication`, `hash`, `provenance`, `eol_product` |
| `key` | String | `npm/express`, `npm/express@4.22.2`, `nodejs` |
| `source` | LowCardinality(String) | `depsdev`, `npm`, `endoflife.date`, … |
| `value` | String (JSON) | kind-specific payload |
| `state` | LowCardinality(String) | `available`, `negative`, `missing`, `not_evaluated` |
| `fetched_at` | DateTime | last successful fetch |
| `expires_at` | DateTime | `fetched_at` + TTL(kind) |
| `refresh_failed_at` | Nullable(DateTime) | last failed attempt |
| `refresh_failure_reason` | String | `timeout`, `429`, `5xx`, `conn` |

`ReplacingMergeTree(fetched_at)` ordered by `(kind, key)` would follow the
existing `registry_license_cache` pattern. Alternatives — extending
`registry_license_cache`, or per-kind tables — are open; GitHub user
shreyashp25 asked the same question for #529
([comment](https://github.com/seebom-labs/BOMHort/issues/529#issuecomment-7454045409)),
and #509 mentions #489 turning the cache into one shared type. The design
should follow whatever #489 settles.

## Read-time rules
1. `now <= expires_at` → serve value with `state`.
2. `now > expires_at`, no failed refresh yet → serve, enqueue refresh.
3. `now > expires_at`, refresh failed → serve with `stale: true` and reason.
4. No row → `not_evaluated` (never `negative`).

## Reuse
- Rate limiter and HTTP client in `internal/depsdev` and the other resolvers.
- `versionbatch` batching (up to 5,000) already in `ResolveBatch`.
- No new infrastructure (queue, cache server) is proposed; the refresh can
  run in the parsing-worker or the cve-refresher's schedule. Which one is a
  mentor decision.

## Upstream engineering references
The specification asked to look at OCI image spec, containerd, Moby,
BuildKit, client-go, Sigstore and in-toto for reusable techniques (content
addressing, informer-style caches with resync, digest verification). **None
of these has been inspected for this proposal yet**, so no specific code is
cited. Candidates worth reading before implementation: client-go's
informer resync period (TTL-driven refresh), containerd's content store
(digest-keyed immutable entries), and sigstore-go's bundle verification
(for a later #516 phase). Large dependencies will not be added to reuse a
small algorithm.

## Tests
- Expired row + unreachable source → `stale: true`, old value, reason.
- No row + unreachable source → `not_evaluated`.
- 404 → cached `negative`/`not_found` with TTL.
