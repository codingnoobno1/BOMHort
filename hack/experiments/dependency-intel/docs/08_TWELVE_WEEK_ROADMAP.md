# 08 Twelve-week roadmap

Budget: 12 weeks × ~25 hours = ~300 hours. Primary goals (#509, #510,
freshness, API/UI) are planned to finish by week 10; optional goals (#529,
#516) only start if the mentor agrees and the primary work is merged or in
review. Each row ends in a reviewable PR, not a large final drop.

| Week | Work | PR / output | Depends on | Evidence |
|---|---|---|---|---|
| 0 (bonding) | Agree on cache shape (#489), schema approach, ecosystems for the first iteration; ask about `/vulnerabilities` 404 | design note in the issue | mentor | findings/ |
| 1 | Package-record normalisation: which components enter the intelligence pass (PURL + exact version); tests on existing SBOM fixtures | PR 1 | — | E1, E12 |
| 2 | Evidence cache table + read-time state/expiry rules, with unit tests for `stale` and `not_evaluated` | PR 2 (schema, needs approval) | PR 1 | E13, CACHE_FRESHNESS |
| 3 | deps.dev GetPackage pass for latest version, reusing `internal/depsdev` and its limiter | PR 3 | PR 2 | E2 |
| 4 | Distance comparators: semver (npm, Cargo, Go), PEP 440, Maven; Go pseudo-versions; reasons for `unknown` | PR 4 | PR 3 | E2, E3 |
| 5 | Go newer-major-module check; offline test (unreachable base URL → `not_evaluated`) | PR 5 | PR 3 | E3, Offline |
| 6 | API fields on `/dependencies`; API tests | PR 6 | PR 4 | E12 |
| 7 | endoflife.date snapshot + product matching by PURL identifier and runtime name; `no_lifecycle_source`, `runtime_not_in_sbom` | PR 7 | PR 2 | E5, E8 |
| 8 | Cycle selection, OS cycle from distro, EOL API fields, per-SBOM "runs EOL" flag | PR 8 | PR 7 | E5, E8 |
| 9 | UI: Latest/Behind columns, distance and EOL filters, dashboard count; Playwright test | PR 9 | PR 6, PR 8 | — |
| 10 | Refresh scheduling (TTL per kind), failure reasons surfaced; integration test on compose stack; docs | PR 10 | PR 2 | E13 |
| 11 | Optional, if agreed: #529 versionbatch pass for all versions (`publishedAt`, `isDeprecated`, provenance presence) | PR 11 | PR 2 | E4, E6 |
| 12 | Optional, if agreed: #516 design note + hash column proposal, or buffer for review rounds; final report | PR 12 / report | — | E7 |

## Buffers and risks

| Risk | Mitigation |
|---|---|
| Schema discussion takes longer than week 2 | Start PR 3 against an in-memory cache interface; swap storage later |
| deps.dev rate limits on large fleets | Batching and the existing token bucket; TTL avoids repeated lookups |
| Review rounds longer than planned | Week 12 is buffer; optional goals move out first |
| UI scope grows | Columns and filters only; no new visualisations without request |

Hours are not split per PR here because review latency, not coding, is the
likely bottleneck; the mentor can re-order any row.
