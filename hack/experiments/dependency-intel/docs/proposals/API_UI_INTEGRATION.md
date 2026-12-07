# Proposal: API and UI integration

## Principle: separate signals, no combined score
Each signal answers a different question and can be unknown independently.
Folding them into one score would hide `not_evaluated` behind a number.

```mermaid
flowchart TB
  C[component row] --> V[version freshness<br/>latest, distance, state]
  C --> L[lifecycle<br/>product, cycle, eol date, state]
  C --> P[publication<br/>published_at, deprecated kind, state]
  C --> I[integrity<br/>hash state]
  C --> PR[provenance<br/>available: npm / deps.dev, state]
```

## API shape (sketch)
Added to each element of `GET /api/v1/sboms/{id}/dependencies`; existing
fields unchanged:

```json
{
  "name": "typescript", "version": "6.0.3", "purl": "pkg:npm/typescript@6.0.3",
  "version_intel": {"latest": "7.0.2", "distance": "major", "state": "available",
                    "source": "depsdev", "fetched_at": "2026-12-07T15:20:00Z", "stale": false},
  "lifecycle": {"state": "no_lifecycle_source"},
  "publication": {"state": "negative", "published_at": "…", "deprecated": false},
  "integrity": {"state": "verified"},
  "provenance": {"state": "available", "npm": true, "depsdev": true}
}
```

The example values for `typescript` are from E9; the JSON shape is a
proposal. Optional signals (#529, #516) appear only if those goals are
accepted.

## Explicit-state requirements
- Unknown SBOM id → 404 on every `/sboms/{id}/…` route; today `/vulnerabilities`
  and `/licenses` return 200 `[]` (pending maintainer answer, [NONEXISTENT_SBOM_API](../findings/NONEXISTENT_SBOM_API.md)).
- `not_evaluated` and `stale` visible in the UI, never rendered as a green
  "up to date".

## UI
- Dependencies table: "Latest" and "Behind" columns, filter by distance and
  by EOL state.
- Dashboard: count of components running EOL runtimes/frameworks (#510).
- The UI follows the repository's frontend rules (Angular sanitisation,
  no new dependencies without approval).

## MCP server
Read-only exposure through the existing API client is possible later; the
MCP server must not get database access or write tools (repository rule).
