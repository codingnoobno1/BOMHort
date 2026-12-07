# Finding: unknown SBOM id returns 200 on `/vulnerabilities` (failed E13 control)

**Status: potential API semantics issue for maintainer guidance. Not fixed,
not reported upstream.**

## Observation
Run [47882296855](https://github.com/codingnoobno1/BOMHort/actions/runs/47882296855),
attempts 1 and 2, `probe_bomhort.py`
([line 94](https://github.com/codingnoobno1/BOMHort/blob/f0f390d2d7714b4804a8d690cac94169ef0321b8/hack/experiments/security-intel/probe_bomhort.py#L94)):

```
GET /api/v1/sboms/00000000-0000-4000-8000-000000000000/vulnerabilities
-> HTTP 200
```

The id is a well-formed UUID that was never ingested. The response status
was recorded (`control_unknown_sbom_http: 200`); the body was saved as
`raw/control-unknown-sbom.json` in the `e11-e13-stack` artifact, which has
not been inspected. From the handler code (below) the body is the encoding
of an empty list, `[]`.

## Source (commit `6bce529`)
[`backend/cmd/api-gateway/vuln_filter.go:237`](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/backend/cmd/api-gateway/vuln_filter.go#L237-L280)
`sbomVulnerabilitiesHandler`:

1. L240: rejects a malformed id with 400.
2. L244–268: parses filters.
3. L269: [`QuerySBOMVulnerabilities`](https://github.com/codingnoobro1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/backend/internal/clickhouse/queries_search.go#L40)
   runs the findings query; it has no existence check and never returns
   `ErrSBOMNotFound`, so an unknown id yields no rows.
4. L279: `writeJSON(w, http.StatusOK, vulns)`.

The route is registered in
[`main.go:432`](https://github.com/codingnoobro1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/backend/cmd/api-gateway/main.go#L432),
next to two handlers that **do** distinguish the cases:

| Route | Unknown id | Source |
|---|---|---|
| `/sboms/{id}/dependencies` | 404 `SBOM not found` (`clickhouse.ErrSBOMNotFound`) | [main.go:388–406](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/backend/cmd/api-gateway/main.go#L388-L406) |
| `/sboms/{id}/detail` | 404, with a comment explaining why | [main.go:409–429](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/backend/cmd/api-gateway/main.go#L409-L429) |
| `/sboms/{id}/vulnerabilities` | 200 `[]` | vuln_filter.go:237 |

The 404 behaviour of `/dependencies` and `/detail` is from reading the
source; the CI control only called `/vulnerabilities`.

## Why it matters for dependency intelligence
An empty vulnerability list for an SBOM that does not exist is
indistinguishable from "this SBOM has no vulnerabilities". It is the same
pattern the evidence-state design is meant to prevent: a failed lookup
presented as a clean result.

## Distinguishing intentional empty from unknown

| Case | Current response | Possible response |
|---|---|---|
| SBOM exists, no findings | 200 `[]` | 200 `[]` |
| SBOM exists, filters exclude all | 200 `[]` | 200 `[]` |
| SBOM id never ingested | 200 `[]` | 404 (as `/detail`) |

It may be intentional (for example to avoid an extra query, or for UI
convenience), which is why this is a question, not a bug report.

## Proposed next step
Ask maintainers whether `/vulnerabilities` should return 404 for an unknown
id like `/detail` and `/dependencies`. Any change would be a separate,
small PR with a handler test, only after their answer.
