# Finding: unknown SBOM id returns 200 on `/vulnerabilities` and `/licenses` (failed E13 control)

**Status: potential API-semantics issue for maintainer guidance. Not fixed,
not reported upstream. Production behaviour is unchanged.**

## Observation
The E13 control failed in all four phase 2 runs
([47882296855](https://github.com/codingnoobno1/BOMHort/actions/runs/47882296855) attempts 1 and 2,
[47914343201](https://github.com/codingnoobno1/BOMHort/actions/runs/47914343201),
[47922156059](https://github.com/codingnoobno1/BOMHort/actions/runs/47922156059)).
From commit `592e52a`,
[`probe_bomhort.py`](https://github.com/codingnoobno1/BOMHort/blob/592e52a7b22743925c95d299b95e61cfd67ef782/hack/experiments/security-intel/probe_bomhort.py)
records status, content type and body for four routes with a well-formed
UUID that was never ingested, plus an existing SBOM without findings as
contrast. Evidence from run 47922156059 (`raw/control-unknown-sbom.json` in
the `e11-e13-stack` artifact; values as printed in the job summary):

| Request | Status | Content-Type | Body |
|---|---|---|---|
| `GET /api/v1/sboms/00000000-0000-4000-8000-000000000000/vulnerabilities` | **200** | application/json | `[]` |
| `GET /api/v1/sboms/00000000-0000-4000-8000-000000000000/licenses` | **200** | application/json | `[]` |
| `GET /api/v1/sboms/00000000-0000-4000-8000-000000000000/dependencies` | 404 | application/json | `{"error":"SBOM not found"}` |
| `GET /api/v1/sboms/00000000-0000-4000-8000-000000000000/detail` | 404 | application/json | `{"error":"SBOM not found"}` |
| `GET /api/v1/sboms/ce2e2558-063f-5be0-b471-84845e65e931/vulnerabilities` (exists: `bomhort-ui.cdx.json`, no findings) | 200 | application/json | `[]` |

The first and last rows are byte-identical responses for "does not exist"
and "exists, no findings".

## Source (commit `6bce529`, production code identical to upstream `82e3301`)

| Route | Handler | Existence check |
|---|---|---|
| `/vulnerabilities` | [`vuln_filter.go:237–280`](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/backend/cmd/api-gateway/vuln_filter.go#L237-L280) `sbomVulnerabilitiesHandler`: L240 rejects malformed ids (400), L269 calls [`QuerySBOMVulnerabilities`](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/backend/internal/clickhouse/queries_search.go#L40), which never returns `ErrSBOMNotFound`; L279 writes 200 | none |
| `/licenses` | [`main.go:485–498`](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/backend/cmd/api-gateway/main.go#L485-L498): `QuerySBOMLicenses`, any error → 500, otherwise 200 | none |
| `/dependencies` | [`main.go:388–406`](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/backend/cmd/api-gateway/main.go#L388-L406): `clickhouse.ErrSBOMNotFound` → 404 | yes |
| `/detail` | [`main.go:409–429`](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/backend/cmd/api-gateway/main.go#L409-L429): `ErrSBOMNotFound` → 404, with a comment on why | yes |

## Why it matters for dependency intelligence
An empty list for an SBOM that does not exist is indistinguishable from
"this SBOM has no vulnerabilities / no licenses". It is the pattern the
evidence-state design is meant to prevent: a failed lookup presented as a
clean result.

## Distinguishing intentional empty from unknown

| Case | Current response | Possible response |
|---|---|---|
| SBOM exists, no findings | 200 `[]` | 200 `[]` |
| SBOM exists, filters exclude all | 200 `[]` | 200 `[]` |
| SBOM id never ingested | 200 `[]` | 404, as `/detail` and `/dependencies` already do |

It may be intentional (for example to avoid an extra query, or for UI
convenience), which is why this is a question, not a bug report.

## Proposed next step
Ask maintainers whether `/vulnerabilities` and `/licenses` should return 404
for an unknown id like `/detail` and `/dependencies`. Any change would be a
separate, small PR with handler tests, only after their answer.
