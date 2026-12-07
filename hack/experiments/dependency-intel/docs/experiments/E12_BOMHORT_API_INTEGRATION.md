# E12 BOMHort API integration

## Research question
After ingesting the SBOMs generated in E8 and E9, which of nine signals does
BOMHort's running read API expose per component?

## Motivation
Tests H4 against the running system rather than the source alone, and
establishes the "before" state for the proposals.

## Existing implementation
[`/api/v1/sboms`](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/backend/cmd/api-gateway/main.go#L232),
[`/dependencies`](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/backend/cmd/api-gateway/main.go#L388),
[`/vulnerabilities`](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/backend/cmd/api-gateway/vuln_filter.go#L237),
[`/detail`](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/backend/cmd/api-gateway/main.go#L409).

## Hypothesis
Installed version, vulnerabilities and license are exposed; latest version,
distance, lifecycle, publication status, digest consistency and provenance
are not.

## Test environment
As [E11](E11_DYNAMIC_ANALYSIS.md): disposable compose stack on the runner,
run [47882296855](https://github.com/codingnoobno1/BOMHort/actions/runs/47882296855)
attempts 1 and 2, [47914343201](https://github.com/codingnoobno1/BOMHort/actions/runs/47914343201),
and [47922156059](https://github.com/codingnoobno1/BOMHort/actions/runs/47922156059)
(`592e52a`; record kinds, document inventory, unknown-id evidence on four
routes; stack job 21:29–21:38 UTC, 2026-12-07). BOMHort used its default
native parsers (`USE_PROTOBOM` unset), dispatched in
[`sbom/parse.go`](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/backend/internal/sbom/parse.go#L120-L143).
17 SBOMs ingested: 16 from E8 (4 images × Trivy/Syft ×
CycloneDX/SPDX) and `bomhort-ui.cdx.json` from E9.

## Methodology
[`probe_bomhort.py`](https://github.com/codingnoobno1/BOMHort/blob/f0f390d2d7714b4804a8d690cac94169ef0321b8/hack/experiments/security-intel/probe_bomhort.py):

1. List SBOMs; for each call `/dependencies`, `/vulnerabilities`, `/detail`
   and save every response.
2. Per component record the state of each signal: `available`, `negative`,
   `missing`, `unsupported`, `failed_lookup`, `needs_manual_review`.
3. A signal is `unsupported` only if **no key in any response** matches a
   pattern for it (e.g. `latest`, `eol|lifecycle`, `deprecat|yank`,
   `checksum|hash|digest`, `provenance|attest`). A matching key makes the
   signal `needs_manual_review`.
4. Negative control: `GET /api/v1/sboms/00000000-0000-4000-8000-000000000000/vulnerabilities`
   must return 404 or 400. From `592e52a` the probe also records status,
   content type and body for `/dependencies`, `/detail` and `/licenses`, and
   for an existing SBOM without findings as contrast.
5. From `592e52a`, each record gets a kind (`package_with_purl` / `no_purl`),
   and [`sbom_inventory.py`](https://github.com/codingnoobno1/BOMHort/blob/592e52a7b22743925c95d299b95e61cfd67ef782/hack/experiments/security-intel/sbom_inventory.py)
   counts each ingested document before BOMHort sees it.

## Positive and negative controls
Unknown SBOM id → expected 404, observed **200** on `/vulnerabilities` (failed
in all four runs); see [findings/NONEXISTENT_SBOM_API.md](../findings/NONEXISTENT_SBOM_API.md).

## Reproduction commands
See [E11](E11_DYNAMIC_ANALYSIS.md); `run_stack.sh` runs the probe.

## Results (identical counts in all four runs)

SBOMs 17; component records 17,625.

| Source file | Components | Vuln findings |
|---|---:|---:|
| syft-node16/18/22/24.cdx.json | 3,507 / 3,488 / 3,477 / 3,373 | 57 / 56 / 51 / 28 |
| syft-node16/18/22/24.spdx.json | 305 / 295 / 289 / 237 | 57 / 56 / 51 / 28 |
| trivy-node16/18/22/24.cdx.json | 304 / 294 / 288 / 236 | 57 / 56 / 51 / 28 |
| trivy-node16/18/22/24.spdx.json | 305 / 295 / 289 / 237 | 57 / 56 / 51 / 28 |
| bomhort-ui.cdx.json | 406 | 0 |

| Signal | Available | Negative | Missing | Unsupported | Needs review |
|---|---:|---:|---:|---:|---:|
| installed_version | 4,902 | 0 | 12,723 | 0 | 0 |
| known_vulnerabilities | 168 | 17,457 | 0 | 0 | 0 |
| license | 4,854 | 0 | 12,771 | 0 | 0 |
| latest_stable_version | 0 | 0 | 0 | 17,625 | 0 |
| version_distance | 0 | 0 | 0 | 17,625 | 0 |
| lifecycle_status | 0 | 0 | 0 | 17,625 | 0 |
| publication_status | 0 | 0 | 0 | 17,625 | 0 |
| artifact_digest_consistency | 0 | 0 | 0 | 0 | 17,625 |
| provenance_availability | 0 | 0 | 0 | 17,625 | 0 |

The only key matching a digest pattern was `image_digest` (from `/detail`).
It is an image-level value per SBOM
([migration 032](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/db/migrations/032_image_identity.up.sql)),
present for 12 of 17 SBOMs, and changed between attempts because the
fixture images were rebuilt. It is not a per-package artifact digest.

### The 12,723 records without a version (resolved in run 47922156059)

| Record kind | Count |
|---|---:|
| All component records | 17,625 |
| Records without a PURL | 12,731 |
| of which carry a version anyway | 12 |
| **Package records (with a PURL)** | **4,894** |
| with a version | 4,890 (99.92%) |
| with a license | 4,854 (99.18%) |
| Unique package identities (PURL without qualifiers) | 1,135 (402 from the UI SBOM) |
| Runtime components | 8 (one per Syft SBOM) |

The records without a PURL are the CycloneDX `type: file` components of the
four Syft CycloneDX SBOMs (3,202 + 3,193 + 3,188 + 3,136 = 12,719 file
records). The API returned exactly as many records as each document has
top-level components, for all 17 SBOMs. Cause and generator comparison:
[findings/SBOM_NORMALIZATION.md](../findings/SBOM_NORMALIZATION.md).

### Corrected capability matrix (package records, 4,894)

| Signal | Status in API | Coverage of package records |
|---|---|---|
| installed_version | exposed | 4,890 of 4,894 |
| known_vulnerabilities | exposed | answered for all |
| license | exposed | 4,854 of 4,894 |
| latest_stable_version, version_distance | not exposed | 0 |
| lifecycle_status | not exposed | 0 |
| publication_status | not exposed | 0 |
| artifact_digest_consistency | not exposed (only image-level `image_digest`) | 0 |
| provenance_availability | not exposed | 0 |

File records are not counted as missing dependency versions.

## Failed controls
Unknown SBOM id → 200 `[]` on `/vulnerabilities` (and on `/licenses`, recorded
from run 47922156059); 404 on `/dependencies` and `/detail`.

## Interpretation
H4 holds for the tested endpoints. BOMHort keeps versions for 99.92% of
package records; the large missing-version count came from file records that
the CycloneDX parser ingests as components.

## Limitations
- Keys were matched by pattern and reviewed by hand; packages search was not
  called.
- One ingestion configuration (default `.env.example`).

## Proposed production contribution
See [proposals/API_UI_INTEGRATION.md](../proposals/API_UI_INTEGRATION.md).

## Related issues
#509, #510, #529, #516.
