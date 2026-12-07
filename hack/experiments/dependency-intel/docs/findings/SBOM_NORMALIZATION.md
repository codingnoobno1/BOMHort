# Finding: SBOM normalisation (file records vs package records)

## Observation
[E12](../experiments/E12_BOMHORT_API_INTEGRATION.md): of 17,625 component
records returned by `/api/v1/sboms/{id}/dependencies` for 17 SBOMs, 12,723
have no version and 12,771 no license. The four Syft CycloneDX SBOMs
contribute 13,845 records; the Syft SPDX, Trivy CycloneDX and Trivy SPDX
SBOMs of the same images contribute 236–305 each.

| Image | Syft CDX | Syft SPDX | Trivy CDX | Trivy SPDX |
|---|---:|---:|---:|---:|
| node 16 | 3,507 | 305 | 304 | 305 |
| node 18 | 3,488 | 295 | 294 | 295 |
| node 22 | 3,477 | 289 | 288 | 289 |
| node 24 | 3,373 | 237 | 236 | 237 |

The license-source field reports 12,731 records as `no-purl`.

## Interpretation (provisional)
The ~3,200 extra records per Syft CycloneDX SBOM, combined with 12,731
records without a PURL, indicate that BOMHort ingests Syft's CycloneDX
`file` components (or similar non-package entries) as dependency records.
Those records have no version by nature. Counting them as "missing
versions" would overstate a gap BOMHort does not have.

**Not yet confirmed:** the per-record data (`signals.csv`, `raw/deps-*.json`
in the `e11-e13-stack` artifact, retained until 2027-03-07) has not been
inspected, and Syft's generator configuration was the default. The
CycloneDX import path in BOMHort was not traced for component `type`
handling.

## Categories to separate before any percentage is quoted

| Category | How to identify | Count |
|---|---|---|
| File records | CycloneDX `type: file`, no PURL | pending |
| Package records | has PURL | pending (≈ 17,625 − 12,731 = 4,894 by the `no-purl` count) |
| Runtime records | name/PURL rule from E8 | 8 SBOMs contain one (Syft) |
| Valid PURLs | parseable `pkg:` | pending |
| Unique package versions | dedup `purl` across SBOMs | pending |
| Components with exact version | non-empty, not a range | ≈ 4,902 (`installed_version` available) |
| Needs identity enrichment | package without version or PURL | pending |

## Next step
Download the `e11-e13-stack` artifact (needs the repository owner's
approval) and compute the table from `signals.csv`. Then decide with
maintainers whether file components should be filtered at ingestion or
only at display.

## Relevance
Any dependency-intelligence pass must run on package records with a PURL;
otherwise coverage figures are diluted by records that can never have a
version, latest version or lifecycle.
