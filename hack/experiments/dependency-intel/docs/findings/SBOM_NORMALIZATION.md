# Finding: SBOM normalisation (file records vs package records)

**Status: resolved in CI run
[47922156059](https://github.com/codingnoobno1/BOMHort/actions/runs/47922156059)
(commit `592e52a`), with the cause traced in BOMHort's source.**

## Observation
[E12](../experiments/E12_BOMHORT_API_INTEGRATION.md): of 17,625 component
records returned by `/api/v1/sboms/{id}/dependencies` for 17 SBOMs, 12,723
had no version. The four Syft CycloneDX SBOMs had ~3,500 records each; the
other formats of the same images had ~300.

## Document inventory (before BOMHort sees the files)
[`sbom_inventory.py`](https://github.com/codingnoobno1/BOMHort/blob/592e52a7b22743925c95d299b95e61cfd67ef782/hack/experiments/security-intel/sbom_inventory.py)
counts what BOMHort's native parsers turn into package rows (CycloneDX:
top-level `components[]` of every `type`; SPDX 2: `packages[]`).

| Document (node 16) | Records | `type: file` | SPDX `files[]` | Valid PURL | Exact version | Unique identities | Runtime |
|---|---:|---:|---:|---:|---:|---:|---:|
| syft CycloneDX (default) | 3,507 | **3,202** | 0 | 304 | 303 | 3,500 | 1 |
| syft CycloneDX, `SYFT_FILE_METADATA_SELECTION=none` | **305** | 0 | 0 | 304 | 303 | 298 | 1 |
| syft SPDX | 305 | 0 | **3,202** | 305 | 303 | 298 | 1 |
| trivy CycloneDX | 304 | 0 | 0 | 303 | 302 | 297 | 0 |
| trivy SPDX | 305 | 0 | 215 | 304 | 302 | 298 | 0 |

Node 18/22/24 show the same pattern (file records 3,193 / 3,188 / 3,136).

## Cause: three factors, all measured

| Factor | Evidence |
|---|---|
| **Generator configuration** | Syft's file metadata cataloguing, active with default settings, adds the file entries; setting `SYFT_FILE_METADATA_SELECTION=none` gives 305 records instead of 3,507 |
| **Format semantics** | The same 3,202 files appear in Syft's SPDX output too, but as `files[]`, separate from `packages[]`; CycloneDX has no separate list and emits them as `components[]` with `type: file` |
| **BOMHort ingestion** | The default CycloneDX parser appends every top-level component to the package arrays without looking at `type` ([`cyclonedx/parser.go:349`](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/backend/internal/cyclonedx/parser.go#L349-L364)); the SPDX parser reads only `packages[]` and additionally filters file-like packages ([`spdx/parser.go:182`](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/backend/internal/spdx/parser.go#L182), applied at L360). The API returned exactly the document's record count for all 17 SBOMs |

## Recalculated denominators (E12, 17 SBOMs)

| Category | Count |
|---|---:|
| Total component records | 17,625 |
| File records (no PURL) | 12,731 (12,719 are Syft CycloneDX `type: file`) |
| Package records (valid PURL) | 4,894 |
| Package records with exact installed version | 4,890 (99.92%) |
| Package records with license | 4,854 (99.18%) |
| Unique package identities | 1,135 |
| Runtime components | 8 (Syft SBOMs only) |
| Needing identity enrichment (package without version) | 4 |

## Consequence
- BOMHort does not lose versions: 99.92% of package records have one.
- Coverage figures for any dependency-intelligence signal must use package
  records as the denominator; file records can never have a latest version,
  lifecycle or publication status.
- Open question for maintainers: should CycloneDX `file` components be
  filtered at ingestion (as the SPDX parser already filters file-like
  packages) or kept and only excluded from package views? This experiment
  does not change parser behaviour.
