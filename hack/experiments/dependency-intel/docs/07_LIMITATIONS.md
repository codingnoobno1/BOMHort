# 07 Limitations and pending verification

## Data and time
- One day of data (2026-12-07). deps.dev, registries, endoflife.date, OSV
  and the Trivy DB change daily.
- The E1 corpus is fetched live from the GitHub dependency graph and is not
  commit-pinned (4,971 vs 4,973 PURLs between runs).
- `pilot.py` fixes "today" at 2026-12-07 for age figures.

## Scope
- E1–E6: one SBOM generator (GitHub dependency graph), 12 repositories.
- E7: npm only; CI ran it on BOMHort's UI lockfile only. Lockfile hashes
  come from the registry, so 402/402 shows feasibility, not prevalence.
- E8: one runtime (Node.js), one OS family; default settings plus three generator variants (S4);
  runtime identity searched in PURL, name, CPE, properties and every field.
- E9: one lockfile, maintained with Dependabot; not a population estimate.
- E10/E11: raw, untriaged; passive DAST only.
- E12: tested endpoints only (`/sboms`, `/dependencies`, `/vulnerabilities`,
  `/detail`, `/licenses`).

## Method
- Version distance uses a numeric (major, minor, patch) comparison and
  deps.dev's default version as "latest"; no per-ecosystem comparators yet.
- E6 samples with caps; positive cases in the live corpus are rare (5 of
  1,708), so positive agreement rests mostly on 7 positive controls.
- Scanner disagreements are not ground truth.

## Evidence handling
- Results come from CI **job summaries**. Artifacts (`signals.csv`, raw API
  responses, per-finding CSVs) were not downloaded.
- Attempt 1 of run 47882296855 no longer lists its artifacts; its summary
  remains readable.

## Pending or not verified

| Item | State | What would resolve it |
|---|---|---|
| 690 npm provenance / 40 PyPI attestation records | **checked in CI** ([48363895470](https://github.com/codingnoobno1/BOMHort/actions/runs/48363895470)): 689 / 40 | quote 689, not 690 |
| "4,379 of 4,487 with publishedAt" | contradicted by CI | Use R2 figures |
| Five-repository E7 corpus | **run in CI** ([48363895470](https://github.com/codingnoobno1/BOMHort/actions/runs/48363895470)): 2,611 of 2,611 hashes verified, 137 without a hash; the reported 3,894 entry count is not printed | — |
| Cause of 12,723 versionless records | **resolved** (S4): Syft CycloneDX file components ingested as records | — |
| Body of the unknown-SBOM response | **resolved** (S4): `[]` on `/vulnerabilities` and `/licenses`, 404 JSON on `/dependencies` and `/detail` | — |
| Trivy runtime identity via CPE/properties | **resolved** (S4): absent in all Trivy SBOMs; only in Trivy JSON image `ENV` | — |
| 132 verified attestations vs 220 with attestation metadata | **open** (S4) | Inspect `npm-audit-signatures.txt` in `e9-frontend` |
| `npm outdated --all` entries without installed version (170) | **open** (S4) | Match entries against installed packages |
| Attested vs declared repository (E7) | **local** (L1): 218 / 218 match | CI confirmation |
| OCI/containerd/client-go/Sigstore/in-toto techniques | not inspected | Read before implementation |
| Committed state of exp01 E6/E7 code | committed in `aebfd60`; CI run R6 read: full-corpus E6 and E7 results; R3 to R5 result values not read | see [RUN_INDEX](evidence/RUN_INDEX.md) |
| Fork visibility | returned 404 from 2026-12-08; reachable again on 2026-12-09 | none; re-check links before sending |
