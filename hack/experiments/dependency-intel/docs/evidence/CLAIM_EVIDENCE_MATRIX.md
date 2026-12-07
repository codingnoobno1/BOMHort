# Claim–evidence matrix

Verification status:
- **CI-verified (summary):** read from the GitHub Actions job summary of the
  listed run by the documentation author on 2026-12-07.
- **Source-verified:** read in the source at the pinned commit.
- **Not verified:** reported earlier, no supporting evidence inspected.
- **Pending:** the experiment has not run in CI.

Run links: R1 = [47843041040](https://github.com/codingnoobro1/BOMHort/actions/runs/47843041040) (`27a771c`),
R2 = [47851221517](https://github.com/codingnoobro1/BOMHort/actions/runs/47851221517) (`6bce529`),
S1/S2 = [47882296855](https://github.com/codingnoobro1/BOMHort/actions/runs/47882296855) attempt 1/2 (`f0f390d`).
Artifacts are not inspected unless stated; summary values are what the run printed.

| Claim | Exp. | Numerator | Denominator | Source commit | CI run | Artifact / path | Status | Limitation |
|---|---|---:|---:|---|---|---|---|---|
| Corpus: 12 SBOMs, 9,598 component entries | E1 | 9,598 | 12 SBOMs | 6bce529 | R2 | exp01-live-results | CI-verified (summary) | live dependency graph, not commit-pinned |
| Unique PURLs | E1 | 4,973 | — | 6bce529 | R2 | same | CI-verified (summary) | R1 had 4,971 |
| PURLs reaching existing GetPackage path | E1 | 248 | 4,973 PURLs | 6bce529 | R2 | same | CI-verified (summary) | gate definition from source |
| npm definite distance | E2 | 2,556 | 2,627 npm PURLs | 6bce529 | R2 | same | CI-verified (summary) | deps.dev default as "latest" |
| NuGet definite distance | E2 | 12 | 73 NuGet PURLs | 6bce529 | R2 | same | CI-verified (summary) | 61 lack a version |
| Go modules with stable newer major module | E3 | 33 | 845 modules probed | 6bce529 | R2 | same | CI-verified (summary) | `/v(N+1)` only |
| Versions with `publishedAt` | E4 | 4,381 | 4,489 versions requested | 6bce529 | R2 | same | CI-verified (summary) | — |
| Deprecated versions (deps.dev) | E4 | 40 | 4,489 versions requested | 6bce529 | R2 | same | CI-verified (summary) | — |
| "4,379 of 4,487 with publication timestamps" | E4 | 4,379 | 4,487 | — | — | — | **Not verified**; contradicted by R1 (882/4,487) and R2 (4,381/4,489) | superseded |
| 690 npm provenance / 40 PyPI attestation records | E4 | 690 / 40 | unknown | — | — | possibly in exp01-live-results | **Not verified** | not printed in any summary |
| PURLs matched to endoflife.date | E5 | 28 | 4,973 PURLs | 6bce529 | R2 | same | CI-verified (summary) | library-heavy corpus |
| E6 versions compared, no disagreement | E6 | 1,708 | 1,708 sampled versions | 6bce529 | R2 | same | CI-verified (summary) | sampling caps |
| Go disagreements (module deprecation) | E6 | 3 | 248 Go versions | 27a771c | R1 | exp01-live-results | CI-verified (summary) | native check then lacked `// Deprecated:` |
| Registry status control cases pass | E6/E13 | 12 | 12 cases (24 checks) | f0f390d | S1, S2 | security-intel-report | CI-verified (summary) | 1–4 cases per ecosystem |
| BOMHort UI hashes verified | E7 | 402 | 402 packages | f0f390d | S1, S2 | e9-frontend | CI-verified (summary) | lockfile-derived hashes |
| Tamper control detected | E7 | 1 | 1 | f0f390d | S1, S2 | e9-frontend | CI-verified (summary) | — |
| npm attested, deps.dev not | E7 | 2 | 402 packages | f0f390d | S1, S2 | e9-frontend | CI-verified (summary) | — |
| Five npm SBOMs, 3,894 component entries | E7 | 3,894 | 5 SBOMs | uncommitted | — | — | **Pending** | local run only |
| Offline lookups all `not_evaluated` | Offline | 83 | 83 lookups | 6bce529 | R1, R2 | exp01-airgap-results | CI-verified (summary) | deps.dev only blocked |
| Images built and reporting exact Node version | E8 | 4 | 4 images | f0f390d | S1, S2 | e8-runtime | CI-verified (summary) | — |
| Syft SBOMs naming exact runtime | E8 | 8 | 8 SBOMs (4 images × 2 formats) | f0f390d | S1, S2 | e8-runtime | CI-verified (summary) | name/PURL rule |
| Trivy SBOMs naming exact runtime | E8 | 0 | 8 SBOMs | f0f390d | S1, S2 | e8-runtime | CI-verified (summary) | CPE/properties not checked |
| Node 16 and 18 EOL | E8 | 2 | 4 majors | f0f390d | S1, S2 | e8-runtime | CI-verified (summary) | official schedule |
| Node 16 image: 7 critical, 105 high | E8 | 7 / 105 | 1 image | f0f390d | S1, S2 | e8-runtime | CI-verified (summary) | OS + bundled npm, not Node itself |
| Node 24 image: 1 critical, 42 high | E8 | 1 / 42 | 1 image | f0f390d | S1, S2 | e8-runtime | CI-verified (summary) | as above |
| UI installed packages / direct | E9 | 402 / 18 | — | f0f390d | S1, S2 | e9-frontend | CI-verified (summary) | — |
| UI vulnerabilities (npm audit, Trivy) | E9 | 0 | 402 packages | f0f390d | S1, S2 | e9-frontend | CI-verified (summary) | advisory DB of run date |
| UI packages behind deps.dev default | E9 | 211 | 402 packages (52.49%) | f0f390d | S1, S2 | e9-frontend | CI-verified (summary) | not from `npm outdated` |
| UI packages a major version behind | E9 | 53 | 402 packages | f0f390d | S1, S2 | e9-frontend | CI-verified (summary) | — |
| UI packages minor or patch behind | E9 | 158 | 402 packages | f0f390d | S1, S2 | e9-frontend | CI-verified (summary) | — |
| UI publication-status comparisons | E9/E6 | 403 | 403 versions | f0f390d | S1, S2 | e9-frontend | CI-verified (summary) | 403 vs 402 not broken down |
| UI deprecated packages | E9 | 0 | 402 | f0f390d | S1, S2 | e9-frontend | CI-verified (summary) | — |
| `npm outdated` covers direct deps only | E9 | — | — | f0f390d | — | run_frontend.sh | Source-verified (no `--all`) | — |
| gosec findings (H 8, M 18, L 31) | E10 | 57 | — | f0f390d | S1, S2 | e10-sast | CI-verified (summary) | unreviewed |
| Bandit / Semgrep findings | E10 | 5 / 0 | — | f0f390d | S1, S2 | e10-sast | CI-verified (summary) | Bandit on experiment scripts |
| Leading rules G104 23, G304 12, G115 8 | E10 | — | 57 | f0f390d | S1, S2 | e10-sast | CI-verified (summary) | — |
| ZAP API CORS instances | E11 | 5 / 4 / 5 | — | f0f390d, a24a430 | S1 / S2 / S3 | e11-e13-stack | CI-verified (summary) | differs between runs |
| gosec version v2.30.0 | E10 | — | — | a24a430 | S3 | — | CI-verified (summary) | earlier runs printed `dev` |
| Phase 2 results reproduce on a third run | E8–E13 | — | — | a24a430 | S3 | all S3 artifacts | CI-verified (summary) | ZAP instance counts vary |
| SBOMs ingested / component records | E12 | 17 / 17,625 | — | f0f390d | S1, S2 | e11-e13-stack | CI-verified (summary) | includes non-package records |
| Records without version | E12 | 12,723 | 17,625 | f0f390d | S1, S2 | e11-e13-stack | CI-verified (summary); cause **not verified** | likely file records |
| No API field for latest/distance/lifecycle/publication/provenance | E12 | 0 keys | all responses | f0f390d | S1, S2 | e11-e13-stack | CI-verified (summary) + source-verified | tested endpoints only |
| `image_digest` is image-level | E12 | — | — | 6bce529 | — | migration 032 | Source-verified | — |
| Controls passing | E13 | 40 | 42 | f0f390d | S1, S2 | security-intel-report | CI-verified (summary) | — |
| Stale cache served unflagged | E13 | — | — | f0f390d | S1, S2 | security-intel-report | CI-verified (summary) | pilot cache, not production |
| Unknown SBOM id → 200 on `/vulnerabilities` | E13 | — | — | f0f390d / 6bce529 | S1, S2 | e11-e13-stack | CI-verified (summary) + source-verified | body not inspected |
| `/dependencies`, `/detail` return 404 for unknown id | — | — | — | 6bce529 | — | main.go:388, 409 | Source-verified, not tested | — |
| Production cache ignores `fetched_at` on load | — | — | — | 6bce529 | — | queries_registry_cache.go:10 | Source-verified | — |
