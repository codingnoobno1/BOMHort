# Claim–evidence matrix

Verification status:
- **CI-verified (summary):** read from the GitHub Actions job summary of the
  listed run by the documentation author on 2026-12-07.
- **Source-verified:** read in the source at the pinned commit.
- **Not verified:** reported earlier, no supporting evidence inspected.
- **Local (L1):** printed by a local run of `627bfae` on 2026-12-09; reproducible, not CI.
- **Pending:** the experiment has not run in CI.

Run links: R1 = [47843041040](https://github.com/codingnoobno1/BOMHort/actions/runs/47843041040) (`27a771c`),
R2 = [47851221517](https://github.com/codingnoobno1/BOMHort/actions/runs/47851221517) (`6bce529`),
S1/S2 = [47882296855](https://github.com/codingnoobno1/BOMHort/actions/runs/47882296855) attempt 1/2 (`f0f390d`), S3 = [47914343201](https://github.com/codingnoobno1/BOMHort/actions/runs/47914343201) (`a24a430`), S4 = [47922156059](https://github.com/codingnoobno1/BOMHort/actions/runs/47922156059) (`592e52a`).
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
| 690 npm provenance / 40 PyPI attestation records | E4 | 690 / 40 | unknown | — | — | — | Superseded by CI: 689 / 40 (R6 row below) | npm figure differs by one |
| PURLs matched to endoflife.date | E5 | 28 | 4,973 PURLs | 6bce529 | R2 | same | CI-verified (summary) | library-heavy corpus |
| E6 versions compared, no disagreement | E6 | 1,708 | 1,708 sampled versions | 6bce529 | R2 | same | CI-verified (summary) | sampling caps |
| Go disagreements (module deprecation) | E6 | 3 | 248 Go versions | 27a771c | R1 | exp01-live-results | CI-verified (summary) | native check then lacked `// Deprecated:` |
| Registry status control cases pass | E6/E13 | 12 | 12 cases (24 checks) | f0f390d | S1, S2 | security-intel-report | CI-verified (summary) | 1–4 cases per ecosystem |
| BOMHort UI hashes verified | E7 | 402 | 402 packages | f0f390d | S1, S2 | e9-frontend | CI-verified (summary) | lockfile-derived hashes |
| Tamper control detected | E7 | 1 | 1 | f0f390d | S1, S2 | e9-frontend | CI-verified (summary) | — |
| npm attested, deps.dev not | E7 | 2 | 402 packages | f0f390d | S1, S2 | e9-frontend | CI-verified (summary) | — |
| Five npm SBOMs, 3,894 component entries | E7 | 3,894 | 5 SBOMs | b420d77 | R6 | — | 5 SBOMs CI-verified; entry count **not verified** | summary prints unique PURLs, not entries |
| E6 full corpus: deps.dev and registry agree | E6 | 4,347 | 4,348 versions | 627bfae | L1 | local `pilot_live_corpus-github.json` | Local (L1) | 1 Go disagreement (pubsub), explained in E6 |
| E6 live NuGet deprecations agree | E6 | 2 | 12 NuGet versions | 627bfae | L1 | same | Local (L1) | small sample |
| Run 1 Go disagreements resolved by `// Deprecated:` | E6 | 3 | 3 | 627bfae | L1 | same | Local (L1) | — |
| Attested repository matches declared repository | E7 | 218 | 218 | 627bfae | L1 | same | Local (L1) | npm only |
| npm / PyPI provenance records | E4 | 689 / 40 | 2,544 npm / 108 PyPI | 627bfae | L1 | same | Local (L1) | earlier unverified "690 / 40" was one day older |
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
| `npm outdated` default reports 14 entries, `--all` 468 (170 without installed version) | E9 | 14 / 468 | 402 installed | 592e52a | S4 | e9-frontend `npm-outdated*.json` | CI-verified (summary); corrects the earlier "direct only" wording, which described the default invocation | entries not matched one by one |
| gosec findings (H 8, M 18, L 31) | E10 | 57 | — | f0f390d | S1, S2 | e10-sast | CI-verified (summary) | unreviewed |
| Bandit / Semgrep findings | E10 | 5 / 0 (8 / 0 at 592e52a) | — | f0f390d, 592e52a | S1-S4 | e10-sast | CI-verified (summary) | Bandit scans experiment scripts only; new scripts added 3 |
| Leading rules G104 23, G304 12, G115 8 | E10 | — | 57 | f0f390d | S1, S2 | e10-sast | CI-verified (summary) | — |
| ZAP API CORS instances | E11 | 5 / 4 / 5 | — | f0f390d, a24a430 | S1 / S2 / S3 | e11-e13-stack | CI-verified (summary) | differs between runs |
| gosec version v2.30.0 | E10 | — | — | a24a430 | S3 | — | CI-verified (summary) | earlier runs printed `dev` |
| Phase 2 results reproduce on a third run | E8–E13 | — | — | a24a430 | S3 | all S3 artifacts | CI-verified (summary) | ZAP instance counts vary |
| SBOMs ingested / component records | E12 | 17 / 17,625 | — | f0f390d | S1, S2 | e11-e13-stack | CI-verified (summary) | includes non-package records |
| Records without version are file records | E12 | 12,731 no-PURL (12,719 Syft CDX `type: file`) | 17,625 records | 592e52a | S4 | e11-e13-stack, e8-runtime `sbom_inventory.csv` | CI-verified (summary) + source-verified (cyclonedx/parser.go:349) | — |
| No API field for latest/distance/lifecycle/publication/provenance | E12 | 0 keys | all responses | f0f390d | S1, S2 | e11-e13-stack | CI-verified (summary) + source-verified | tested endpoints only |
| `image_digest` is image-level | E12 | — | — | 6bce529 | — | migration 032 | Source-verified | — |
| Controls passing | E13 | 40 | 42 | f0f390d | S1, S2 | security-intel-report | CI-verified (summary) | — |
| Stale cache served unflagged | E13 | — | — | f0f390d | S1, S2 | security-intel-report | CI-verified (summary) | pilot cache, not production |
| Unknown SBOM id → 200 on `/vulnerabilities` | E13 | — | — | f0f390d … 592e52a | S1-S4 | e11-e13-stack | CI-verified (summary) + source-verified; body `[]` shown in S4 summary | — |
| `/dependencies`, `/detail` return 404 for unknown id; `/vulnerabilities`, `/licenses` return 200 `[]` | E12/E13 | — | 4 routes | 592e52a / 6bce529 | S4 | e11-e13-stack `raw/control-unknown-sbom.json` | CI-verified (summary) + source-verified | — |
| Production cache ignores `fetched_at` on load | — | — | — | 6bce529 | — | queries_registry_cache.go:10 | Source-verified | — |
| Package records with a version | E12 | 4,890 | 4,894 package records (99.92%) | 592e52a | S4 | e11-e13-stack `signals.csv` | CI-verified (summary) | — |
| Package records with a license | E12 | 4,854 | 4,894 package records (99.18%) | 592e52a | S4 | same | CI-verified (summary) | — |
| Unique package identities | E12 | 1,135 | — | 592e52a | S4 | same | CI-verified (summary) | — |
| Syft CDX without file cataloguing | E8 | 305 | 3,507 default (node 16) | 592e52a | S4 | e8-runtime `sbom-variants/` | CI-verified (summary) | default config compared with one variant |
| Trivy SBOMs carry the Node.js version nowhere (default and comprehensive) | E8 | 0 | 16 documents | 592e52a | S4 | e8-runtime `identity.json` | CI-verified (summary) | Trivy 0.77.0 only |
| Image vulnerabilities attributed to the Node.js runtime | E8 | 0 | 452 / 381 / 296 / 273 per image | 592e52a | S4 | e8-runtime `vuln_attribution.csv` | CI-verified (summary) | runtime not identified by Trivy, so not ruled out |
| Behind per deps.dev confirmed by npm registry, same class | E9 | 211 | 211 | 592e52a | S4 | e9-frontend `registry_validation.csv` | CI-verified (summary) + local run | — |
| `latest` dist-tag ≠ highest stable | E9 | 2 | 402 | 592e52a | S4 | same | CI-verified (summary) | — |
| Minor/patch-behind with update inside `^installed` | E9 | 134 | 158 | 592e52a | S4 | same | CI-verified (summary) | caret semantics, not declared ranges |
| Tarball SHA-512 computed independently matches lockfile and registry | E7/E9 | 402 | 402 tarballs | 592e52a | S4 | same | CI-verified (summary) | lockfile hashes come from the registry |
| `npm audit signatures`: verified signatures / attestations | E7/E9 | 285 / 132 | audited count not extracted | 592e52a | S4 | e9-frontend `npm-audit-signatures.txt` | CI-verified (summary) | 132 vs 220 available **not explained** |
| Stale-metadata reproduction test passes (gap present) | E13 | 1 | 1 test | 592e52a | S4 | e9-frontend `test_stale_cache.log` | CI-verified (summary) + local run | pilot cache only |
| Trivy DB timestamp for E8/E9 counts | E8/E9 | 2026-12-07T13:03:22Z | — | 592e52a | S4 | `trivy-version.json` | CI-verified (summary) | earlier runs did not record it |
| Five-repository hashes verified | E7 | 2,611 | 2,611 PURLs with a hash (137 without) | b420d77 | R6 | exp01-live-results | CI-verified (summary) | npm only; one run |
| Attested repository matches declared | E7 | 992 | 992 attested packages | b420d77 | R6 | same | CI-verified (summary) | — |
| E6 full corpus: versions checked, disagreements | E6 | 1 disagreement | 4,355 versions | b420d77 | R6 | same | CI-verified (summary) | 1 Go version not evaluated |
| npm / PyPI provenance records | E4 | 689 / 40 | 2,543 npm / 108 PyPI | b420d77 | R6 | same | CI-verified (summary) | — |
