# 04 Capability gap analysis

"Before" is BOMHort at [`6bce529`](https://github.com/codingnoobno1/BOMHort/tree/6bce5290ded00cc9a855579d38d1a8d0d4d71471)
as observed in E12 and read in the source. "After" is the proposal; nothing in
the "after" column exists yet.

## Signal matrix

| Signal | Before: stored | Before: API | E12 observed state (17,625 component records) | Experiment evidence that a source can answer it | After (proposed) |
|---|---|---|---|---|---|
| Installed version | yes | yes | 4,890 of 4,894 package records (99.92%); 12,719 of the 12,731 records without a PURL are Syft CycloneDX file entries ([SBOM_NORMALIZATION](findings/SBOM_NORMALIZATION.md)) | — | unchanged |
| Known vulnerabilities | yes | yes | 168 with a finding, 17,457 none | — | unchanged |
| License | yes | yes | 4,854 of 4,894 package records (99.18%) | — | unchanged |
| Latest stable version | no (computed transiently for licenses) | no | no API key matched | E2: definite answer for 97% npm, 85% Cargo, 83% Go, 69% PyPI, 29% Maven, 16% NuGet unique PURLs | stored per package with source and `fetched_at` |
| Version distance | no | no | no API key matched | E2, E3, E9 | computed on read, with reason for `unknown` |
| Lifecycle (EOL) | no | no | no API key matched | E5 (28 of 4,973 PURLs matched), E8 (runtimes, if in SBOM) | per runtime/OS/framework component |
| Publication status | no | no | no API key matched | E4 (40 deprecated), E6 (agreement with registries) | optional (#529) |
| Artifact digest consistency | no (package checksums not stored) | no | only `image_digest`, an image-level value | E7 (npm only): metadata comparison and SHA-512 computed from tarballs, 402/402 | optional (#516), needs schema change |
| Provenance availability | no | no | no API key matched | E4 (`slsaProvenances`, `attestations`), E7 (npm vs deps.dev) | optional (#516) |
| Provenance verification | no | no | — | E9: `npm audit signatures` verified 132 attestations (npm CLI, npm only) | not proposed for the 12 weeks |
| Evidence freshness | `fetched_at` in license cache only, unused on load | no | — | E13 stale-cache control failed in the pilot cache | `fetched_at` + `expires_at` + refresh failure reason |
| Unknown vs not evaluated | license sources only | partly | unknown SBOM → 200 `[]` on `/vulnerabilities` and `/licenses` | Offline regression: 83/83 `not_evaluated` | explicit state per signal |

## State vocabulary used throughout

| State | Meaning | Example |
|---|---|---|
| `available` | A value was obtained | latest = 5.3.0 |
| `negative` | The check ran and found nothing | not deprecated |
| `missing` | The check cannot run for this component | no version in SBOM |
| `not_evaluated` | The check could not complete (timeout, 429, 5xx, refused) | deps.dev unreachable |
| `unsupported` | No source covers this ecosystem | `pkg:githubactions` for E2 |
| `stale` (proposed) | Value present but past `expires_at` and refresh failed | cache served after outage |

The core risk is collapsing `not_evaluated` or `missing` into `negative`. The
offline regression and the two failed E13 controls are about exactly this.
