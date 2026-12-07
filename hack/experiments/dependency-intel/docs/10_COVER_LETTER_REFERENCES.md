# BOMHort dependency intelligence: research references for mentors

Landing page for the mentorship application. Everything below links to a
CI run or source line; unverified items are listed as such in section 10.
Experiment code lives on fork branches and is **not** production code.

## 1. Research summary

Before proposing code for #509 and #510, I measured what public sources can
answer on real SBOMs and what BOMHort exposes today. On a 12-repository
corpus (4,973 unique PURLs), only 248 PURLs reach the one code path that
asks deps.dev for a package's default version today, because the resolvers
only run for unknown licenses. deps.dev gave a definite version distance for
97% of npm and 83% of Go PURLs, and 33 of 845 Go modules have a stable newer
major module that a same-path comparison cannot see. On BOMHort's own
frontend, npm audit and Trivy report no vulnerability for any of 402
installed packages while 211 (52.49%) are behind deps.dev's default version.
In a disposable BOMHort, no API field carries latest version, distance,
lifecycle, publication status or provenance. 40 of 42 controls passed; the
two failures — a stale cached value served without its age, and an unknown
SBOM id answered with 200 on `/vulnerabilities` — define requirements for the
design rather than results to hide.

## 2. Primary mentorship objectives
- #509 version intelligence: latest stable version, ecosystem-aware
  distance, reason for every `unknown`.
- #510 end-of-life intelligence for runtimes, OS and frameworks, with
  "runtime not in SBOM" as an explicit state.
- Evidence freshness and explicit `not_evaluated` / `stale` states.
- API and UI integration, tests and documentation.

Optional, with mentor approval: #529 publication status, #516 integrity and
provenance. Details: [02_MENTORSHIP_OBJECTIVES.md](02_MENTORSHIP_OBJECTIVES.md).

## 3. Top five supported findings

| # | Finding | Numbers | Evidence |
|---|---|---|---|
| 1 | No reported vulnerability does not mean current | BOMHort UI: 0 of 402 vulnerable (npm audit, Trivy); 211 of 402 behind (53 major, 158 minor/patch); deps.dev and the npm registry agree on all 211 | [E9](experiments/E09_FRONTEND_SECURITY_INTELLIGENCE.md), run [47882296855](https://github.com/codingnoobno1/BOMHort/actions/runs/47882296855) attempts 1–2, [47914343201](https://github.com/codingnoobno1/BOMHort/actions/runs/47914343201), [47922156059](https://github.com/codingnoobno1/BOMHort/actions/runs/47922156059) |
| 2 | Runtime EOL depends on the SBOM generator | Node 16/18/22/24 images: Syft named the exact runtime in 8 of 8 SBOMs; Trivy's SBOMs carry the version nowhere (also with `--detection-priority comprehensive`), only its JSON report's image `ENV`; Node 16 and 18 are EOL | [E8](experiments/E08_RUNTIME_IMAGE_MATRIX.md), same runs |
| 3 | The API exposes none of the intelligence signals | 17 SBOMs, 17,625 records: no key for latest, distance, lifecycle, publication, provenance; `image_digest` is image-level; 4,890 of 4,894 package records have a version (the other 12,731 records are Syft CycloneDX file entries) | [E12](experiments/E12_BOMHORT_API_INTEGRATION.md), [source](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/db/migrations/032_image_identity.up.sql) |
| 4 | Cached evidence needs an age | Planted stale default version served unflagged; production `registry_license_cache` stores `fetched_at` but never reads it | [CACHE_FRESHNESS](findings/CACHE_FRESHNESS.md), [source](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/backend/internal/clickhouse/queries_registry_cache.go#L10) |
| 5 | Publication and integrity are feasible, with limits | 4,381 of 4,489 versions have `publishedAt`, 40 deprecated; deps.dev `isDeprecated` matched registries in 24 of 24 control checks; 402 of 402 UI hashes match, including SHA-512 computed from the tarballs; tamper detected; `npm audit signatures` verified 132 attestations | [E4](experiments/E04_PUBLICATION_METADATA.md), [E6](experiments/E06_REGISTRY_STATUS.md), [E7](experiments/E07_DIGEST_CONSISTENCY.md); lockfile hashes copy the registry, so this shows feasibility only |

## 4. Existing versus missing capabilities
Full matrix: [04_CAPABILITY_GAP_ANALYSIS.md](04_CAPABILITY_GAP_ANALYSIS.md).

| Exists | Missing |
|---|---|
| Inventory (name, version, PURL, license), vulnerability matching, license resolvers with a cache, image identity | Latest version, distance, lifecycle, publication status, component digest check, provenance, evidence age and state |

## 5. Experiment index

| Id | Topic | Doc |
|---|---|---|
| E1 | SBOM corpus | [E01](experiments/E01_SBOM_CORPUS.md) |
| E2 | Latest version and distance | [E02](experiments/E02_VERSION_DISTANCE.md) |
| E3 | Go major-module blind spot | [E03](experiments/E03_GO_MAJOR_VERSION.md) |
| E4 | Publication metadata | [E04](experiments/E04_PUBLICATION_METADATA.md) |
| E5 | End of life | [E05](experiments/E05_END_OF_LIFE.md) |
| E6 | Registry-native status | [E06](experiments/E06_REGISTRY_STATUS.md) |
| E7 | Digest and provenance | [E07](experiments/E07_DIGEST_CONSISTENCY.md) |
| — | Offline regression | [OFFLINE](experiments/OFFLINE_REGRESSION.md) |
| E8 | Node runtime images | [E08](experiments/E08_RUNTIME_IMAGE_MATRIX.md) |
| E9 | BOMHort frontend | [E09](experiments/E09_FRONTEND_SECURITY_INTELLIGENCE.md) |
| E10 | SAST | [E10](experiments/E10_STATIC_ANALYSIS.md) |
| E11 | DAST | [E11](experiments/E11_DYNAMIC_ANALYSIS.md) |
| E12 | BOMHort API | [E12](experiments/E12_BOMHORT_API_INTEGRATION.md) |

## 6. CI runs

| Run | Commit | Scope |
|---|---|---|
| [47843041040](https://github.com/codingnoobno1/BOMHort/actions/runs/47843041040) | `27a771c` | E1–E6, offline (first run) |
| [47851221517](https://github.com/codingnoobno1/BOMHort/actions/runs/47851221517) | `6bce529` | E1–E6, offline (reference) |
| [47882296855 attempt 1](https://github.com/codingnoobno1/BOMHort/actions/runs/47882296855/attempts/1) | `f0f390d` | E8–E13 |
| [47882296855 attempt 2](https://github.com/codingnoobno1/BOMHort/actions/runs/47882296855/attempts/2) | `f0f390d` | E8–E13 (re-run) |
| [47914343201](https://github.com/codingnoobno1/BOMHort/actions/runs/47914343201) | `a24a430` | E8–E13 (report fixes) |
| [47922156059](https://github.com/codingnoobno1/BOMHort/actions/runs/47922156059) | `592e52a` | E8–E13 (normalisation, registry validation, independent hashing, signatures, identity variants) |

Index with artifacts and expiry: [evidence/RUN_INDEX.md](evidence/RUN_INDEX.md).

## 7. Source references
[evidence/SOURCE_INDEX.md](evidence/SOURCE_INDEX.md), pinned to `6bce529`
(production code identical to upstream `82e3301`).

## 8. Proposed architecture

```mermaid
flowchart LR
  A[SBOM ingestion] --> B[identity normalisation<br/>package records only]
  B --> C[reuse registry resolvers]
  C --> D[(evidence cache:<br/>value, source, fetched_at,<br/>expires_at, state)]
  R[refresh job] --> D
  D --> V[version freshness]
  D --> L[lifecycle]
  D --> P[publication*]
  D --> I[integrity*]
  D --> PR[provenance*]
  V & L & P & I & PR --> API[API fields + UI]
```
`*` optional goals. Separate signals, no combined score.
Details: [proposals/](proposals/).

## 9. Roadmap
[08_TWELVE_WEEK_ROADMAP.md](08_TWELVE_WEEK_ROADMAP.md): ten weeks for the
primary goals in small PRs, two weeks for optional work or buffer.

## 10. Limitations and pending verification
[07_LIMITATIONS.md](07_LIMITATIONS.md). Most important:
- One day of data; one SBOM generator for E1–E6; npm only for E7.
- Results come from CI job summaries; artifacts were not inspected.
- Not verified: 690/40 provenance counts. Open: why 132 attestations
  verify while 220 packages carry attestation metadata. Pending:
  five-repository E7 corpus (CI run 47919370219).

## 11. Flexibility
[09_MENTOR_FLEXIBILITY.md](09_MENTOR_FLEXIBILITY.md): schema, cache,
adapters, order, ecosystems, API/UI shape and optional scope are the
mentor's call.

## Prior work by others
Coverage measurements and plans by other applicants are in the issues:
harshilv17 ([#509](https://github.com/seebom-labs/BOMHort/issues/509#issuecomment-7451213251)),
antcybersec ([#509](https://github.com/seebom-labs/BOMHort/issues/509#issuecomment-7465029412)),
Ujjwaljain16 ([#509](https://github.com/seebom-labs/BOMHort/issues/509#issuecomment-7482589065)),
jijo-OO7 ([#510](https://github.com/seebom-labs/BOMHort/issues/510#issuecomment-7483449624)),
shreyashp25 ([#529](https://github.com/seebom-labs/BOMHort/issues/529#issuecomment-7454045409)).
This work adds the license-gate reach measurement, Go cross-major
detection, freshness and failure controls, and BOMHort's own frontend and
running API as test subjects.

## Cover letter paragraph (verified figures only)

> Before writing code for #509 and #510 I ran controlled experiments on a
> fork. On BOMHort's own frontend, npm audit and Trivy report no known
> vulnerability for any of 402 installed packages, yet 211 of them are behind
> the latest stable release, 53 by a major version; deps.dev and the npm
> registry agree on every one. In a
> four-runtime Node.js image matrix, Syft recorded the exact runtime version
> in every SBOM while Trivy's SBOMs did not contain it at all, so whether an
> end-of-life runtime is visible depends on the generator. A disposable
> BOMHort exposed none of the intelligence signals through its API. Two of 42
> controls failed: a cached value was served without its age, and an unknown
> SBOM id returned an empty result instead of 404. Both shaped the design I
> propose: separate signals, explicit not-evaluated and stale states, and
> evidence that records when it was fetched. All runs, commits and
> limitations are linked from the fork's documentation.
