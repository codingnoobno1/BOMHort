# BOMHort dependency intelligence — evidence for mentors

Landing page for my mentorship application on
[#509](https://github.com/seebom-labs/BOMHort/issues/509) (outdated components) and
[#510](https://github.com/seebom-labs/BOMHort/issues/510) (end of life), with
[#529](https://github.com/seebom-labs/BOMHort/issues/529) and
[#516](https://github.com/seebom-labs/BOMHort/issues/516) as optional scope.
Every number below links to a CI run, a commit-pinned source line or a
document that states its denominator. Experiment code lives on two fork
branches and is **not** production code.

## At a glance

| | |
|---|---|
| **Question** | What do public sources (deps.dev, registries, endoflife.date) answer for real SBOMs, and what does BOMHort expose today? |
| **Method** | 12 experiments in pinned, isolated GitHub Actions runs; 42 controls with fixed expectations; BOMHort's own frontend and a disposable BOMHort stack as test subjects |
| **Headline** | BOMHort's frontend has **0 known vulnerabilities and 211 of 402 packages (52.49%) behind the latest stable release**; BOMHort's API exposes neither fact |
| **Design consequence** | Separate signals with explicit `not_evaluated` / `stale` states and evidence that records when it was fetched — not a combined score |
| **Controls** | 40 of 42 pass; both failures are kept and documented as findings |
| **Ask** | Primary goals #509 + #510 in 12 weeks; #529/#516 only if you want them |

## What I propose to build

1. **Version intelligence (#509):** latest stable version per package from
   deps.dev, with its source and fetch time; ecosystem-aware distance
   (major/minor/patch, Go `/vN` modules); a reason for every `unknown`.
2. **Lifecycle intelligence (#510):** endoflife.date cycles matched to
   runtime, OS and framework components; `runtime_not_in_sbom` as an explicit
   state instead of a silent gap.
3. **Freshness and unknown states:** `fetched_at`, `expires_at`, `stale`,
   `not_evaluated` for every signal, so a failed lookup never looks clean.
4. **API and UI:** fields on the existing dependency endpoints, a "Latest /
   Behind" column, distance and EOL filters, tests and docs.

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
`*` optional goals. Details: [proposals/](proposals/),
[08_TWELVE_WEEK_ROADMAP.md](08_TWELVE_WEEK_ROADMAP.md) (ten weeks of small
PRs for the primary goals, two weeks for optional work or review buffer).

## Five findings and why they matter

| # | Finding | Evidence | So what |
|---|---|---|---|
| 1 | **"No vulnerability" is not "up to date".** BOMHort UI: npm audit and Trivy report 0 of 402 vulnerable; 211 of 402 are behind (53 major, 158 minor/patch). deps.dev and the npm registry agree on all 211, class for class. | [E9](experiments/E09_FRONTEND_SECURITY_INTELLIGENCE.md); runs [47882296855](https://github.com/codingnoobno1/BOMHort/actions/runs/47882296855), [47914343201](https://github.com/codingnoobno1/BOMHort/actions/runs/47914343201), [47922156059](https://github.com/codingnoobno1/BOMHort/actions/runs/47922156059) | #509 is a separate signal, not a by-product of vulnerability scanning |
| 2 | **"Latest" needs a source.** The `latest` dist-tag differs from the highest stable version for 2 packages (one tag points at a prerelease); 134 of 158 minor/patch-behind packages have an update inside `^installed`; 2 of 18 direct dependencies are capped by their declared range. | [E9](experiments/E09_FRONTEND_SECURITY_INTELLIGENCE.md), run 47922156059 | Store latest stable, dist-tag and latest compatible separately |
| 3 | **Runtime EOL depends on the SBOM generator.** For Node 16/18/22/24 images, Syft records the exact runtime (PURL, name, CPE) in 8 of 8 SBOMs; Trivy's SBOMs contain the version nowhere, also with `--detection-priority comprehensive`. Node 16 and 18 are EOL. | [E8](experiments/E08_RUNTIME_IMAGE_MATRIX.md), [RUNTIME_IDENTITY_COVERAGE](findings/RUNTIME_IDENTITY_COVERAGE.md) | #510 must report `runtime_not_in_sbom`, never "not EOL" |
| 4 | **BOMHort's API exposes none of the signals — and its data is good.** 17 SBOMs, 17,625 records: no field for latest, distance, lifecycle, publication or provenance. 4,890 of 4,894 package records carry a version; the other 12,731 records have no PURL, and 12,719 of them are Syft CycloneDX file entries the parser ingests as components. | [E12](experiments/E12_BOMHORT_API_INTEGRATION.md), [SBOM_NORMALIZATION](findings/SBOM_NORMALIZATION.md), [`cyclonedx/parser.go:349`](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/backend/internal/cyclonedx/parser.go#L349-L364) | Coverage must be measured on package records; file records are a separate question for maintainers |
| 5 | **Evidence needs an age, and "not found" must not look like "empty".** A planted stale "latest" was served as current (reproduced offline by a unit test); `registry_license_cache` stores `fetched_at` but never reads it; an unknown SBOM id returns 200 `[]` on `/vulnerabilities` and `/licenses` but 404 on `/dependencies` and `/detail`. | [CACHE_FRESHNESS](findings/CACHE_FRESHNESS.md), [NONEXISTENT_SBOM_API](findings/NONEXISTENT_SBOM_API.md), [`queries_registry_cache.go:10`](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/backend/internal/clickhouse/queries_registry_cache.go#L10) | Freshness and explicit states are requirements, not polish |

Also measured, for the optional goals: versionbatch returns `publishedAt`
for 4,381 of 4,489 versions (40 deprecated); deps.dev `isDeprecated` matched
registry-native status in 12 of 12 control cases across five ecosystems;
402 of 402 UI package hashes match, including SHA-512 computed from the
downloaded tarballs; `npm audit signatures` verified 285 registry signatures
and 132 attestations
([E4](experiments/E04_PUBLICATION_METADATA.md), [E6](experiments/E06_REGISTRY_STATUS.md), [E7](experiments/E07_DIGEST_CONSISTENCY.md)).

## Existing versus missing

| BOMHort has | BOMHort lacks |
|---|---|
| Inventory (name, version, PURL, license), vulnerability matching, license resolvers with a cache, image identity, license provenance | Latest version, distance, lifecycle, publication status, per-package digest check, provenance, evidence age and state |

Full matrix: [04_CAPABILITY_GAP_ANALYSIS.md](04_CAPABILITY_GAP_ANALYSIS.md).
Where a capability exists internally but is not exposed (deps.dev default
version, used only for licenses) the docs say so.

## How the evidence was produced

| Property | How |
|---|---|
| Isolation | Fresh GitHub runner per job, read-only token, disposable compose stack torn down with `down -v` |
| Pinning | Actions by commit SHA, images by digest, scanner binaries by SHA-256, tool versions and Trivy DB timestamp recorded per run |
| Safety | `npm ci --ignore-scripts`; containers run only `node --version` without network; tarballs are hashed, never extracted or run |
| Honesty | Failed lookups are `not_evaluated`; raw scanner output is labelled raw; unverified figures are marked; failed controls are kept |
| Reproducibility | Four phase 2 runs give identical results for every measurement of BOMHort except ZAP instance counts; Bandit's count rose only because new experiment scripts were scanned ([RUN_INDEX](evidence/RUN_INDEX.md)) |

Reproduce: [06_REPRODUCTION_GUIDE.md](06_REPRODUCTION_GUIDE.md). Every claim
with its numerator, denominator, run and status:
[CLAIM_EVIDENCE_MATRIX](evidence/CLAIM_EVIDENCE_MATRIX.md).

## Experiment index

| Id | Topic | Issue | Doc |
|---|---|---|---|
| E1 | SBOM corpus and resolver reach | #509 | [E01](experiments/E01_SBOM_CORPUS.md) |
| E2 | Latest version and distance | #509 | [E02](experiments/E02_VERSION_DISTANCE.md) |
| E3 | Go major-module blind spot | #509 | [E03](experiments/E03_GO_MAJOR_VERSION.md) |
| E4 | Publication metadata | #529, #516 | [E04](experiments/E04_PUBLICATION_METADATA.md) |
| E5 | End of life | #510 | [E05](experiments/E05_END_OF_LIFE.md) |
| E6 | Registry-native status | #529 | [E06](experiments/E06_REGISTRY_STATUS.md) |
| E7 | Digest and provenance | #516 | [E07](experiments/E07_DIGEST_CONSISTENCY.md) |
| — | Offline regression | all | [OFFLINE](experiments/OFFLINE_REGRESSION.md) |
| E8 | Node runtime images | #510 | [E08](experiments/E08_RUNTIME_IMAGE_MATRIX.md) |
| E9 | BOMHort frontend | #509 | [E09](experiments/E09_FRONTEND_SECURITY_INTELLIGENCE.md) |
| E10 | SAST (context only) | — | [E10](experiments/E10_STATIC_ANALYSIS.md) |
| E11 | DAST (context only) | — | [E11](experiments/E11_DYNAMIC_ANALYSIS.md) |
| E12 | BOMHort API | all | [E12](experiments/E12_BOMHORT_API_INTEGRATION.md) |

CI runs with artifacts and expiry: [RUN_INDEX](evidence/RUN_INDEX.md).
Source lines: [SOURCE_INDEX](evidence/SOURCE_INDEX.md), pinned to `6bce529`
(production code identical to upstream `82e3301`).

## What is not proven

- One day of data; registries and advisory databases change daily.
- E1–E6 use one SBOM generator (GitHub dependency graph); E7 checks npm only.
- Lockfile hashes are copied from the registry, so 402/402 matches show the
  check works, not that tampering is rare.
- Open: why 132 attestations verify while 220 packages carry attestation
  metadata.
- The full-corpus registry comparison (4,355 versions, 1 disagreement) and the
  five-repository hash check (2,611 of 2,611 npm packages with a hash verified,
  137 without one) rest on a single CI run
  ([48363895470](https://github.com/codingnoobno1/BOMHort/actions/runs/48363895470)).

Full list: [07_LIMITATIONS.md](07_LIMITATIONS.md).

## Where I am flexible

Schema, cache shape (including #489's shared cache), registry adapters,
implementation order, ecosystems, API/UI design and optional scope are
your call ([09_MENTOR_FLEXIBILITY.md](09_MENTOR_FLEXIBILITY.md)). What I
would keep regardless: a failed lookup is never shown as current, cached
evidence carries its age, and there is no combined score.

## Prior work by others

Other applicants measured coverage and drafted plans in the issues:
harshilv17 ([#509](https://github.com/seebom-labs/BOMHort/issues/509#issuecomment-7451213251)),
antcybersec ([#509](https://github.com/seebom-labs/BOMHort/issues/509#issuecomment-7465029412)),
Ujjwaljain16 ([#509](https://github.com/seebom-labs/BOMHort/issues/509#issuecomment-7482589065)),
jijo-OO7 ([#510](https://github.com/seebom-labs/BOMHort/issues/510#issuecomment-7483449624)),
shreyashp25 ([#529](https://github.com/seebom-labs/BOMHort/issues/529#issuecomment-7454045409)).
This work adds what they did not cover: how far the existing resolver path
reaches, Go cross-major detection, registry cross-validation, freshness and
failure controls, and BOMHort's own frontend and running API as test subjects.

## Cover letter text (verified figures only)

**Short (one sentence):**

> Before writing code for #509 and #510, I ran controlled experiments on a
> fork and found that BOMHort's own frontend has no known vulnerabilities yet
> 211 of its 402 packages are behind the latest stable release — something
> BOMHort's API cannot show today.

**Paragraph:**

> Before writing code for #509 and #510, I measured the problem on BOMHort
> itself. On its frontend, npm audit and Trivy report no known vulnerability
> for any of 402 installed packages, yet 211 are behind the latest stable
> release, 53 by a major version; deps.dev and the npm registry agree on every
> one. In a four-runtime Node.js image matrix, Syft recorded the exact runtime
> version in every SBOM while Trivy's SBOMs did not contain it at all, so
> whether an end-of-life runtime is visible depends on the generator. A
> disposable BOMHort exposed none of these signals through its API. Two of 42
> controls failed — a cached value was served without its age, and an unknown
> SBOM id returned an empty list instead of 404 — and both shaped the design I
> propose: separate signals, explicit not-evaluated and stale states, and
> evidence that records when it was fetched. Every run, commit and limitation
> is linked from the fork's documentation.
