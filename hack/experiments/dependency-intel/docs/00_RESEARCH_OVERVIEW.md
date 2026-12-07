# 00 Research overview

Status: experiment documentation on the personal fork branch `exp01`. Nothing
here is BOMHort production functionality. Every figure is linked to a CI run
or marked as not yet verified; see [evidence/CLAIM_EVIDENCE_MATRIX.md](evidence/CLAIM_EVIDENCE_MATRIX.md).

Start here if you review the mentorship application:
[10_COVER_LETTER_REFERENCES.md](10_COVER_LETTER_REFERENCES.md).

## Why this research exists

BOMHort records what is installed (name, version, PURL, license) and which
known vulnerabilities match it. Issues
[#509](https://github.com/seebom-labs/BOMHort/issues/509),
[#510](https://github.com/seebom-labs/BOMHort/issues/510),
[#529](https://github.com/seebom-labs/BOMHort/issues/529) and
[#516](https://github.com/seebom-labs/BOMHort/issues/516) ask for signals a
vulnerability match cannot give: how far behind a version is, whether the
runtime or framework is still supported, whether the registry still publishes
the version, and whether the artifact is the one the registry serves.

Before proposing code, the experiments measure on real SBOMs how much of this
the proposed public sources can answer, where they fail, and what BOMHort's
running API exposes today.

## Two phases

| Phase | Experiments | Branch / workflow | Question |
|---|---|---|---|
| 1. Metadata feasibility | E1–E7, offline regression | `exp01`, `exp-dependency-intel.yml` | Can deps.dev, registries and endoflife.date answer #509/#510/#529/#516 for a public SBOM corpus, and how do failures surface? |
| 2. Security and integration validation | E8–E12 (plus E13 controls) | `exp02-security-intel`, `exp-security-intel.yml` | On BOMHort's own code and a disposable BOMHort, what do scanners, runtime images and the existing API show? |

The identifiers were checked against the scripts: E1–E7 are sections of
[`pilot.py`](../pilot.py); E8–E13 are the `run_*.sh` / `analyze_*.py` /
`controls.py` scripts on `exp02-security-intel`
([`hack/experiments/security-intel/`](https://github.com/codingnoobno1/BOMHort/tree/f0f390d2d7714b4804a8d690cac94169ef0321b8/hack/experiments/security-intel)).
E13 is the control suite; its results are documented inside the experiments
they control and in [findings/](findings/).

```mermaid
flowchart LR
  subgraph P1[Phase 1: exp01]
    E1[E1 SBOM corpus inventory] --> E2[E2 latest version + distance]
    E2 --> E3[E3 Go major-module blind spot]
    E1 --> E4[E4 publication metadata]
    E1 --> E5[E5 end of life]
    E4 --> E6[E6 registry-native status]
    E1 --> E7[E7 digest + provenance]
    E2 --> OFF[Offline regression]
  end
  subgraph P2[Phase 2: exp02-security-intel]
    E8[E8 Node runtime images] --> E12
    E9[E9 BOMHort frontend] --> E12[E12 BOMHort API integration]
    E10[E10 SAST]
    E11[E11 DAST]
    E13[E13 controls]
  end
  P1 --> E9
  E13 -.checks.-> E8 & E9 & E12
```

## What each experiment contributes

| Id | Document | Issue | One-line result | Evidence state |
|---|---|---|---|---|
| E1 | [E01](experiments/E01_SBOM_CORPUS.md) | #509 | 248 of 4,973 unique PURLs reach today's only version-list call | CI verified |
| E2 | [E02](experiments/E02_VERSION_DISTANCE.md) | #509 | 97% of npm PURLs got a definite distance; NuGet 16%, Maven 29% | CI verified |
| E3 | [E03](experiments/E03_GO_MAJOR_VERSION.md) | #509 | 33 of 845 Go modules have a stable newer major module | CI verified |
| E4 | [E04](experiments/E04_PUBLICATION_METADATA.md) | #529, #516 | 4,381 of 4,489 requested versions have `publishedAt`; 40 deprecated | CI verified |
| E5 | [E05](experiments/E05_END_OF_LIFE.md) | #510 | 28 of 4,973 PURLs matched an endoflife.date product | CI verified |
| E6 | [E06](experiments/E06_REGISTRY_STATUS.md) | #529 | 1,708 versions compared, no disagreement in run 2; 3 Go disagreements in run 1 | CI verified (partial scope) |
| E7 | [E07](experiments/E07_DIGEST_CONSISTENCY.md) | #516 | 402 of 402 BOMHort UI hashes match: metadata comparison and SHA-512 computed from tarballs; tamper detected; `npm audit signatures` verified 132 attestations | CI verified for BOMHort UI only |
| Offline | [OFFLINE_REGRESSION](experiments/OFFLINE_REGRESSION.md) | all | 83 of 83 lookups `not_evaluated`, none `current` | CI verified |
| E8 | [E08](experiments/E08_RUNTIME_IMAGE_MATRIX.md) | #510 | Syft named Node.js in 4 of 4 images (PURL, name, CPE); Trivy's SBOMs carry the version nowhere, only its JSON report's image `ENV` | CI verified |
| E9 | [E09](experiments/E09_FRONTEND_SECURITY_INTELLIGENCE.md) | #509 | 211 of 402 packages behind; deps.dev and the npm registry agree on all 211; 0 known vulnerabilities | CI verified |
| E10 | [E10](experiments/E10_STATIC_ANALYSIS.md) | — | 62 raw findings (65 after new experiment scripts), 0 confirmed | CI verified |
| E11 | [E11](experiments/E11_DYNAMIC_ANALYSIS.md) | — | Passive scan: header, CSP, SRI and CORS observations | CI verified |
| E12 | [E12](experiments/E12_BOMHORT_API_INTEGRATION.md) | all | No API field for latest, distance, lifecycle, publication, provenance; 4,890 of 4,894 package records have a version (the rest are file records) | CI verified |

## Proposed production architecture (summary)

Details and trade-offs: [proposals/](proposals/) and
[03_EXISTING_ARCHITECTURE.md](03_EXISTING_ARCHITECTURE.md).

```mermaid
flowchart LR
  A[SBOM ingestion<br/>ingestion-watcher] --> B[parsing-worker:<br/>component identity normalisation]
  B --> C[reuse registry resolvers<br/>deps.dev, npm, NuGet, PyPI ...]
  C --> D[(evidence cache<br/>value + source + fetched_at + expires_at + state)]
  D --> E1[version freshness]
  D --> E2[lifecycle]
  D --> E3[publication status]
  D --> E4[artifact integrity]
  D --> E5[provenance availability]
  E1 & E2 & E3 & E4 & E5 --> F[api-gateway fields<br/>+ UI columns/filters]
  R[independent refresh job] --> D
```

Each output keeps its own state (`available`, `negative`, `missing`,
`not_evaluated`) instead of being folded into one score.

## Reading order

1. [01_PROBLEM_STATEMENT.md](01_PROBLEM_STATEMENT.md)
2. [02_MENTORSHIP_OBJECTIVES.md](02_MENTORSHIP_OBJECTIVES.md)
3. [03_EXISTING_ARCHITECTURE.md](03_EXISTING_ARCHITECTURE.md)
4. [04_CAPABILITY_GAP_ANALYSIS.md](04_CAPABILITY_GAP_ANALYSIS.md)
5. [05_EXPERIMENT_METHODOLOGY.md](05_EXPERIMENT_METHODOLOGY.md)
6. Experiments, then [findings/](findings/), [proposals/](proposals/)
7. [06_REPRODUCTION_GUIDE.md](06_REPRODUCTION_GUIDE.md), [07_LIMITATIONS.md](07_LIMITATIONS.md)
8. [08_TWELVE_WEEK_ROADMAP.md](08_TWELVE_WEEK_ROADMAP.md), [09_MENTOR_FLEXIBILITY.md](09_MENTOR_FLEXIBILITY.md), [11_CONTRIBUTION_PLAN.md](11_CONTRIBUTION_PLAN.md)
9. Evidence: [evidence/RUN_INDEX.md](evidence/RUN_INDEX.md), [evidence/SOURCE_INDEX.md](evidence/SOURCE_INDEX.md), [evidence/TOOL_VERSIONS.md](evidence/TOOL_VERSIONS.md)
