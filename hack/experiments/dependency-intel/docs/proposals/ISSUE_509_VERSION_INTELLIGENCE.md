# Proposal: #509 version intelligence (primary goal)

## Evidence
| Finding | Experiment |
|---|---|
| Only 248 of 4,973 PURLs reach the existing GetPackage call | [E1](../experiments/E01_SBOM_CORPUS.md) |
| Definite distance for 97% npm, 85% Cargo, 83% Go, 69% PyPI; low NuGet/Maven due to SBOMs without versions | [E2](../experiments/E02_VERSION_DISTANCE.md) |
| 33 of 845 Go modules have a stable newer major module | [E3](../experiments/E03_GO_MAJOR_VERSION.md) |
| BOMHort UI: 211 of 402 behind, 0 vulnerable; npm registry confirms all 211 with the same class | [E9](../experiments/E09_FRONTEND_SECURITY_INTELLIGENCE.md) |
| `latest` dist-tag ≠ highest stable for 2 packages (one dist-tag is a prerelease); 134 of 158 minor/patch-behind have a `^installed` update; 2 of 18 direct deps capped by their declared range | E9 (run 47922156059) |
| Coverage must use package records: 4,894 of 17,625 BOMHort records have a PURL | [E12](../experiments/E12_BOMHORT_API_INTEGRATION.md) |
| Failed lookups correctly `not_evaluated` | [Offline](../experiments/OFFLINE_REGRESSION.md) |

## Minimum change
1. After insert, collect distinct packages with a PURL and exact version
   (package records only, see [SBOM_NORMALIZATION](../findings/SBOM_NORMALIZATION.md)).
2. deps.dev GetPackage per package (reusing `internal/depsdev`), stored in
   the evidence cache as kind `latest` with `source`, `fetched_at`, TTL.
3. Distance computed on read: `current` / `patch` / `minor` / `major` /
   `unknown(reason)` / `not_evaluated`; ecosystem comparators for semver,
   PEP 440, Maven, Go (pseudo-versions by commit date).
4. Go: `newer_major_module` alongside same-path distance.
4a. Report `latest_stable`, the `latest` dist-tag and `latest_compatible`
    (within `^installed` or the declared range) as separate fields, since E9
    shows they differ for real packages.
5. API fields on dependency rows; UI column and filter
   ([API_UI_INTEGRATION](API_UI_INTEGRATION.md)).

Fallback sources for packages deps.dev does not cover (Anitya, Repology dump,
named in the #509 maintainer comment) are a later step.

## Out of scope for the first iteration
- "Latest compatible" within declared ranges of transitive dependencies (needs the parent range from the lockfile; E9 covered direct dependencies only).
- Backport-aware distance for distro packages (#509 extension; depends on #524).

## Prior work by others
GitHub user harshilv17 traced the resolver and refresher paths and proposed a
plan ([comment](https://github.com/seebom-labs/BOMHort/issues/509#issuecomment-7451213251),
[update](https://github.com/seebom-labs/BOMHort/issues/509#issuecomment-7472920835));
GitHub user antcybersec measured source coverage on 15 container images
([comment](https://github.com/seebom-labs/BOMHort/issues/509#issuecomment-7465029412));
GitHub user Ujjwaljain16 on 20 source-repository SBOMs
([comment](https://github.com/seebom-labs/BOMHort/issues/509#issuecomment-7482589065)).
These experiments add: the license-gate reach measurement (E1), Go
cross-major detection (E3), the offline/stale controls, and BOMHort's own
frontend and API as test subjects (E9, E12).
