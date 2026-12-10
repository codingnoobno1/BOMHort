# E6 Registry-native status versus deps.dev `isDeprecated`

## Research question
Does deps.dev's single `isDeprecated` flag agree with what each registry
says natively (crates.io `yanked`, PyPI `yanked`, npm `deprecated`, Go
`retract` and module `// Deprecated:`, NuGet `listed`/`deprecation`)?

## Motivation
#529 says deprecated/yanked comes from the registry and that deps.dev does
not carry it. E6 tests that statement.

## Existing implementation
None in BOMHort. The npm, NuGet and PyPI resolvers already fetch the
documents that carry these fields, for licenses.

## Hypothesis
deps.dev `isDeprecated` folds the native states into one flag and agrees
with the registries on most versions.

## Test environment

| Item | Run 1 | Run 2 | E9 / E13 (phase 2) | L1 (local) |
|---|---|---|---|---|
| Commit | `27a771c` | `6bce529` | `f0f390d` (pilot with NuGet + Go module deprecation) | `627bfae` |
| CI run | [47843041040](https://github.com/codingnoobno1/BOMHort/actions/runs/47843041040) | [47851221517](https://github.com/codingnoobno1/BOMHort/actions/runs/47851221517) | [47882296855](https://github.com/codingnoobno1/BOMHort/actions/runs/47882296855) attempts 1, 2 | none: local machine, see [RUN_INDEX](../evidence/RUN_INDEX.md) |
| Ecosystems | Cargo, PyPI, npm, Go (retract only) | same | + NuGet, Go `// Deprecated:` | same as phase 2 |
| Sampling | first N per ecosystem in iteration order | caps 400/400/600/600 | all 403 BOMHort UI versions; 12 control cases | every exact version in the corpus, no caps; 12 control cases |

The NuGet and Go module-deprecation checks are committed on `exp01`
(`aebfd60`). In CI they ran through the copy of `pilot.py` on
`exp02-security-intel`; on the full GitHub corpus they ran only locally (L1),
because the `exp01` CI run R3 cannot be read (see RUN_INDEX).

## Methodology
For each sampled version: native check against the registry, compared with
deps.dev `isDeprecated`. A registry answer other than 200 is
`native_not_evaluated`.

## Positive and negative controls
E13: 12 cases (7 positive, 5 negative), each checked against the registry
and against deps.dev, i.e. 24 checks; all **pass** in attempts 1 and 2:

| Ecosystem | Positive (flagged) | Negative (clean) |
|---|---|---|
| PyPI | requests@2.32.0 yanked | requests@2.32.3 |
| npm | request@2.88.2 deprecated | axios@1.7.9 |
| Cargo | pin-project-lite@0.2.16 yanked | serde@1.0.200 |
| Go | fsnotify@v1.5.0 retracted; jwt/v4@v4.4.0 retracted; Azure/go-autorest/autorest@v0.11.30 module deprecated | jwt/v4@v4.5.2 |
| NuGet | identitymodel@7.0.0 deprecated (also unlisted) | newtonsoft.json@13.0.1 |

The NuGet control originally failed because an unlisted check returned
before reading the deprecation; fixed before the phase 2 run.

## Reproduction commands
```bash
python3 -I hack/experiments/dependency-intel/pilot.py --corpus=corpus-github   # E6 runs unless --skip-crosscheck
python3 -I hack/experiments/security-intel/controls.py                       # E13 controls
```

## Results

Run 2 (versions checked; both clean unless stated):

| Check | Checked | Both flag | Native only | deps.dev only | Both clean |
|---|---:|---:|---:|---:|---:|
| CARGO_yanked | 400 | 0 | 0 | 0 | 400 |
| PYPI_yanked | 108 | 0 | 0 | 0 | 108 |
| NPM_deprecated | 600 | 5 | 0 | 0 | 595 |
| GO_retracted | 600 | 0 | 0 | 0 | 600 |
| **Total** | **1,708** | **5** | **0** | **0** | **1,703** |

Run 1 found 3 Go disagreements, all "deps.dev deprecated, native clean":
`github.com/golang/protobuf@v1.5.4`, `go.opentelemetry.io/otel/exporters/jaeger@v1.17.0`,
`github.com/aws/aws-sdk-go@v1.55.8`. All three are **module-level**
deprecations (`// Deprecated:` in `go.mod`), which the run 1 native check did
not read. Run 2's Go sample of 600 did not report them; whether they were in
that sample is not recorded in the summary.

L1, local run of `627bfae` on the same 12-SBOM corpus, all exact versions
(native `not_evaluated` = registry did not answer 200):

| System | Checked | Native flagged | Both flag | Native only | deps.dev only | Both clean | Not evaluated |
|---|---:|---|---:|---:|---:|---:|---:|
| Cargo | 644 | yanked 3 | 3 | 0 | 0 | 641 | 8 |
| PyPI | 108 | - | 0 | 0 | 0 | 108 | 0 |
| npm | 2,544 | deprecated 33 | 33 | 0 | 0 | 2,511 | 0 |
| Go | 1,040 | deprecated 6 | 5 | **1** | 0 | 1,034 | 1 |
| NuGet | 12 | deprecated 2 | 2 | 0 | 0 | 10 | 0 |
| **Total** | **4,348** | **44** | **43** | **1** | **0** | **4,304** | **9** |

The three run 1 Go disagreements are now agreements: `golang/protobuf@v1.5.4`,
`otel/exporters/jaeger@v1.17.0` and `aws-sdk-go@v1.55.8` are flagged by both
once the native check reads `// Deprecated:`.

The remaining disagreement is `cloud.google.com/go/pubsub@v1.50.1`. Checked by
hand on 2026-12-09: the deprecation comment ("use cloud.google.com/go/pubsub/v2
instead") is in the go.mod of the latest version, v1.52.0, not in v1.50.1's.
deps.dev marks 83 versions of the module deprecated, including v1.52.0, but
not v1.50.1. Go treats a deprecation in the latest go.mod as applying to the
whole module, so the native answer follows the Go rule and deps.dev lags it
for this version. One case; whether deps.dev back-fills later is unknown.

All 12 controls passed again in L1.

BOMHort UI lockfile (phase 2, npm only): 403 versions checked, 403 clean on
both sides, 0 disagreements.

**CI confirmation:** run [48363895470](https://github.com/codingnoobno1/BOMHort/actions/runs/48363895470) checked 4,355 versions of the full corpus; one
disagreement (`cloud.google.com/go/pubsub@v1.50.1`, deprecated natively, not on
deps.dev), one Go version not evaluated, and all 12 control cases passed.

## Failed controls
None in the final runs.

## Interpretation
- deps.dev `isDeprecated` covers yanked (Cargo, PyPI), retracted and
  module-deprecated (Go), deprecated (npm) and deprecated NuGet — all
  controls agree, and 43 of 44 live positives agree in L1. This contradicts the assumption in #529 that deps.dev does
  not carry deprecation; it carries a combined flag.
- Registry-native checks remain needed for the *kind* (yanked vs retracted
  vs deprecated vs unlisted) and the reason text.

## Limitations
- Positive cases in the live corpus are rare (5 of 1,708 in run 2, 44 of
  4,348 in L1).
- L1 is a local run, not CI; it is reproducible from the commands above.
- Sampling caps; no Maven check (no native deprecation concept).
- The live NuGet sample is small: 12 versions (61 of 73 NuGet PURLs have no
  version in the SBOM).

## Proposed production contribution
Use deps.dev `isDeprecated` as the primary flag in the versionbatch pass;
fetch registry-native detail only for flagged versions.
See [ISSUE_529](../proposals/ISSUE_529_PUBLICATION_STATUS.md).

## Related issues
#529.
