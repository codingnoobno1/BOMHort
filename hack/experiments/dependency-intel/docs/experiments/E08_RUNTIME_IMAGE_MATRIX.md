# E8 Node.js runtime image matrix

## Research question
For the same application on four Node.js runtimes, does each SBOM generator
record the runtime and its exact version, and can end of life be decided
from it?

## Motivation
#510 names `node:16` as a typical EOL case. EOL can only be decided for a
runtime that appears in the SBOM.

## Existing implementation
None. BOMHort ingests whatever components the SBOM lists.

## Hypothesis
Generators differ in whether the runtime binary appears as a component.

## Test environment

| Item | Value |
|---|---|
| Commit | [`f0f390d`](https://github.com/codingnoobno1/BOMHort/tree/f0f390d2d7714b4804a8d690cac94169ef0321b8/hack/experiments/security-intel) |
| Branch | `exp02-security-intel` |
| CI run | [47882296855](https://github.com/codingnoobno1/BOMHort/actions/runs/47882296855) attempt 1 (17:44–17:45 UTC) and attempt 2 (19:06–19:08 UTC); [47914343201](https://github.com/codingnoobno1/BOMHort/actions/runs/47914343201) (`a24a430`); [47922156059](https://github.com/codingnoobno1/BOMHort/actions/runs/47922156059) (`592e52a`, identity variants), 2026-12-07 |
| Runner | Ubuntu 26.04.1 LTS, Docker 29.4.2 |
| Tools | Trivy 0.77.0, Syft 1.57.2 (SHA-256 verified downloads) |
| Lifecycle sources | `nodejs/Release` schedule.json; endoflife.date |

Base images ([`runtimes.json`](https://github.com/codingnoobno1/BOMHort/blob/f0f390d2d7714b4804a8d690cac94169ef0321b8/hack/experiments/security-intel/runtime/runtimes.json)):

| Major | Image | Digest |
|---|---|---|
| 16 | node:16.20.2-bookworm-slim | sha256:89061680359f5d9103d24f0066e2c96a8018c24d5c4fe8eb8d59d16dd4ab64ba |
| 18 | node:18.20.8-bookworm-slim | sha256:f9ab18e354e6855ae56ef2b290dd225c1e51a564f87584b9bd21dd651838830e |
| 22 | node:22.23.5-bookworm-slim | sha256:be979e5523c76fa4d5ca4ebd3099078f220aa47ec39c48ad5b5df9314debd6eb |
| 24 | node:24.23.0-bookworm-slim | sha256:f3690d9da7fcdea20facb2f14f08cbd0f6e442164d8b4bae44f11e850597b48f |

These are multi-arch index digests resolved on 2026-12-07.

## Methodology
1. Build the same dependency-free fixture
   ([`Dockerfile`](https://github.com/codingnoobno1/BOMHort/blob/f0f390d2d7714b4804a8d690cac94169ef0321b8/hack/experiments/security-intel/runtime/Dockerfile))
   on each image; the app is never started.
2. Run only `node --version` and read `/etc/os-release` with `--network none`.
3. Generate four SBOMs per image: `trivy image --format cyclonedx|spdx-json`
   and `syft scan docker:<tag> -o cyclonedx-json|spdx-json`, default
   scanner configuration.
4. `trivy image --scanners vuln` for vulnerability counts.
5. [`analyze_runtime.py`](https://github.com/codingnoobno1/BOMHort/blob/f0f390d2d7714b4804a8d690cac94169ef0321b8/hack/experiments/security-intel/analyze_runtime.py)
   classifies each SBOM: `runtime_exact`, `runtime_absent`,
   `runtime_wrong_version`, `sbom_missing`, `sbom_unparseable`.
   A component counts as the runtime if its **name** is `node`, `nodejs` or
   `node.js` (not an npm PURL), or its **PURL** is
   `pkg:generic|binary|deb/*/node|nodejs@…`.

### Runtime identity sources investigated

Runs on `f0f390d`/`a24a430` checked name and PURL only. Run
[47922156059](https://github.com/codingnoobno1/BOMHort/actions/runs/47922156059)
(commit [`592e52a`](https://github.com/codingnoobno1/BOMHort/commit/592e52a7b22743925c95d299b95e61cfd67ef782))
added [`runtime_identity.py`](https://github.com/codingnoobno1/BOMHort/blob/592e52a7b22743925c95d299b95e61cfd67ef782/hack/experiments/security-intel/runtime_identity.py),
which searches every JSON value of each document for the exact version
string, and three generator variants per image: Trivy JSON with
`--list-all-pkgs`, Trivy CycloneDX with `--detection-priority comprehensive`,
and Syft CycloneDX with `SYFT_FILE_METADATA_SELECTION=none`.

| Source | Syft CDX | Syft SPDX | Trivy CDX / SPDX (default) | Trivy CDX `comprehensive` | Trivy JSON `--list-all-pkgs` |
|---|---|---|---|---|---|
| PURL | yes | yes (`externalRefs`) | no | no | no |
| Component name + version | yes | yes (`versionInfo`) | no | no | no |
| CPE | yes (`cpe`) | in `externalRefs` | no | no | no |
| SBOM properties | no | no | no | no | — |
| Version string anywhere in the document | yes | yes | **absent** | **absent** | only `Metadata.ImageConfig.config.Env[]` and `history[].created_by` |
| Image metadata `ENV NODE_VERSION` (docker inspect) | 16.20.2 / 18.20.8 / 22.23.5 / 24.23.0 — outside every SBOM | | | | |

Same result for all four images. Trivy's SBOM output carries no trace of the
runtime version under either detection priority; its JSON report sees it
only as image configuration (the `ENV` line), not as a package. The
`lang-pkgs:node-pkg` target is npm's bundled packages, not the runtime.

## Positive and negative controls
E13 (both attempts, all pass): Node 16 and 18 `eol`, 22 and 24 `supported`
against the official schedule, and the matching `isEol` from endoflife.date.

## Reproduction commands
```bash
export OUT=$PWD/out
bash hack/experiments/security-intel/install_tools.sh trivy syft
bash hack/experiments/security-intel/run_runtime.sh
```

## Results (identical in attempts 1 and 2 except image size by a few bytes)

| Major | Build | `node --version` | Debian | Trivy CDX | Trivy SPDX | Syft CDX | Syft SPDX | Official end | State |
|---|---|---|---|---|---|---|---|---|---|
| 16 | ok | v16.20.2 | 12.1 | absent | absent | exact | exact | 2023-09-11 | eol |
| 18 | ok | v18.20.8 | 12.11 | absent | absent | exact | exact | 2025-04-30 | eol |
| 22 | ok | v22.23.5 | 12.15 | absent | absent | exact | exact | 2027-04-30 | supported |
| 24 | ok | v24.23.0 | 12.15 | absent | absent | exact | exact | 2028-04-30 | supported |

- Syft named the exact Node.js version in **8 of 8** SBOMs (4 images × 2 formats).
- Trivy did so in **0 of 8** by the name/PURL rule above.
- endoflife.date reports `isMaintained: True` for 16 and 18 while
  `isEol: True`. This is recorded as reported; the official schedule is the
  reference.

Trivy vulnerability findings per image (OS packages + npm bundled packages):

| Major | Critical | High | Medium | Low | Unknown |
|---|---:|---:|---:|---:|---:|
| 16 | 7 | 105 | 192 | 133 | 15 |
| 18 | 8 | 73 | 174 | 111 | 15 |
| 22 | 2 | 54 | 130 | 100 | 10 |
| 24 | 1 | 42 | 121 | 99 | 10 |

These counts cover Debian packages and npm's bundled packages
(`os-pkgs:debian`, `lang-pkgs:node-pkg`). They are **not** vulnerabilities of
Node.js itself, and the images differ in Debian point release (12.1 vs
12.15), which also affects the counts.

Attribution measured in run 47922156059 (Trivy DB updated
2026-12-07T13:03:22Z), raw findings, not triaged:

| Major | Debian packages | npm bundled packages | Node.js runtime | Total |
|---|---:|---:|---:|---:|
| 16 | 385 | 67 | 0 | 452 |
| 18 | 327 | 54 | 0 | 381 |
| 22 | 247 | 49 | 0 | 296 |
| 24 | 247 | 26 | 0 | 273 |

"0 for the runtime" does not mean the runtime has no CVEs: Trivy does not
identify the runtime binary as a package (identity table above), so runtime
CVEs are neither counted nor ruled out.

## Failed controls
None.

## Interpretation
An EOL decision for the runtime is only possible when the SBOM names it.
Syft does (PURL, name, CPE); Trivy's SBOMs do not, under either detection
priority, and the only Trivy-side evidence is the image `ENV`, which BOMHort
does not ingest. BOMHort has no lifecycle evaluation today; given a Trivy
SBOM, a future evaluator would have nothing to match, so #510 needs an
explicit `runtime_not_in_sbom` state rather than silently showing no EOL.

## Limitations
- One runtime (Node.js), one OS family; two Trivy and one Syft variant tested.
- Whether other Trivy options (or a newer version) emit the runtime was not
  exhausted.
- Vulnerability counts depend on the Trivy DB date.

## Proposed production contribution
Match runtime components by PURL/name first, then CPE, and record which
identity source matched; report `runtime_not_in_sbom` explicitly.
See [findings/RUNTIME_IDENTITY_COVERAGE.md](../findings/RUNTIME_IDENTITY_COVERAGE.md)
and [ISSUE_510](../proposals/ISSUE_510_LIFECYCLE_INTELLIGENCE.md).

## Related issues
#510.
