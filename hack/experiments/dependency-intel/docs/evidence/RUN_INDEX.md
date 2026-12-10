# GitHub Actions run index

All experiment runs on the fork `codingnoobno1/BOMHort` as of 2026-12-09 17:35 UTC, from the GitHub REST API (runs, attempts, jobs, artifacts). Job
summaries were read in the browser by the documentation author. Artifact
contents were **not** downloaded or inspected. Historical results are kept
per attempt; a newer run does not replace an older one.

Runs of other workflows on `main` (CI, CodeQL, Scorecard, Docs) are not
experiment runs and are not listed.

## Summary

| # | Workflow | Run / attempt | Commit | Branch | Started → completed (UTC) | Conclusion | Controls |
|---|---|---|---|---|---|---|---|
| R1 | exp-dependency-intel | [47843041040](https://github.com/codingnoobno1/BOMHort/actions/runs/47843041040) / 1 | [`27a771c`](https://github.com/codingnoobno1/BOMHort/commit/27a771caf664b7909ed555837c5acf794e21fa44) | exp01 | 14:32:06 → 15:03:11 | success | air-gap 83/83 |
| R2 | exp-dependency-intel | [47851221517](https://github.com/codingnoobno1/BOMHort/actions/runs/47851221517) / 1 | [`6bce529`](https://github.com/codingnoobno1/BOMHort/commit/6bce5290ded00cc9a855579d38d1a8d0d4d71471) | exp01 | 15:12:39 → 15:49:35 | success | air-gap 83/83 |
| R3 | exp-dependency-intel | [47919370219](https://github.com/codingnoobno1/BOMHort/actions/runs/47919370219) / 1 | [`aebfd60`](https://github.com/codingnoobno1/BOMHort/commit/aebfd601033e93bed609910ad15cf60ae35719a0) | exp01 | 21:08:06 → 22:16:27 | success | air-gap and live jobs succeeded; result values not read |
| R4 | exp-dependency-intel | [47928102088](https://github.com/codingnoobno1/BOMHort/actions/runs/47928102088) / 1 | [`627bfae`](https://github.com/codingnoobno1/BOMHort/commit/627bfaed4b83d1e29db286a4c6575803da43546a) | exp01 | 21:54:15 → 23:02:06 | success | result values not read |
| R5 | exp-dependency-intel | [48274081453](https://github.com/codingnoobno1/BOMHort/actions/runs/48274081453) / 1 (2026-12-09) | [`4af7a42`](https://github.com/codingnoobno1/BOMHort/commit/4af7a421cac4027f8f188dbe8b4fea2cf8b0b14c) | exp01 | 09:45:42 → 10:54:56 | success | result values not read |
| R6 | exp-dependency-intel | [48363895470](https://github.com/codingnoobno1/BOMHort/actions/runs/48363895470) / 1 (2026-12-09) | [`b420d77`](https://github.com/codingnoobno1/BOMHort/commit/b420d7716765ceee6be94494a9c0586e9eaf7ac2) | exp01 | 17:37:26 → 18:47:57 | success | air-gap 83/83; E6 and E7 read from the job summary 2026-12-10 |
| S1 | exp-security-intel | [47882296855](https://github.com/codingnoobno1/BOMHort/actions/runs/47882296855/attempts/1) / 1 | [`f0f390d`](https://github.com/codingnoobno1/BOMHort/commit/f0f390d2d7714b4804a8d690cac94169ef0321b8) | exp02-security-intel | 17:44:04 → 17:57:16 | success | 40 pass / 2 fail |
| S2 | exp-security-intel | [47882296855](https://github.com/codingnoobno1/BOMHort/actions/runs/47882296855/attempts/2) / 2 (manual re-run) | `f0f390d` | exp02-security-intel | 19:06:40 → 19:19:28 | success | 40 pass / 2 fail |
| S3 | exp-security-intel | [47914343201](https://github.com/codingnoobno1/BOMHort/actions/runs/47914343201) / 1 | [`a24a430`](https://github.com/codingnoobno1/BOMHort/commit/a24a430a562e56d6bc6d6f038da44597eebf7c9c) | exp02-security-intel | 20:41:42 → 20:55:49 | success | 40 pass / 2 fail |
| S4 | exp-security-intel | [47922156059](https://github.com/codingnoobno1/BOMHort/actions/runs/47922156059) / 1 | [`592e52a`](https://github.com/codingnoobno1/BOMHort/commit/592e52a7b22743925c95d299b95e61cfd67ef782) | exp02-security-intel | 21:22:32 → 21:38:14 | success | 40 pass / 2 fail; stale-cache reproduction test passes (gap demonstrated) |

## Local run (not CI)

| # | Where | Commit | Started → finished (UTC) | Tools | Exit |
|---|---|---|---|---|---|
| L1 | author's Windows machine, Git Bash | [`627bfae`](https://github.com/codingnoobno1/BOMHort/commit/627bfaed4b83d1e29db286a4c6575803da43546a) | 2026-12-09 07:47:33 → 09:43:18 | Python 3.12.6, node v24.13.0, npm 11.3.0 | 0 |

Commands: `fetch_corpus.sh`, `fetch_hash_corpus.sh`,
`pilot.py --corpus=corpus-github`, `report.py`. L1 was run before R3 to R5 could be read; R3 to R5 are the CI runs of the same workflow.
Its outputs (`pilot_live_corpus-github.json`, `REPORT-data.md`) are not
committed; values from it are always labelled L1. 4 of 5 hash-corpus downloads
failed (connection reset).

**Fork visibility:** from 2026-12-08 the `codingnoobno1` account returned 404 for its pages and the API, also to the signed-in owner. It was reachable again when checked on 2026-12-09 (about 17:30 UTC; fork, run pages and API returned 200).
R3 to R5 conclusions and artifacts were read from the API on that date; their result values (controls, counts) have not been read and are not used in these documents.

Failed controls in S1, S2, S3, S4: `stale_cache` and `bomhort_api` (unknown SBOM
id → 200). See [CACHE_FRESHNESS](../findings/CACHE_FRESHNESS.md),
[NONEXISTENT_SBOM_API](../findings/NONEXISTENT_SBOM_API.md).

## Jobs

| Run | Job | Start → end (UTC) | Result |
|---|---|---|---|
| R1 | E1-E6 live on GitHub SBOM corpus | 14:32:09 → 15:03:11 | success |
| R1 | Air-gapped simulation | 14:32:09 → 14:32:18 | success |
| R2 | E1-E6 live on GitHub SBOM corpus | 15:12:42 → 15:49:34 | success |
| R2 | Air-gapped simulation | 15:12:42 → 15:12:49 | success |
| R4 | E1-E6 live on GitHub SBOM corpus | 21:54:18 → 23:02:05 | success |
| R4 | Air-gapped simulation | 21:54:19 → 21:54:44 | success |
| R5 | E1-E6 live on GitHub SBOM corpus | 2026-12-09 09:45:45 → 10:54:55 | success |
| R5 | Air-gapped simulation | 2026-12-09 09:45:45 → 09:46:13 | success |
| R6 | E1-E6 live on GitHub SBOM corpus | 2026-12-09 17:37:29 → 18:47:57 | success |
| R6 | Air-gapped simulation (deps.dev unreachable) | 2026-12-09 17:37:29 → 17:37:52 | success |
| S1 | E8 / E9 / E10 | 17:44:06 → 17:45:27 / 17:49:07 / 17:49:21 | success |
| S1 | E11-E13 stack | 17:49:10 → 17:57:03 | success |
| S1 | Report | 17:57:05 → 17:57:15 | success |
| S2 | E8 / E9 / E10 | 19:06:46 → 19:08:20 / 19:11:54 / 19:11:52 | success |
| S2 | E11-E13 stack | 19:11:56 → 19:19:16 | success |
| S2 | Report | 19:19:18 → 19:19:28 | success |
| S3 | E8 / E9 / E10 | 20:41:44 → 20:43:05 / 20:47:29 / 20:46:18 | success |
| S3 | E11-E13 stack | 20:47:31 → 20:55:38 | success |
| S3 | Report | 20:55:40 → 20:55:48 | success |
| S4 | E8 / E9 / E10 | 21:22:34 → 21:24:21 / 21:29:50 / 21:23:35 | success |
| S4 | E11-E13 stack | 21:29:52 → 21:38:01 | success |
| S4 | Report | 21:38:04 → 21:38:13 | success |

## Artifacts

| Run | Name | Size (bytes) | Digest | Expires |
|---|---|---:|---|---|
| R1 | exp01-live-results | 912,763 | sha256:a4ecddae783b5fb7b7188cd456a77a1014ab85574ddc8878d67a1933df82aead | 2027-01-06 |
| R1 | exp01-airgap-results | 3,281 | sha256:8f20f5eeb61b6e351f3ee0afab3122e452b7860cd863a235b4eda85d937c9a3b | 2027-01-06 |
| R2 | exp01-live-results | 915,287 | sha256:9bd308cede5fe19cd8566c3a76f1856a4070b13842eef14e8a0422bee34b5da4 | 2027-01-06 |
| R2 | exp01-airgap-results | 3,297 | sha256:a855b200d777f03c1874e33e8bda8cddcdc2b65ede13d9f989b9911e79256ee6 | 2027-01-06 |
| R3 | exp01-live-results | 1,428,786 | sha256:6f5c7e0e55c260dbc451210efdad923989498dce144f3b193db769b164a53ca6 | 2027-01-06 |
| R3 | exp01-airgap-results | 3,333 | sha256:a296a331316be2be6957acfa95e650aac1eda4a66bc9c3c79f7ad4918e8fea9b | 2027-01-06 |
| R4 | exp01-live-results | 1,429,565 | sha256:4d22a520f5b312f0ceee9c8e5e9284bff6ea109d7d168f0157bd09b80a4dcc10 | 2027-01-06 |
| R4 | exp01-airgap-results | 3,335 | sha256:de11b61fd11bfa4ae4f97fd2c587a3568ba81eb23f2719170501fa91922142a0 | 2027-01-06 |
| R5 | exp01-live-results | 1,423,322 | sha256:c1da2a5c9e0570335e57fdba8bc6ccfe6fb9626e61dec6ebbe3eb826cb52398e | 2027-01-08 |
| R5 | exp01-airgap-results | 3,328 | sha256:09793584ec14f1c3e310d1411bf2fcce788248ca6956adefd02c59cb03e9b249 | 2027-01-08 |
| R6 | exp01-live-results | 1,424,000 | sha256:e37f18a764ba615f67b298b8b1c42b5e0627f5db49bcba8374a1d5caf7085e82 | 2027-01-08 |
| R6 | exp01-airgap-results | 3,329 | sha256:9e1399909754e1c1286cbf941a666ab8a9d1c0b9a3a4dd523c9974e8983a1ed1 | 2027-01-08 |
| S1 | e8-runtime, e9-frontend, e10-sast, e11-e13-stack, security-intel-report | — | — | **no longer listed**: the API lists only attempt 2's artifacts for run 47882296855 |
| S2 | e8-runtime | 4,010,248 | sha256:6031a4d498d915e0a15f2447b48f0ff57d9a285ec8fff97faa5771db7a07d7a8 | 2027-03-07 |
| S2 | e9-frontend | 192,579 | sha256:4c74a07d555ce4965b44e541e57d3046ff0c0d26012b2309052fa0fb752c9157 | 2027-03-07 |
| S2 | e10-sast | 8,946 | sha256:393536d5329e290680c1174a10fd95c6b54dc7847a60f11ce28fd3a04f20f3cf | 2027-03-07 |
| S2 | e11-e13-stack | 4,008,764 | sha256:5f21850c50c345aa320031ae29a3f29d31549549dbc69b9ac617614f1fab4999 | 2027-03-07 |
| S2 | security-intel-report | 206,918 | sha256:2953f766c7aeca6e13a077cd76b02fb98590e62ca507b187553784d4662db9ab | 2027-03-07 |
| S3 | e8-runtime | 4,010,208 | sha256:618b5fa05e1669470054820fa9b670d8761836e41aaf857dea47b2c95328eca4 | 2027-03-07 |
| S3 | e9-frontend | 192,563 | sha256:b3f408da052a6a300ab467105b35dd430c6be93f53d5c1ef36d60b7635916236 | 2027-03-07 |
| S3 | e10-sast | 9,076 | sha256:4d81b49ffc3e239173ff24a579f3ed765af5e6aac4ec44910ab2d7c352fbdf98 | 2027-03-07 |
| S3 | e11-e13-stack | ≈3.82 MB | sha256:3aba599b0f60c16c9e8692f1b5d5a9ff2dd5072450bb596d76b876c9375d87c6 | 2027-03-07 |
| S3 | security-intel-report | ≈202 KB | sha256:4bb9876019782bc846513655a014540ae15107321c6a215dd72abdd3243f7ba1 | 2027-03-07 |
| S4 | e8-runtime | 5,153,333 | sha256:2ff6722268c1baeb86eb9dc364fcb3d6cd32e0f1e40261d0299557b54787f460 | 2027-03-07 |
| S4 | e9-frontend (incl. raw registry responses) | 2,385,759 | sha256:621e96dc7097aa8472a626ccb40ef90758825effe1f60d467abbbff4bfe75041 | 2027-03-07 |
| S4 | e10-sast | 9,354 | sha256:530e2c053937a069cf15bff25d7c6f10417a19f3b16fa2597578828a05541c6c | 2027-03-07 |
| S4 | e11-e13-stack | 4,011,658 | sha256:a52c5fbfcda8b051a673817dd0a23c04ac2cb0d0dadefb7fecc68bf743c0139a | 2027-03-07 |
| S4 | security-intel-report | 222,227 | sha256:13e46d8aaceba53726aad7a760a09cc8b050c18849c4c35abe59180cf7b8abb1 | 2027-03-07 |

Attempt 1 of run 47882296855 showed these digests on its page before the
re-run: security-intel-report `7cd36212…`, e8-runtime `32662f10…`,
e9-frontend `213840cb…`, e10-sast `7b507338…`, e11-e13-stack `19a0fde1…`.
Its job summary remains readable at the attempt URL.

## R1 vs R2 (phase 1)

| Measure | R1 (`27a771c`) | R2 (`6bce529`) | Cause |
|---|---|---|---|
| Unique PURLs | 4,971 | 4,973 | live dependency graph drift |
| E4 versions answered | 882 / 4,487 | 4,383 / 4,489 | R2 follows `nextPageToken` |
| E4 deprecated | 10 | 40 | same |
| E3 stable newer major | not computed | 33 of 845 | added in R2 |
| E6 checked | 882 | 1,708 | larger sample |
| E6 disagreements | 3 (Go module deprecation) | 0 | sample / native check scope |

L1 (`627bfae`, all versions, local): 4,952 unique PURLs, E4 4,365 / 4,471
answered, 43 deprecated, E3 33 of 842, E6 4,348 checked with 1 disagreement
(Go pubsub, see [E6](../experiments/E06_REGISTRY_STATUS.md)).

## S1 vs S2 vs S3 vs S4 (phase 2)

All E8, E9, E10, E12 and E13 values are identical across the four, except (see also the note below the table):

| Measure | S1 | S2 | S3 | S4 |
|---|---|---|---|---|
| ZAP UI CSP `unsafe-inline` instances | 2 | 2 | 4 | 2 |
| ZAP API CORS instances | 5 | 4 | 5 | 3 |
| API ready / queue drained (s) | 145 / 362 | 123 / 338 | 159 / 376 | 152 / 369 |
| E8 image size (node 16, bytes) | 67,117,623 | 67,117,623 | 67,117,624 | not printed |
| `image_digest` values in E12 | differ per run (fixture images rebuilt) | | | |
| gosec version reported | `dev` | `dev` | `v2.30.0` | `v2.30.0` |
| E10 table format | rule+CWE combined | combined | separate columns | separate columns |
| E9 lifecycle label | `no_lifecycle_evidence` (counted as a category) | same | `no_lifecycle_source` (not counted) | `no_lifecycle_source` |
| setup-go cache warning | yes | yes | no annotation shown | no annotation shown |


S4 also shows Bandit 8 instead of 5 findings because the commit added experiment scripts; all other E8, E9, E10, E12 and E13 values match S1-S3.