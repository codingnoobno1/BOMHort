# E4 Publication timestamps, deprecation and provenance metadata

## Research question
For every exact version in the corpus, does deps.dev `v3alpha/versionbatch`
return `publishedAt`, `isDeprecated` (+ reason), `slsaProvenances[]` and
`attestations[]`?

## Motivation
#529 proposes one versionbatch lookup per distinct `(purl, version)`. BOMHort
already calls versionbatch, but only for unknown licenses.

## Existing implementation
[`depsdev.Resolver.ResolveBatch`](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/backend/internal/depsdev/resolver.go#L154)
uses the same endpoint (batch size up to 5,000) and reads licenses only.

## Hypothesis
Nearly every exact version deps.dev knows has `publishedAt`; deprecation is
rare; provenance is common for npm only.

## Test environment

| Item | Run 1 | Run 2 (reference) |
|---|---|---|
| Commit | `27a771c` | `6bce529` |
| CI run | [47843041040](https://github.com/codingnoobno1/BOMHort/actions/runs/47843041040) | [47851221517](https://github.com/codingnoobno1/BOMHort/actions/runs/47851221517) |
| Pagination | first page only | follows `nextPageToken` |

## Methodology
Send all exact versions in batches; follow `nextPageToken` (added in
`6bce529`); count answered, unknown, `publishedAt`, `isDeprecated`; age =
run date (fixed at 2026-12-07 in `pilot.py`) minus `publishedAt`.

## Positive and negative controls
Run 1 is an accidental negative control: without pagination only 882 of 4,487
versions were answered. Run 2 fixed this. E13 publication-status controls
(below) check `isDeprecated` on known cases.

## Reproduction commands
As E1.

## Results

| Metric | Run 1 | Run 2 |
|---|---:|---:|
| Exact versions requested | 4,487 | 4,489 |
| Answered | 882 | 4,383 |
| Unknown to deps.dev | 18 | 106 |
| With `publishedAt` | 882 | 4,381 |
| `isDeprecated` | 10 | 40 |
| Median age (days) | 335 | 405 |
| Older than 2 years | 316 | 1,661 |

Run 2: 4,381 of 4,489 requested versions (97.6%) have `publishedAt`; 40 are
deprecated (0.9%).

Deprecated examples (run 2): `@types/uuid@11.0.0`, `uuid@8.3.2`,
`uuid@9.0.1`, `eslint@9.39.4`, `glob@7.2.3`, `xterm@4.19.0`,
`popper.js@1.16.1`.

### Provenance counts
The figures "690 npm provenance records and 40 PyPI attestation records"
were reported from an earlier local cache analysis. Neither of the two earlier run summaries
prints provenance counts, and the run artifacts (`exp01-live-results`,
available until 2027-01-06) have not been inspected for them.
**Status: checked in CI.** Run [48363895470](https://github.com/codingnoobno1/BOMHort/actions/runs/48363895470) (`b420d77`, read 2026-12-10) prints 689 of 2,543 npm versions with provenance and 40 of 108 PyPI versions with an attestation, so quote 689 rather than 690. The local run L1 of
`627bfae` (2026-12-09, see [RUN_INDEX](../evidence/RUN_INDEX.md)) printed
689 of 2,544 npm versions with SLSA provenance and an attestation, and 40 of
108 PyPI versions with an attestation, all marked verified by deps.dev. The E9 run did measure provenance on BOMHort's own
lockfile: 218 of 402 installed packages have deps.dev provenance
([E9](E09_FRONTEND_SECURITY_INTELLIGENCE.md)).

### Discrepancy with previously reported figures
A figure of "4,379 of 4,487 versions with publication timestamps" was
reported earlier. Neither CI run matches it (run 1: 882 of 4,487; run 2:
4,381 of 4,489). The CI figures above supersede it.

## Failed controls
None in E4 itself.

## Interpretation
versionbatch answers `publishedAt` for nearly all versions deps.dev knows,
in one batched call. Pagination is required: without it 80% of versions
were silently missing, which is the same failure mode (absence shown as
nothing) that the evidence-state design addresses.

## Limitations
- `isDeprecated` in deps.dev includes yanked/retracted (E6 shows this).
- Ages depend on the fixed run date.

## Proposed production contribution
Extend the existing versionbatch call to all distinct versions after
ingestion and store `published_at`, `is_deprecated`, `deprecated_reason`,
`has_slsa_provenance`, `has_attestation` with `fetched_at`.
See [ISSUE_529](../proposals/ISSUE_529_PUBLICATION_STATUS.md).

## Related issues
#529 (primary), #516 (provenance availability), #517 (cooldown, mentioned in #529).
