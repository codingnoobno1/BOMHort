# 02 Mentorship objectives

The four issues carry the `mentorship-reserved` label upstream. This page
states what the applicant proposes to deliver and what is optional. Scope is
the mentor's decision; see [09_MENTOR_FLEXIBILITY.md](09_MENTOR_FLEXIBILITY.md).

## Primary goals

| Goal | Issue | Deliverable | Supported by |
|---|---|---|---|
| Version intelligence | [#509](https://github.com/seebom-labs/BOMHort/issues/509) | Latest stable version, source and fetch time per package; ecosystem-aware distance (major/minor/patch, Go major-module path); reason for every `unknown` | E1, E2, E3, E9 |
| End-of-life intelligence | [#510](https://github.com/seebom-labs/BOMHort/issues/510) | endoflife.date cycles matched to runtime, OS and framework components; "runtime not in SBOM" reported as such | E5, E8 |
| Evidence freshness and unknown states | #509, #510 | `fetched_at`, `expires_at`, `source`, explicit state (`available` / `negative` / `missing` / `not_evaluated`) per signal; a failed lookup is never shown as "no problem" | Offline regression, E13 stale-cache control, [findings/NONEXISTENT_SBOM_API.md](findings/NONEXISTENT_SBOM_API.md) |
| API and UI integration | #509, #510 | Fields on existing dependency endpoints, a filter and a column in the UI | E12 |
| Tests and documentation | all | Unit tests with recorded fixtures, integration test on the existing compose stack, user docs | — |

## Optional goals (subject to mentor approval)

| Goal | Issue | Deliverable | Supported by |
|---|---|---|---|
| Publication status | [#529](https://github.com/seebom-labs/BOMHort/issues/529) | `publishedAt`, deprecated/yanked/retracted/unlisted with reason, from deps.dev `versionbatch` plus registry-native checks | E4, E6 |
| Integrity and provenance | [#516](https://github.com/seebom-labs/BOMHort/issues/516) | Store package hashes (schema change), compare with registry for npm first; record provenance availability | E7 |

Cryptographic verification of provenance (Sigstore bundle verification,
builder identity policy) is not proposed for the 12 weeks: no experiment
tested it, and #516's own text separates "carries an attestation" from
"verified".

## What the mentorship is not expected to deliver

- A single combined risk score. Each signal answers a different question
  ([proposals/API_UI_INTEGRATION.md](proposals/API_UI_INTEGRATION.md)).
- Fixes for E10/E11 scanner observations. They are raw output for maintainers
  to triage.
- Changes to BOMHort's vulnerability matching.
