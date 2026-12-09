# Proposal: #516 integrity and provenance (optional goal)

## Evidence
| Finding | Experiment |
|---|---|
| 402 of 402 BOMHort UI hashes match the registry metadata; a one-digit change is detected | [E7](../experiments/E07_DIGEST_CONSISTENCY.md), E13 |
| SHA-512 computed from the 402 downloaded tarballs matches lockfile and registry | E7/E9 (run 47922156059) |
| `npm audit signatures`: 285 registry signatures and 132 attestations cryptographically verified; 220 packages carry attestation metadata (gap unexplained) | E7/E9 (run 47922156059) |
| npm reports provenance for 220 of 402, deps.dev for 218 | E7 |
| Package checksums are not stored in `sbom_packages` | [01_PROBLEM_STATEMENT](../01_PROBLEM_STATEMENT.md) |
| Only an image-level `image_digest` is exposed | [E12](../experiments/E12_BOMHORT_API_INTEGRATION.md) |
| Attested source repository matches the declared repository for 218 of 218 | E7, local run L1 |
| Five-repository hash corpus | pending (not run in CI; local retry lost 4 of 5 downloads) |

## Minimum change
1. **Schema (needs approval):** additive `package_hashes Array(String)`
   parallel to `package_purls`, as proposed in #516.
2. Parsers keep SPDX `checksums[]` / CycloneDX `hashes[]`.
3. npm first: compare with `dist.integrity` / `dist.shasum`; states
   `verified`, `mismatch`, `unverifiable` (no common algorithm),
   `not_evaluated`.
4. Provenance availability from the native registry (npm attestations)
   and deps.dev; stored, not verified.

## Not proposed
Our own cryptographic verification of attestations (Sigstore bundle,
builder identity). Only the npm CLI's check (`npm audit signatures`) ran; it would be a follow-up after the
availability signal exists.

## Caveat
Lockfile-derived SBOMs copy hashes from the registry, so they will almost
always verify. The check is most informative for SBOMs generated from
built artifacts or private mirrors, which none of the experiments covered.
