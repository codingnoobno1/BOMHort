# E7 Digest consistency and provenance availability

## Research question
Does the hash an SBOM records for a package match the hash the registry
publishes for that exact version? Does npm's own provenance flag agree with
deps.dev, and does the attested source repository match the declared one?

## Motivation
#516: BOMHort reads SBOM checksums nowhere; supply-chain attacks hinge on
"right name, wrong bytes".

## Existing implementation
None. Package checksums are not stored in `sbom_packages`
([`002`](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/db/migrations/002_create_sbom_packages.up.sql)).
The npm resolver already fetches the version document that carries
`dist.integrity`.

## Hypothesis
For lockfile-derived SBOMs every hash matches (they are copied from the
registry); the check is cheap; a deliberately altered hash is detected.

## Test environment

| Item | Value |
|---|---|
| Code | `integrity()` in `pilot.py`; on `exp01` it is in the uncommitted working tree, in CI it ran from [`f0f390d`](https://github.com/codingnoobno1/BOMHort/blob/f0f390d2d7714b4804a8d690cac94169ef0321b8/hack/experiments/dependency-intel/pilot.py) |
| CI run | [47882296855](https://github.com/codingnoobno1/BOMHort/actions/runs/47882296855), attempts 1 and 2, job E9 |
| Dataset | `npm sbom --sbom-format cyclonedx --package-lock-only` on BOMHort `ui/` (lockfile sha256 `d13a66c9…10f5`) |
| Registry | registry.npmjs.org version documents; deps.dev versionbatch |
| Node / npm | v22.23.5 / 10.9.9 |

## Methodology
1. Read SBOM hashes per component (CycloneDX `hashes[]`).
2. Read registry hashes from `dist.integrity` (SHA-512) and `dist.shasum` (SHA-1).
3. `verified` if every algorithm present on both sides matches; `mismatch`
   if any differs; `unverifiable` if no common algorithm.
4. Tamper control: flip one hex digit of a verified pair and re-check.
5. Provenance: npm `dist.attestations.provenance` vs deps.dev
   `slsaProvenances[]`/`attestations[]`; attested source repository vs
   `repository` in package.json.
6. The pilot downloads no tarball. The separate check in run 47922156059
   downloads each tarball and hashes the bytes; nothing is extracted or run.

## Positive and negative controls
E13 (both attempts, all pass): identical SHA-512 → `verified`; one hex digit
altered → `mismatch`; no common algorithm → `unverifiable`; flipped hash in
the live E7 run → detected.

## Reproduction commands
```bash
export OUT=$PWD/out
bash hack/experiments/security-intel/run_frontend.sh   # runs pilot.py with --hash-corpus=corpus-ui
```
On `exp01` (committed in `aebfd60`):
```bash
bash hack/experiments/dependency-intel/fetch_hash_corpus.sh
python3 -I hack/experiments/dependency-intel/pilot.py --corpus=corpus-github
```

## Results (BOMHort UI, CI)

| Measure | Value |
|---|---|
| Hash state | 402 of 402 `verified` |
| Tamper control | detected |
| npm none / deps.dev none | 182 |
| npm attested / deps.dev attested | 218 |
| npm attested / deps.dev none | **2** |
| npm none / deps.dev attested | 0 |

So npm reports provenance for 220 of 402 packages, deps.dev for 218.

### Three integrity checks and two provenance checks, kept separate
Run [47922156059](https://github.com/codingnoobno1/BOMHort/actions/runs/47922156059)
(`592e52a`) added an independent hash and a cryptographic check
([`validate_versions.py --hash`](https://github.com/codingnoobno1/BOMHort/blob/592e52a7b22743925c95d299b95e61cfd67ef782/hack/experiments/security-intel/validate_versions.py),
`npm audit signatures`):

| Check | What is compared | Result (402 packages) |
|---|---|---|
| 1. SBOM vs registry **metadata** (pilot E7) | CycloneDX `hashes[]` vs `dist.integrity`/`dist.shasum` | 402 verified |
| 2. Lockfile vs registry metadata | `integrity` vs `dist.integrity` | 402 match |
| 3. **Independently computed** | SHA-512 of the downloaded tarball bytes (never extracted or run) vs lockfile and vs registry | 402 / 402 match (402 tarballs, HTTP 200) |
| Provenance **availability** | npm `dist.attestations` / deps.dev `slsaProvenances`+`attestations` | 220 / 218 |
| Provenance **verified** | `npm audit signatures`: registry ECDSA signatures and Sigstore attestations checked by npm | 285 signatures verified, 132 attestations verified, 0 missing, 0 invalid |

Checks 1 and 2 only compare stored values; check 3 is the only one that
looks at the bytes. Availability says an attestation exists; only
`npm audit signatures` verified any. The gap between 220 available and 132
verified attestations is **not explained** yet; `npm audit signatures` covers
installed packages only, and its audited count is in `npm-audit-signatures.txt`
(`e9-frontend` artifact, not inspected).

### Five-repository corpus
A result of "five commit-pinned npm SBOMs with 3,894 component entries" was
reported from a local run of `fetch_hash_corpus.sh` (axios, node-red,
jquery, webpack-dev-server, BOMHort ui). The script is uncommitted on
`exp01` and, although committed on `exp02-security-intel`, is not called by
that branch's workflow, so no CI run has executed it.

L1 (local run of `627bfae`, 2026-12-09) tried again: the GitHub raw downloads
for axios, node-red, jquery and webpack-dev-server failed with
`curl: (35) Recv failure: Connection was reset`, which the script reports as
"missing package.json or package-lock.json (skipped)". Only the BOMHort UI
SBOM was hashed, with the same result as CI (402/402 verified, tamper
control detected). Status after L1: pending (see the CI result below). The 3,894-entry figure is not
used anywhere in these documents. The skip message should name the download
failure; that is a script fix, not a finding.

#### CI result
Run [48363895470](https://github.com/codingnoobno1/BOMHort/actions/runs/48363895470) (`b420d77`, 2026-12-09; job summary read 2026-12-10):

| Measure | Value |
|---|---|
| SBOMs | 5 |
| Unique PURLs with a hash | 2,611 (137 skipped, no hash) |
| Verified against the registry | 2,611 of 2,611 |
| Flipped-hash control detected | yes |
| npm none / deps.dev none | 1,596 |
| npm attested / deps.dev attested | 992 |
| npm attested / deps.dev none | 22 |
| deps.dev unknown | 1 |
| Attested repository matches declared repository | 992 of 992 |

The summary does not print the number of component entries, so the 3,894
figure remains unconfirmed.

### Attested repository vs declared repository
Not printed in the CI summary. L1 printed it: for all **218** packages with
an attestation that deps.dev also reports, the attested source repository
matches the `repository` declared in package.json (0 mismatches). Local run
only.

## Failed controls
None.

## Interpretation
- The comparison is cheap (one registry document per version, already
  fetched by the npm license resolver) and the tamper control shows a
  mismatch is caught.
- Because lockfile hashes come from the registry, 402/402 shows the check
  works, not that tampering is rare.
- deps.dev missed npm provenance for 2 of 220 attested packages; the native
  registry flag is the more complete source for npm.

## Limitations
- npm only; PyPI and Maven need SBOMs that carry their hashes.
- Provenance verification relies on the npm CLI (`npm audit signatures`);
  the experiment does not verify Sigstore bundles itself. deps.dev's
  `verified` field is deps.dev's claim, not checked here.

## Proposed production contribution
Additive schema change (`package_hashes`) — needs maintainer approval — then
an npm-first comparison with `verified` / `mismatch` / `unverifiable` /
`not_evaluated`. See [ISSUE_516](../proposals/ISSUE_516_INTEGRITY_PROVENANCE.md).

## Related issues
#516 (primary), #529 (provenance availability).
