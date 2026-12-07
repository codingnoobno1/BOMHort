# E9 BOMHort frontend dependency intelligence

## Research question
On BOMHort's own Angular frontend, what do vulnerability scanners report,
and what do version, publication and integrity signals add for the same
installed packages? Do the version results hold against registry metadata?

## Motivation
Tests hypothesis H1: a package with no reported vulnerability can still be
outdated, deprecated or unverifiable — on a real, maintained codebase rather
than a public corpus.

## Existing implementation
BOMHort would report vulnerabilities and licenses for this SBOM (E12 shows 0
vulnerability findings for `bomhort-ui.cdx.json`).

## Hypothesis
Zero or few vulnerabilities, but a substantial share of outdated packages.

## Test environment

| Item | Value |
|---|---|
| Commits | `f0f390d`, `a24a430`, [`592e52a`](https://github.com/codingnoobno1/BOMHort/commit/592e52a7b22743925c95d299b95e61cfd67ef782) (`exp02-security-intel`) |
| CI runs | [47882296855](https://github.com/codingnoobno1/BOMHort/actions/runs/47882296855) attempts 1 and 2; [47914343201](https://github.com/codingnoobno1/BOMHort/actions/runs/47914343201); [47922156059](https://github.com/codingnoobno1/BOMHort/actions/runs/47922156059) (registry validation, hashing, signatures; job 21:22–21:29 UTC, 2026-12-07) |
| Node / npm | v22.23.5 / 10.9.9 (setup-node) |
| Trivy | 0.77.0, DB updated 2026-12-07T13:03:22Z (recorded in run 47922156059) |
| Dataset | `ui/package-lock.json`, sha256 `d13a66c9232e4137fa4a19aa0dc148bcc4cebb3b8712698aed3a0d50021110f5` |
| Registries | registry.npmjs.org (abbreviated packuments, tarballs), api.deps.dev |

## Methodology
[`run_frontend.sh`](https://github.com/codingnoobno1/BOMHort/blob/592e52a7b22743925c95d299b95e61cfd67ef782/hack/experiments/security-intel/run_frontend.sh):

1. `npm ci --ignore-scripts --no-audit --no-fund` (no install scripts run);
   lockfile sha256 compared before and after.
2. `npm audit --json`; `npm outdated --json --long` **and**
   `npm outdated --all --json --long`; `npm audit signatures`; `npm sbom`
   (CycloneDX and SPDX, `--package-lock-only`); `trivy fs --scanners vuln,license`.
3. The unchanged `pilot.py` on the npm SBOM: E2 distance against deps.dev's
   default version, E4 publication/provenance, E6 native status, E7 hashes.
4. [`compare_frontend.py`](https://github.com/codingnoobno1/BOMHort/blob/592e52a7b22743925c95d299b95e61cfd67ef782/hack/experiments/security-intel/compare_frontend.py)
   joins all sources by exact `name@version` from the lockfile.
5. [`validate_versions.py --hash`](https://github.com/codingnoobno1/BOMHort/blob/592e52a7b22743925c95d299b95e61cfd67ef782/hack/experiments/security-intel/validate_versions.py)
   reads the npm abbreviated packument of every installed package and
   computes, independently of deps.dev: `latest` dist-tag, highest stable,
   highest including prereleases, highest within `^installed`, highest within
   the declared range (direct dependencies), other dist-tags on the installed
   major, and the registry's own `deprecated`. It downloads every tarball,
   hashes the bytes with SHA-512 (never extracted or run) and compares with
   the lockfile and the registry metadata.

## Positive and negative controls
- Lockfile unchanged after install: yes (all runs).
- E13: version-distance controls (express current/major), E6 publication
  controls, E7 hash controls (identical, altered, no common algorithm) — all pass.
- Registry lookups other than HTTP 200 are `not_evaluated`: 0 in run 47922156059.

## Reproduction commands
```bash
export OUT=$PWD/out
bash hack/experiments/security-intel/install_tools.sh trivy
bash hack/experiments/security-intel/run_frontend.sh
```

## Results (identical in all four runs where measured)

| Measure | Value |
|---|---|
| Installed packages (lockfile) | 402 (18 direct) |
| In npm SBOM | 402 |
| npm audit | 0 (info 0, low 0, moderate 0, high 0, critical 0) |
| Trivy fs | 0 vulnerable packages |
| Scanner agreement | both "no vulnerability" for 402 of 402 |

### Version distance: deps.dev vs npm registry (402 packages)

| Class | deps.dev default (E2 classifier) | npm registry, highest stable (run 47922156059) |
|---|---:|---:|
| current | 191 (47.51%) | 187 |
| ahead (installed prerelease above latest stable) | counted as current | 4 |
| patch | 41 (10.20%) | 41 |
| minor | 117 (29.10%) | 117 |
| major | 53 (13.18%) | 53 |
| **behind** | **211 (52.49%)** | **211** |

Per package, the two sources agree on every behind class: 211 of 211 behind
per deps.dev are behind by the same class per the registry; the 4
deps.dev-"current" packages are prerelease installs (`@emnapi/core` and
`@emnapi/runtime` 2.0.0-alpha.6, `@jridgewell/gen-mapping` 0.4.0-beta.0,
`gensync` 1.0.0-beta.2). All 211 have no reported vulnerability.

### Distinctions measured (run 47922156059)

| Concept | Result |
|---|---|
| Latest available (incl. prerelease) | highest published version is a prerelease for 39 packages |
| Latest stable vs `latest` dist-tag | differ for 2 packages: `gensync` (dist-tag `latest` is 1.0.0-beta.2, a prerelease), `@vitest/runner` (dist-tag 4.1.11 trails installed 4.1.12) |
| Latest compatible (`^installed`) | 134 of the 158 minor/patch-behind packages have a newer version inside `^installed` |
| Declared range (direct deps) | caps 2 of 18 below latest stable: `typescript ~6.0.3` allows only 6.0.3 (latest 7.0.2); `vitest ^4.1.12` stays on 4.x (latest 5.1.2) |
| Prerelease installed | 4 |
| Supported older release line | 12 major-behind packages have a dist-tag on the installed major (e.g. `@vitest/expect` `V4`, `@emnapi/wasi-threads` `legacy`) — a hint, not a support statement |
| Registry-native `deprecated` | 0 of 402 (deps.dev `isDeprecated` also 0) |
| Outdated = vulnerable | **no**; none of the 211 has a known vulnerability |

### `npm outdated` coverage (run 47922156059, same install)

| Invocation | Entries reported | current ≠ latest | without installed version |
|---|---:|---:|---:|
| `npm outdated --json --long` | 14 | 14 | 0 |
| `npm outdated --all --json --long` | 468 | 468 | 170 |

The default invocation's 14 entries are consistent with npm's documented
default of top-level dependencies only (at most the 18 declared in
`ui/package.json`); the entries were not matched one by one. With `--all` it
reports transitive entries too;
170 of the 468 have no installed version, most likely optional
platform-specific packages not installed on the Linux runner (not verified
entry by entry). The 211 figure comes from the E2 classifier and the
registry validation, not from `npm outdated`.

### Publication, integrity and provenance

| Check | Result | Denominator |
|---|---|---|
| deps.dev `isDeprecated` / registry `deprecated` | 0 / 0 | 402 |
| E6 native vs deps.dev | 403 checked, 0 disagreements | 403 versions in the SBOM |
| SBOM hash vs registry **metadata** integrity (E7 pilot) | 402 verified; tamper control detected | 402 |
| Lockfile integrity vs registry metadata | 402 match | 402 |
| SHA-512 **computed from downloaded tarball** vs lockfile / vs registry | 402 / 402 match | 402 tarballs (HTTP 200) |
| Provenance **availability**: npm attested / deps.dev attested | 220 / 218 (2 npm-only) | 402 |
| **Cryptographically verified** by `npm audit signatures` | 285 registry signatures, 132 attestations, 0 missing, 0 invalid | packages npm audited (count not extracted) |

The 132 verified attestations against 220 with attestation metadata is
not explained yet. `npm audit signatures` checks only packages installed in
`node_modules`; the audited count is in `npm-audit-signatures.txt` in the
`e9-frontend` artifact (not inspected). **Status: open.**

The 403 vs 402 difference: the E6 count is over versions in the npm SBOM,
which has 406 components including the root project and workspace entries;
the extra entry was not broken down.

## Failed controls
None in E9.

## Interpretation
On BOMHort's own frontend, vulnerability scanning returns a clean result
while 211 of 402 installed packages (52.49%) are behind the latest stable
release, confirmed independently by deps.dev and the npm registry, and 53
(13.18%) are a major version behind. "Latest" must name its source: the
`latest` dist-tag, the highest stable version and the highest compatible
version differ for real packages. The result supports #509 as a separate
signal; it does not show that these packages are risky.

## Limitations
- One lockfile; a frontend kept current by Dependabot is likely better than
  average, so this is not a population estimate.
- Range parsing handles `^ ~ = >= x` ranges only.
- Many "behind" packages are transitive and constrained by their parents.
- Lockfile hashes come from the registry, so 402/402 matches show the
  checks work, not that tampering is rare.

## Proposed production contribution
Distance per installed package with `direct`/`transitive` scope, the source
of "latest" (dist-tag or highest stable), the latest compatible version, and
the reason for `unknown`. See [ISSUE_509](../proposals/ISSUE_509_VERSION_INTELLIGENCE.md).

## Related issues
#509 (primary), #529 and #516 (publication and integrity observations).
