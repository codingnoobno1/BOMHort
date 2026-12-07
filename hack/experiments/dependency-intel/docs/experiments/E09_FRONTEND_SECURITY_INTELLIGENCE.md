# E9 BOMHort frontend dependency intelligence

## Research question
On BOMHort's own Angular frontend, what do vulnerability scanners report,
and what do version, publication and integrity signals add for the same
installed packages?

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
| Commit | `f0f390d` (`exp02-security-intel`) |
| CI run | [47882296855](https://github.com/codingnoobno1/BOMHort/actions/runs/47882296855) attempt 1 (17:44–17:49 UTC) and attempt 2 (19:06–19:11 UTC), 2026-12-07 |
| Node / npm | v22.23.5 / 10.9.9 (setup-node) |
| Trivy | 0.77.0 |
| Dataset | `ui/package-lock.json`, sha256 `d13a66c9232e4137fa4a19aa0dc148bcc4cebb3b8712698aed3a0d50021110f5` |
| Registries | registry.npmjs.org, api.deps.dev |

## Methodology
[`run_frontend.sh`](https://github.com/codingnoobno1/BOMHort/blob/f0f390d2d7714b4804a8d690cac94169ef0321b8/hack/experiments/security-intel/run_frontend.sh):

1. `npm ci --ignore-scripts --no-audit --no-fund` (no install scripts run);
   lockfile sha256 compared before and after.
2. `npm audit --json`; `npm outdated --json --long`; `npm sbom` (CycloneDX
   and SPDX, `--package-lock-only`); `trivy fs --scanners vuln,license` on
   the lockfile.
3. The unchanged `pilot.py` on the npm SBOM: E2 distance against deps.dev's
   default version, E4 publication/provenance, E6 native status, E7 hashes.
4. [`compare_frontend.py`](https://github.com/codingnoobno1/BOMHort/blob/f0f390d2d7714b4804a8d690cac94169ef0321b8/hack/experiments/security-intel/compare_frontend.py)
   joins all sources by exact `name@version` from the lockfile.

**`npm outdated` coverage:** invoked **without `--all`**, so it lists direct
dependencies only. The 211 figure below comes from the E2 classifier over all
installed packages, not from `npm outdated`.

## Positive and negative controls
- Lockfile unchanged after install: yes.
- E13: version-distance controls (express current/major), E6 publication
  controls, E7 hash controls — all pass.

## Reproduction commands
```bash
export OUT=$PWD/out
bash hack/experiments/security-intel/install_tools.sh trivy
bash hack/experiments/security-intel/run_frontend.sh
```

## Results (identical in attempts 1 and 2)

| Measure | Value |
|---|---|
| Installed packages (lockfile) | 402 (18 direct) |
| In npm SBOM | 402 |
| npm audit | 0 (info 0, low 0, moderate 0, high 0, critical 0) |
| Trivy fs | 0 vulnerable packages |
| Scanner agreement | both "no vulnerability" for 402 of 402 |

Version distance against deps.dev's default (402 packages):

| Class | Count | Share |
|---|---:|---:|
| current | 191 | 47.51% |
| patch | 41 | 10.20% |
| minor | 117 | 29.10% |
| major | 53 | 13.18% |
| **behind (patch + minor + major)** | **211** | **52.49%** |

All 211 have no reported vulnerability. Examples (direct dev
dependencies): `typescript@6.0.3 → 7.0.2`, `vitest@4.1.12 → 5.1.2`.

Other signals:

| Signal | Result | Denominator |
|---|---|---|
| deps.dev `isDeprecated` | 0 | 402 |
| E6 native vs deps.dev | 403 checked, 0 disagreements | 403 versions in the SBOM |
| E7 hash state | 402 verified, tamper control detected | 402 |
| Provenance (deps.dev) | 218 present, 184 absent | 402 |
| npm attested, deps.dev not | 2 | 402 |
| Lifecycle source | 1 package matched (supported), 401 no source | 402 |

The 403 vs 402 difference: the E6 count is over versions in the npm SBOM,
which has 406 components including the root project and workspace entries;
the exact composition of the extra entry was not broken down.

### What "behind" does and does not mean here

| Concept | Measured |
|---|---|
| Latest available / latest stable | deps.dev default only |
| Latest compatible (within the declared range) | no; `npm outdated` "wanted" exists for direct deps only |
| Prerelease | not counted as latest by deps.dev default |
| Supported older line | no |
| Outdated = vulnerable | **no**; none of the 211 has a known vulnerability |

## Failed controls
None in E9.

## Interpretation
On BOMHort's own frontend, vulnerability scanning returns a clean result
while 52.49% of installed packages are behind the default upstream version
and 13.18% at least one major behind. This supports #509 as a separate
signal. It does not show that these packages are risky.

## Limitations
- One lockfile; a frontend kept current by Dependabot is likely better than
  average, so this is not a population estimate.
- deps.dev default ≠ guaranteed latest stable.
- Many "behind" packages are transitive and constrained by their parents.

## Proposed production contribution
Distance per installed package with `direct`/`transitive` scope and the
reason for `unknown`. See [ISSUE_509](../proposals/ISSUE_509_VERSION_INTELLIGENCE.md).

## Related issues
#509 (primary), #529 and #516 (publication and integrity observations).
