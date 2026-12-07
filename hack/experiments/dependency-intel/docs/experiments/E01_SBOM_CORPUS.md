# E1 SBOM corpus and package coverage

## Research question
How many components in real SBOMs carry what a version lookup needs (a PURL,
an exact version), and how many reach the only code path in BOMHort that asks
a registry for a package's version list today?

## Motivation
#509 proposes to reuse the registry resolvers. Those resolvers only see
packages with an unknown license ([`registry_resolvers.go:155`](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/backend/cmd/parsing-worker/registry_resolvers.go#L155)).
E1 measures how much of an inventory that gate lets through.

## Existing implementation
- [`applyRegistryResolvers`](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/backend/cmd/parsing-worker/registry_resolvers.go#L155): skips known licenses.
- [`depsdev.Resolver.Resolve`](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/backend/internal/depsdev/resolver.go#L87): calls `defaultVersion` (GetPackage) only for a PURL without a usable version.
- E1 counts a PURL as "reaches GetPackage today" when its license is unknown and it has no exact version.

## Hypothesis
Most PURLs carry an exact version and a known license, so the current gate
reaches only a small fraction; a separate pass is needed for #509.

## Test environment

| Item | Run 1 | Run 2 (reference) |
|---|---|---|
| Commit | [`27a771c`](https://github.com/codingnoobno1/BOMHort/commit/27a771caf664b7909ed555837c5acf794e21fa44) | [`6bce529`](https://github.com/codingnoobno1/BOMHort/commit/6bce5290ded00cc9a855579d38d1a8d0d4d71471) |
| Branch | `exp01` | `exp01` |
| CI run | [47843041040](https://github.com/codingnoobno1/BOMHort/actions/runs/47843041040), attempt 1 | [47851221517](https://github.com/codingnoobno1/BOMHort/actions/runs/47851221517), attempt 1 |
| Started (UTC) | 2026-12-07 14:32:06 | 2026-12-07 15:12:39 |
| OS | GitHub `ubuntu-latest` | GitHub `ubuntu-latest` |
| Dataset | 12 GitHub dependency-graph SBOMs (SPDX 2.3), [`repos.txt`](../../repos.txt), fetched at run time | same list, fetched again |
| Python | runner default, version not recorded | same |

## Methodology
1. [`fetch_corpus.sh`](../../fetch_corpus.sh) downloads each repository's dependency-graph SBOM.
2. [`pilot.py`](../../pilot.py) reads every package, strips PURL qualifiers and subpath, deduplicates.
3. Per PURL type: exact version (no range characters, not empty/`unknown`), range, unknown license (`""`, `NOASSERTION`, `NONE` in every SBOM where it appears), reaches GetPackage today.

## Positive and negative controls
No dedicated control. Consistency check: the same corpus list fetched twice
40 minutes apart produced 4,971 and 4,973 unique PURLs (2 Go PURLs differ),
showing the live dependency graph drifts.

## Reproduction commands
```bash
export EXP_DIR=/tmp/exp
bash hack/experiments/dependency-intel/fetch_corpus.sh
python3 -I hack/experiments/dependency-intel/pilot.py --corpus=corpus-github
python3 -I hack/experiments/dependency-intel/report.py live_corpus-github
```

## Results (run 2)

SBOMs 12; component entries 9,598; entries without a PURL 0.

| Type | Unique PURLs | Exact version | Range | License unknown | Reaches GetPackage today |
|---|---:|---:|---:|---:|---:|
| npm | 2,627 | 2,627 | 70 | 0 | 0 |
| golang | 1,146 | 1,146 | 0 | 5 | 0 |
| cargo | 767 | 654 | 0 | 113 | 113 |
| pypi | 159 | 109 | 0 | 50 | 50 |
| githubactions | 147 | 147 | 13 | 147 | 0 |
| nuget | 73 | 12 | 0 | 63 | 61 |
| maven | 35 | 11 | 0 | 25 | 24 |
| github | 12 | 12 | 0 | 0 | 0 |
| gem | 7 | 3 | 0 | 4 | 0 |
| **all** | **4,973** | **4,721** | **83** | **407** | **248** |

- 248 of 4,973 unique PURLs (4.99%) reach the GetPackage call today.
- 4,721 of 4,973 (94.93%) carry an exact version.
- The "exact version" and "range" columns overlap for npm and GitHub Actions:
  the exact-version test treats `^1.2.3` as a version string; E2 then reports
  those 70 npm PURLs as `version_is_range`.

## Failed controls
None.

## Interpretation
The license gate would let 5% of PURLs reach a version lookup, and none of
the npm or Go ones. #509 needs a pass that is independent of license state.

## Limitations
- One SBOM generator (GitHub dependency graph); other generators produce
  different PURL and version coverage (see E8, E12).
- Corpus not commit-pinned; numbers vary slightly between runs.
- The reported "4,971 unique PURLs" figure is run 1; run 2 gives 4,973.

## Proposed production contribution
Run the version and publication passes over every distinct `purl@version`
after insert, not inside the license resolver chain.

## Related issues
#509 (primary), #529.
