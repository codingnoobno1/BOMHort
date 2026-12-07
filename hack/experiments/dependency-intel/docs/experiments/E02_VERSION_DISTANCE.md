# E2 Latest version retrieval and version distance

## Research question
For each unique PURL, can deps.dev GetPackage give a "latest" version, and
how often can a definite distance (current, patch, minor, major) be computed?
Why is the rest unknown?

## Motivation
#509 asks for latest upstream version and distance; its maintainer comment
names deps.dev GetPackage as the primary source.

## Existing implementation
[`depsdev.Resolver.defaultVersion`](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/backend/internal/depsdev/resolver.go#L271)
already calls the same endpoint and returns the version with `isDefault`, but
only for license resolution, and does not store it.

## Hypothesis
deps.dev covers npm, Go, Cargo and PyPI well; NuGet and Maven coverage is
limited by missing versions in the SBOMs, not by deps.dev.

## Test environment
Same as [E1](E01_SBOM_CORPUS.md): run 2, commit `6bce529`, CI run
[47851221517](https://github.com/codingnoobno1/BOMHort/actions/runs/47851221517).

## Methodology
1. One GetPackage call per unique package (cached on disk for 200/404 only).
2. "Latest" = the version deps.dev marks `isDefault`. This is deps.dev's
   default, which is normally the highest non-prerelease release; it is not
   independently verified as "latest stable".
3. Distance ([`pilot.py` `distance()`](../../pilot.py)): numeric comparison
   of (major, minor, patch) after stripping a leading `v` and `+incompatible`.
   Go pseudo-versions are `unknown/pseudo`. An installed version higher than
   the default is counted as `current` with reason `ahead_of_default`.
4. Every `unknown` carries a reason.

## Distinctions this experiment does and does not make

| Concept | Measured? |
|---|---|
| Latest available version | No (default only) |
| Latest stable version | Approximated by deps.dev's default |
| Latest compatible version (same major) | No |
| Prerelease | Parsed (`rc`, `alpha`, `beta`, …) but not used in distance |
| Supported older release line | No (E5 covers lifecycle separately) |
| Major / minor / patch distance | Yes |
| Unknown with reason / not evaluated | Yes |

## Positive and negative controls
E13 (run [47882296855](https://github.com/codingnoobno1/BOMHort/actions/runs/47882296855)):
`express@<deps.dev default>` → `current` (pass); `express@3.0.0` → `major`
(pass); default was 5.3.0. The offline regression checks the failure path.

## Reproduction commands
As E1; E2 is part of `pilot.py`.

## Results (run 2, per unique PURL)

| Type | Total | Current | Patch | Minor | Major | Unknown | Not evaluated | Definite answer |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| cargo | 767 | 197 | 234 | 191 | 32 | 113 | 0 | 654 (85%) |
| pypi | 159 | 35 | 13 | 45 | 16 | 50 | 0 | 109 (69%) |
| golang | 1,146 | 592 | 131 | 221 | 11 | 191 | 0 | 955 (83%) |
| npm | 2,627 | 935 | 199 | 446 | 976 | 71 | 0 | 2,556 (97%) |
| nuget | 73 | 11 | 0 | 1 | 0 | 61 | 0 | 12 (16%) |
| maven | 35 | 8 | 0 | 0 | 2 | 25 | 0 | 10 (29%) |

Reasons for `unknown` (as reported by the run):

- cargo: no_version_in_sbom 112, ahead_of_default 9, package_not_in_depsdev 1
- pypi: no_version_in_sbom 50, installed_not_listed 5, ahead_of_default 1
- golang: pseudo 145, package_not_in_depsdev 40, ahead_of_default 9, latest_pseudo 6
- npm: version_is_range 70, ahead_of_default 6, unparseable 1
- nuget: no_version_in_sbom 61
- maven: no_version_in_sbom 24, ahead_of_default 2, package_not_in_depsdev 1

The reason lists also include `ahead_of_default`, which the classifier
counts as `current`; the reason list is therefore not a breakdown of the
`unknown` column alone.

## Failed controls
None.

## Interpretation
- Low NuGet and Maven coverage comes from SBOMs without versions (61 of 73,
  24 of 35), not from deps.dev.
- Go pseudo-versions (145) need commit-date comparison rather than semver.
- 976 of 2,627 npm PURLs (37%) are a major version behind deps.dev's default.

## Limitations
- Simple numeric comparison; no per-ecosystem semver rules (Maven qualifiers,
  PEP 440 epochs, npm dist-tags).
- deps.dev default is not always the newest stable release.
- One day's data.

## Proposed production contribution
Store `latest_version`, `latest_source`, `fetched_at` per package from
GetPackage; compute distance on read with per-ecosystem comparators and a
reason for `unknown`. See [ISSUE_509](../proposals/ISSUE_509_VERSION_INTELLIGENCE.md).

## Related issues
#509.
