# E3 Go cross-major module detection

## Research question
In Go, `example.com/m/v2` is a different module from `example.com/m`. How
many Go modules in the corpus have a newer major module that a
same-path version comparison cannot see?

## Motivation
#509 distance for Go is misleading if `github.com/x/y` reports "current"
while `github.com/x/y/v2` exists.

## Existing implementation
None in BOMHort.

## Hypothesis
A small but non-zero share of Go modules have a newer major module path.

## Test environment
Run 2: commit `6bce529`, CI run
[47851221517](https://github.com/codingnoobno1/BOMHort/actions/runs/47851221517).
Run 1 ([47843041040](https://github.com/codingnoobno1/BOMHort/actions/runs/47843041040))
did not yet separate stable from prerelease/pseudo defaults.

## Methodology
For each Go module path, derive `/v(N+1)` (N = current major suffix, or 1)
and call GetPackage. If the module exists, record its default version and
whether that default is a stable release (not prerelease, not pseudo-version).

## Positive and negative controls
Examples from the run act as spot checks: `go.yaml.in/yaml/v3 → /v4`
(default v4.0.0, stable); `github.com/emirpasic/gods → /v2` (default
v2.0.0-alpha, not stable).

## Reproduction commands
As E1.

## Results (run 2)
- Go modules probed: **845**
- With a newer major module on deps.dev: **49** (5.8%)
- Of which the default is a stable release: **33** (3.9% of 845)

Examples (from the run summary):

| Module | Newer major | Default | Distance on own path |
|---|---|---|---|
| go.yaml.in/yaml/v3 | go.yaml.in/yaml/v4 | v4.0.0 | patch |
| sigs.k8s.io/structured-merge-diff/v6 | …/v7 | v7.0.1 | current |
| go.yaml.in/yaml/v2 | go.yaml.in/yaml/v3 | v3.0.6 | patch |
| gomodules.xyz/jsonpatch/v2 | …/v3 | v3.0.1 | minor |
| cloud.google.com/go/pubsub | …/v2 | v2.9.0 | minor |
| github.com/go-git/go-git/v5 | …/v6 | v6.0.0-beta.2 | patch (not stable) |

`sigs.k8s.io/structured-merge-diff/v6` shows the blind spot: "current" on
its own path while v7 is published.

## Failed controls
None.

## Interpretation
33 of 845 modules (3.9%) would be reported current or patch-behind while a
stable new major module exists. Small in share, but each is a migration
signal a same-path comparison never shows.

## Limitations
- Only `/v(N+1)` is probed, not `/v(N+2)`.
- Skipped: `stdlib`, `gopkg.in/*` (uses `.vN`), and modules GetPackage did
  not answer with 200.
- Depends on deps.dev having indexed the new module.
- Count of 845 probed vs 1,146 Go PURLs: probes are per module path, not per
  version.

## Proposed production contribution
For Go, store `newer_major_module` and its default next to the same-path
distance; show both. See [ISSUE_509](../proposals/ISSUE_509_VERSION_INTELLIGENCE.md).

## Related issues
#509.
