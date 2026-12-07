# Offline regression (air-gapped simulation)

## Research question
When deps.dev is unreachable, is every lookup reported as `not_evaluated`,
and is none reported as `current`?

## Motivation
BOMHort is deployed in air-gapped and rate-limited environments. A version
lookup that fails must not look like "up to date".

## Existing implementation
BOMHort's deps.dev `defaultVersion` returns `("", "")` on network errors
([`resolver.go:271`](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/backend/internal/depsdev/resolver.go#L271)),
which callers must not cache as a negative. The pilot applies the same rule:
only 200 and 404 are cached ([`pilot.py` `http()`](../../pilot.py)).

## Hypothesis
All lookups come out `not_evaluated`.

## Test environment

| Item | Run 1 | Run 2 |
|---|---|---|
| Commit | `27a771c` | `6bce529` |
| CI run, job | [47843041040](https://github.com/codingnoobno1/BOMHort/actions/runs/47843041040) "Air-gapped simulation" | [47851221517](https://github.com/codingnoobno1/BOMHort/actions/runs/47851221517) "Air-gapped simulation" |
| Dataset | SBOM fixtures tracked in the repository (`git ls-files '*.cdx.json' '*.spdx.json' '*.spdx3.json'`) |
| deps.dev | pointed at `http://127.0.0.1:9` (closed port) by `--offline-sim` |

## Methodology
Run the pilot with `--offline-sim --skip-crosscheck`; the workflow then fails
the job if any E2 lookup is classified other than `not_evaluated`.

## Positive and negative controls
The assertion step is the control. E13 adds: connection refused →
`not_evaluated` (pass); unknown package (404) → `not_found` (pass).

## Reproduction commands
```bash
export EXP_DIR=/tmp/exp-airgap
mkdir -p "$EXP_DIR/corpus" "$EXP_DIR/results"
git ls-files '*.cdx.json' '*.spdx.json' '*.spdx3.json' | while read -r f; do cp "$f" "$EXP_DIR/corpus/$(echo "$f" | tr '/' '_')"; done
python3 -I hack/experiments/dependency-intel/pilot.py --corpus=corpus --offline-sim --skip-crosscheck
```

## Results

| Run | Lookups | All `not_evaluated` | HTTP to closed port |
|---|---:|---|---|
| 1 | 83 | True | 69 refused connections |
| 2 | 83 | True | 69 refused connections |

83 is the number of E2 classifications (unique PURLs), 69 the number of
network attempts. The difference is consistent with one GetPackage call per
package name shared by several PURLs; the summary does not break it down. endoflife.date was reachable in
both runs (1 request, 200), so E5 was not part of the offline test.

## Failed controls
None.

## Interpretation
The rule "only definite answers are cached; everything else is
`not_evaluated`" holds in the pilot. The same rule must hold in production,
together with expiry (see [findings/CACHE_FRESHNESS.md](../findings/CACHE_FRESHNESS.md)),
because the stale-cache control shows a different failure: a cached value
served without age.

## Limitations
Only deps.dev was blocked; registries and endoflife.date were not. Small
corpus (repository fixtures).

## Proposed production contribution
Unit tests with an unreachable base URL for every new evidence source,
asserting `not_evaluated`.

## Related issues
#509, #510, #529, #516.
