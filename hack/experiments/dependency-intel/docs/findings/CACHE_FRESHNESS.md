# Finding: cache freshness (failed E13 control)

## What failed
E13 control `stale_cache`, run [47882296855](https://github.com/codingnoobno1/BOMHort/actions/runs/47882296855)
attempts 1 and 2:

| Case | Expected | Observed |
|---|---|---|
| Planted stale default version for `npm/left-pad` is flagged as stale | `flagged_stale` | `served_unflagged(0.0.1)` |

[`controls.py` lines 71–82](https://github.com/codingnoobno1/BOMHort/blob/f0f390d2d7714b4804a8d690cac94169ef0321b8/hack/experiments/security-intel/controls.py#L71-L82)
writes a cache file claiming deps.dev's default version of `left-pad` is
`0.0.1`, then calls the pilot's `http()`. The pilot returns the planted
answer with no indication of its age.

**Minimal reproduction:**
[`test_stale_cache.py`](https://github.com/codingnoobno1/BOMHort/blob/592e52a7b22743925c95d299b95e61cfd67ef782/hack/experiments/security-intel/test_stale_cache.py)
plants a cache file dated 2020 that says left-pad's latest version is
`0.0.1`, then shows that the pilot serves it with no `fetched_at` or stale
marker, and that the classifier consequently reports an install of `1.3.0`
as `current` (`ahead_of_default`). It needs no network and passes while the
gap exists (run [47922156059](https://github.com/codingnoobno1/BOMHort/actions/runs/47922156059):
`Ran 1 test … OK`; also run locally). It should be inverted once a freshness
policy exists.

```bash
EXP_PILOT=hack/experiments/dependency-intel/pilot.py python3 -I hack/experiments/security-intel/test_stale_cache.py -v
```

**Scope of the failure:** this is the experiment's own cache
([`pilot.py` `http()`](../../pilot.py)), not BOMHort's production cache. The
control was designed to fail, to document the gap before a production design
repeats it.

## Pilot cache

| Property | Value |
|---|---|
| Key | SHA-1 of method + URL + JSON body |
| Stored fields | `status`, `body` |
| Fetch timestamp | none |
| Expiry | none |
| Refresh | only by deleting the file |
| Failure handling | only 200/404 are cached; timeouts, refused, 429, 5xx are `not_evaluated` and retried next run |

## BOMHort production cache (for comparison)

| Property | Value | Source |
|---|---|---|
| Table | `registry_license_cache` | [migration 013](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/db/migrations/013_create_registry_license_cache.up.sql) |
| Key | `(registry, package)`, package includes version, e.g. `@scope/name@1.2.3` | same |
| Stored fields | `spdx_id`, `fetched_at DateTime DEFAULT now()` | same |
| Engine | `ReplacingMergeTree(fetched_at)`: newest row wins on merge | same |
| Expiry on load | none: [`QueryRegistryLicenseCache`](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/backend/internal/clickhouse/queries_registry_cache.go#L10) selects `package, spdx_id` and ignores `fetched_at` | queries_registry_cache.go |
| Failure handling | `""` rows (transient failures cached before #481) are skipped so they retry | same, line 27 |
| In-memory | `depsdev.Resolver` keeps an in-memory `license.ResolverCache`; negatives cached with a reason | [resolver.go](https://github.com/codingnoobno1/BOMHort/blob/6bce5290ded00cc9a855579d38d1a8d0d4d71471/backend/internal/depsdev/resolver.go#L51) |

For licenses of an exact version this is reasonable: the license of
`name@1.2.3` rarely changes. It is not reasonable for dependency
intelligence, because much of that evidence is mutable.

## Mutable versus immutable evidence

| Evidence | Keyed by | Changes over time? | Suggested expiry |
|---|---|---|---|
| License of `name@version` | version | rarely | long (as today) |
| Artifact hash of `name@version` | version | no (registry immutability) | none; re-check only on mismatch |
| `publishedAt` | version | no | none |
| Latest / default version | **package** | yes, with every release | short (e.g. 24 h) |
| Deprecated / yanked / retracted | version | yes, can be set later | medium (e.g. 7 d) |
| Provenance availability | version | rarely (can be added later) | medium |
| EOL cycle dates | product | yes, when a vendor announces | medium (e.g. 7 d) |

The expiry values are placeholders for discussion with the mentor.

## Proposed freshness policy
Each cached evidence row stores:

| Field | Purpose |
|---|---|
| `source` | `depsdev`, `npm`, `endoflife.date`, … |
| `fetched_at` | when the value was obtained |
| `expires_at` | `fetched_at` + per-kind TTL |
| `state` | `available` / `negative` / `missing` / `not_evaluated` |
| `refresh_failed_at`, `refresh_failure_reason` | last refresh attempt that did not complete |

On read: if `now > expires_at` and refresh failed, the API returns the old
value **with** `stale: true` and the failure reason; it never returns it as
current without age. See [proposals/EVIDENCE_CACHE_DESIGN.md](../proposals/EVIDENCE_CACHE_DESIGN.md).

No production cache behaviour is changed by this documentation.
