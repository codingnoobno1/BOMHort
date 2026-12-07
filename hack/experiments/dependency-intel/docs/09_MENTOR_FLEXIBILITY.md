# 09 Mentor flexibility

The experiments support *what* to build; *how* is open. The applicant will
follow the mentor's choice on each of the following.

| Area | Default proposal | Open alternatives |
|---|---|---|
| Database schema | One `evidence_cache` table keyed by `(kind, key)` | Extend `registry_license_cache`; per-kind tables; follow #489's shared cache type |
| Cache implementation | ClickHouse `ReplacingMergeTree(fetched_at)` + in-memory resolver cache | Different TTLs, no persistence for some kinds |
| Registry adapters | deps.dev first, registry-native only for detail | Registry-native first for npm/PyPI (resolvers already fetch those documents) |
| Implementation order | #509 → freshness → #510 → API/UI → optional | #510 first if EOL is more urgent for users |
| Ecosystems | npm, Go, Cargo, PyPI first (best deps.dev coverage in E2) | Add Maven/NuGet early if SBOMs with versions are common for users |
| API design | Nested objects per signal on `/dependencies` | Separate endpoint per signal; flat fields |
| UI design | Columns + filters + one dashboard count | Separate "outdated" view |
| Optional scope | #529 then #516, only if agreed | Either, both, or none |
| Refresh location | parsing-worker after insert + scheduled refresh | cve-refresher schedule; separate job |

What the applicant considers fixed, based on evidence:

- A failed lookup is never shown as "current" or "clean" (offline regression,
  E13).
- Cached evidence carries its age (E13 stale-cache control).
- No single combined score.
- Package records only, not file records (E12).
