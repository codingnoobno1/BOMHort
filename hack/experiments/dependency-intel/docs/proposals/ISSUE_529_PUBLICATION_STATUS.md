# Proposal: #529 publication status (optional goal)

## Evidence
| Finding | Experiment |
|---|---|
| versionbatch returns `publishedAt` for 4,381 of 4,489 requested versions; 40 deprecated | [E4](../experiments/E04_PUBLICATION_METADATA.md) |
| Without `nextPageToken` only 882 of 4,487 were answered | E4 run 1 |
| deps.dev `isDeprecated` agrees with registry-native status on 1,708 sampled versions and on 12 control cases across 5 ecosystems | [E6](../experiments/E06_REGISTRY_STATUS.md) |
| Module-level Go deprecation needs `// Deprecated:` in `go.mod`, not only `retract` | E6 run 1 |

## Minimum change
1. Extend the existing versionbatch call (`depsdev.ResolveBatch`) to every
   distinct exact version, following `nextPageToken`.
2. Store `published_at`, `is_deprecated`, `deprecated_reason`,
   `has_slsa_provenance`, `has_attestation` as kind `publication`.
3. For flagged versions only, fetch the registry-native kind (yanked /
   retracted / deprecated / unlisted) and reason.
4. API fields; UI badge; `published_at` available to a future cooldown rule
   (#517).

## Correction to an assumption in the issue
#529 says deprecated/yanked "comes from the registry packument (deps.dev
does not carry it)". E6 shows deps.dev's `isDeprecated` does reflect
yanked, retracted and deprecated states in all 7 positive controls. The
registry is still needed for the specific kind and reason text.

## Prior work by others
GitHub user shreyashp25 asked about cache table shape and PR split
([comment](https://github.com/seebom-labs/BOMHort/issues/529#issuecomment-7454045409)).
