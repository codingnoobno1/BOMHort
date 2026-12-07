# Proposal: #510 lifecycle (end-of-life) intelligence (primary goal)

## Evidence
| Finding | Experiment |
|---|---|
| 28 of 4,973 library-corpus PURLs match an endoflife.date product; 14 of those lack a usable version | [E5](../experiments/E05_END_OF_LIFE.md) |
| Syft names the Node.js runtime in 4 of 4 images (PURL, name, CPE); Trivy's SBOMs carry the version nowhere, also with `--detection-priority comprehensive`; only Trivy's JSON report shows the image `ENV NODE_VERSION` | [E8](../experiments/E08_RUNTIME_IMAGE_MATRIX.md) |
| Image vulnerability counts: 0 attributed to the runtime because Trivy does not identify it | E8 (run 47922156059) |
| Node 16/18 EOL, 22/24 supported: official schedule and endoflife.date agree on `isEol` | E8, E13 |
| endoflife.date reports `isMaintained: True` together with `isEol: True` for Node 16/18 | E8 |

## Minimum change
1. Daily snapshot of endoflife.date products (one request:
   `/api/v1/products/full`) into the evidence cache (kind `eol_product`).
2. Match components by PURL identifier published by endoflife.date, then by
   name for runtimes/OS (E8 rule), later CPE; record the matching source.
3. Cycle selection by major / major.minor; states `eol`, `supported`,
   `no_cycle(reason)`, `no_lifecycle_source`, `runtime_not_in_sbom`.
4. API field per component and a per-SBOM "runs EOL software" flag; UI
   column and dashboard count (#510 extension).
5. Base-image OS cycle from the `distro` qualifier / root package (as in E5).

## Open questions for the mentor
- How to treat `isMaintained: True` with `isEol: True` (vendor extended
  support?). Proposal: show `eol` with a note, using `isEol` as the decision.
- Producer-attached EOL attestations (#525) — later.

## Prior work by others
GitHub user jijo-OO7 examined base-image/OS cycle extraction across BOMHort's
generator fixtures ([comment](https://github.com/seebom-labs/BOMHort/issues/510#issuecomment-7483449624));
GitHub user antcybersec measured EOL matching coverage on container images
([comment](https://github.com/seebom-labs/BOMHort/issues/510#issuecomment-7465033714)).
E8 adds the controlled same-app/four-runtime/two-generator comparison.
