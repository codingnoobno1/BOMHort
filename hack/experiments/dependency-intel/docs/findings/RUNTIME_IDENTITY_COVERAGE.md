# Finding: runtime identity coverage differs by SBOM generator

## Observation
[E8](../experiments/E08_RUNTIME_IMAGE_MATRIX.md), run
[47882296855](https://github.com/codingnoobno1/BOMHort/actions/runs/47882296855)
attempts 1 and 2: for four Node.js images, Syft named the runtime with its
exact version in 8 of 8 SBOMs (CycloneDX + SPDX); Trivy in 0 of 8, judged by
component name (`node`, `nodejs`, `node.js`) and PURL
(`pkg:generic|binary|deb/*/node`).

## What is and is not established

| Statement | Established? |
|---|---|
| With default settings, Syft 1.57.2 lists a Node.js runtime component with the exact version | yes, 4 images |
| Trivy 0.77.0 SBOMs contain no component named `node`/`nodejs` with a runtime PURL | yes, 4 images |
| Trivy 0.77.0 SBOMs (CycloneDX and SPDX, default and `--detection-priority comprehensive`) contain the exact Node.js version string nowhere: no package, CPE or property | yes, 4 images, run [47922156059](https://github.com/codingnoobno1/BOMHort/actions/runs/47922156059) (full-document string search) |
| Trivy's JSON report (`--list-all-pkgs`) has the version only as image configuration (`Metadata.ImageConfig.config.Env[]` `NODE_VERSION`, and build `history[]`) | yes, 4 images, same run |
| Syft records it as component version, PURL and CPE (CycloneDX); version, PURL and CPE in `externalRefs` (SPDX) | yes, same run |
| BOMHort could evaluate runtime EOL from a Trivy SBOM | **no**: there is no runtime component, and BOMHort does not ingest image `ENV`; BOMHort has no lifecycle evaluation at all today |
| Other runtimes (Python, Java, Go) behave the same | **not tested** |
| The SBOMs from BOMHort's users look like this | **not tested** |

## Identity sources a production matcher should try, in order

| Source | Example | Confidence | Tested in E8 |
|---|---|---|---|
| PURL | `pkg:generic/node@22.23.5`, `pkg:deb/debian/nodejs@…` | high | yes |
| Component name + version | `name: node`, `version: 22.23.5` | medium | yes |
| CPE | `cpe:2.3:a:nodejs:node.js:22.23.5:…` | medium | yes (run 47922156059): present in Syft, absent in Trivy |
| SBOM properties | generator-specific `properties[]` | low, generator-specific | yes: version not found in properties of any generator |
| Image metadata | `ENV NODE_VERSION`, labels | outside the SBOM; BOMHort does not receive it | yes: `ENV NODE_VERSION` present in all four images; Trivy JSON shows it, no SBOM does |

A matcher must not invent a runtime identity from weak evidence (for
example from npm's bundled packages under `lang-pkgs:node-pkg`).

## Consequence for #510
EOL can be decided only for runtimes in the SBOM. The API should report
`runtime_not_in_sbom` (or `no_lifecycle_source`) rather than an absent EOL
field, so that "not EOL" and "not known" are different. See
[proposals/ISSUE_510_LIFECYCLE_INTELLIGENCE.md](../proposals/ISSUE_510_LIFECYCLE_INTELLIGENCE.md).

## Related prior work
GitHub user jijo-OO7 noted base-image/OS cycle extraction across BOMHort's
generator fixtures in
[#510](https://github.com/seebom-labs/BOMHort/issues/510#issuecomment-7483449624);
GitHub user antcybersec measured EOL matching coverage on 15 container images
in [#509](https://github.com/seebom-labs/BOMHort/issues/509#issuecomment-7465029412).
E8 adds a controlled comparison: same app, four runtimes, two generators,
two formats.
