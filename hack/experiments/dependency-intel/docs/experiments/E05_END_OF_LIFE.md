# E5 Product lifecycle (end-of-life) matching

## Research question
How many PURLs in a library-heavy SBOM corpus can be matched to an
endoflife.date product and release cycle?

## Motivation
#510 asks for end-of-life signals for runtimes, base images and frameworks.

## Existing implementation
None in BOMHort.

## Hypothesis
Few library PURLs match (endoflife.date tracks products, not libraries);
frameworks do match; runtimes are mostly absent from dependency-graph SBOMs.

## Test environment
Run 2: commit `6bce529`, CI run
[47851221517](https://github.com/codingnoobno1/BOMHort/actions/runs/47851221517);
source `endoflife.date/api/v1/products/full` (one request, HTTP 200).

## Methodology
1. Match each unique PURL against a hand-kept map and against the PURL
   identifiers endoflife.date publishes per product.
2. Pick the cycle by major (or major.minor) of the installed version.
3. State: `eol`, `supported`, or `no_cycle` (product matched, no cycle for
   the version, e.g. a range or no version).

## Positive and negative controls
E13 runtime lifecycle controls (Node 16/18 eol, 22/24 supported against both
the official Node.js schedule and endoflife.date) all passed; see
[E8](E08_RUNTIME_IMAGE_MATRIX.md).

## Reproduction commands
As E1.

## Results (run 2)
- Unique PURLs: 4,973; unmatched 4,945
- Matched via endoflife.date PURL identifier: **28** (0.56%); via hand map: 0
- Of the 28: cycle EOL **5**, supported **9**, no matching cycle **14**

Selected matches:

| PURL | Product, cycle | State |
|---|---|---|
| pkg:npm/eslint@9.39.4 | eslint 9 | eol (2026-08-06) |
| pkg:npm/bootstrap@4.6.2 | bootstrap 4 | eol (2023-01-01) |
| pkg:golang/github.com/gorilla/mux@v1.8.1 | gorilla 1 | eol |
| pkg:npm/%40angular/core@22.2.6 | angular 22 | supported (eol 2028-06-30) |
| pkg:npm/react@18.3.1 | react 18 | supported |
| pkg:pypi/django | django | no_cycle (no version in SBOM) |
| pkg:maven/org.springframework.boot/spring-boot-starter-actuator | spring-boot | no_cycle (no version) |

Cross-signal observation: `eslint@9.39.4` is EOL here and deprecated in E4
("This version is no longer supported").

## Failed controls
None.

## Interpretation
Lifecycle data applies to a small, high-value subset (frameworks, runtimes,
OS). For a library-heavy SBOM most components have no lifecycle source, and
that must be shown as "no source", not as "supported". Half of the matches
(14 of 28) had no usable version.

## Limitations
- Dependency-graph SBOMs rarely list runtimes or base images; E8 tests
  container SBOMs for that.
- Cycle matching by major/minor only; products with other cycle schemes are
  not handled.

## Proposed production contribution
Match only components with a product identifier, report `no_lifecycle_source`
otherwise, and `no_cycle` with reason when the version is missing.
See [ISSUE_510](../proposals/ISSUE_510_LIFECYCLE_INTELLIGENCE.md).

## Related issues
#510.
