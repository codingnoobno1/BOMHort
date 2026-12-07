# E11 Dynamic application security testing (DAST)

## Research question
What does a passive OWASP ZAP baseline scan observe on a locally deployed,
disposable BOMHort (UI and API)?

## Motivation
Completes H3 (SAST, DAST and dependency scanning answer different
questions). Not a mentorship deliverable.

## Existing implementation
BOMHort's UI is served by nginx (`ui` service); the API by `api-gateway`.

## Hypothesis
Findings are response-header and browser-policy observations, unrelated to
dependency versions.

## Test environment

| Item | Value |
|---|---|
| Commit | `f0f390d` |
| CI run | [47882296855](https://github.com/codingnoobno1/BOMHort/actions/runs/47882296855), attempt 1 (stack 17:49–17:57 UTC), attempt 2 (19:11–19:19 UTC) |
| Target | `docker compose up --build` of BOMHort on the CI runner, ports 8090 (UI) and 8080 (API). Authorised local deployment only; torn down with `docker compose down -v` |
| Configuration | `.env.example` with `SKIP_OSV=false`, `SBOM_SOURCE_DIR` = generated SBOMs, `SBOM_LIMIT=0`, `RATE_LIMIT_MAX=0` |
| ZAP | `ghcr.io/zaproxy/zaproxy:2.17.1@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c` |
| Docker / Compose | 29.4.2 / v5.1.3 |

## Methodology
[`run_stack.sh`](https://github.com/codingnoobno1/BOMHort/blob/f0f390d2d7714b4804a8d690cac94169ef0321b8/hack/experiments/security-intel/run_stack.sh):

```bash
zap-baseline.py -t http://localhost:8090               -J zap-ui.json  -r zap-ui.html  -I -m 2
zap-baseline.py -t http://localhost:8080/api/v1/sboms  -J zap-api.json -r zap-api.html -I -m 2
```

Baseline = spider for up to 2 minutes (`-m 2`) plus **passive** rules only;
`-I` does not fail on warnings. No active attack scan, no authentication,
no OpenAPI import, so the spider reaches only linked routes.

## Positive and negative controls
None. Stack readiness was recorded: API ready after 145 s (attempt 1) /
123 s (attempt 2); ingestion queue drained (0 pending) after 362 s / 338 s.

## Reproduction commands
Throwaway host only (uses the default compose project and fixed ports):
```bash
export OUT=$PWD/out
bash hack/experiments/security-intel/run_runtime.sh    # produces SBOMs
bash hack/experiments/security-intel/run_frontend.sh   # produces SBOMs
bash hack/experiments/security-intel/run_stack.sh
```

## Results

UI (`http://localhost:8090`), attempts 1 and 2 of run 47882296855 (run
[47914343201](https://github.com/codingnoobno1/BOMHort/actions/runs/47914343201)
on `a24a430` differed only where noted):

| Risk (confidence) | Alert | Plugin | Instances |
|---|---|---|---:|
| Medium (High) | CSP: `style-src unsafe-inline` | 10055 | 2 (4 in run 47914343201) |
| Medium (High) | Sub Resource Integrity attribute missing | 90003 | 4 |
| Low (Medium) | Cross-Origin-Embedder-Policy missing or invalid | 90004 | 3 |
| Low (Medium) | Cross-Origin-Opener-Policy missing or invalid | 90004 | 3 |
| Low (Medium) | Cross-Origin-Resource-Policy missing or invalid | 90004 | 3 |
| Low (Medium) | Permissions-Policy not set | 10063 | 2 |
| Low (Medium) | X-Content-Type-Options missing | 10021 | 5 |
| Low (Low) | Dangerous JS functions | 10110 | 1 |
| Informational | Modern web application; storable/cacheable content (3 variants) | 10109, 10049 | 14 |

API (`http://localhost:8080/api/v1/sboms`):

| Risk (confidence) | Alert | Plugin | Attempt 1 | Attempt 2 | Run 47914343201 | Run 47922156059 |
|---|---|---|---:|---:|---:|---:|
| Medium (Medium) | Cross-Domain Misconfiguration (CORS) | 10098 | 5 | 4 | 5 | 3 |
| Informational | Storable and cacheable content | 10049 | 5 | 5 | 5 | 5 |

Instance counts vary between runs (CORS 5/4/5/3, CSP 2/2/4/2; the last value is run 47922156059); the spider's
route discovery is time-bounded and not deterministic. The alert types are
the same in all three runs.

## Failed controls
None.

## Interpretation and review requirements
- These are configuration observations. `style-src 'unsafe-inline'` is a
  common Angular trade-off; SRI applies to externally hosted scripts and may
  be a false positive for same-origin bundles; the CORS alert must be
  checked against the configured allowed origins.
- Each needs maintainer review before being called a problem.
- A passive baseline scan **does not show the application is secure**; it
  observes only what passive rules can see on crawled pages.
- None of these observations relates to dependency versions, lifecycle or
  provenance: DAST and dependency intelligence are separate questions.

## Limitations
Passive only, unauthenticated, two-minute spider, default compose
configuration (not a production deployment with its own reverse proxy).

## Proposed production contribution
None for the mentorship.

## Related issues
None of #509/#510/#529/#516.
