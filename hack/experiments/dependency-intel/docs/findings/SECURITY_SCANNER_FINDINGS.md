# Finding: security scanner observations (E10, E11)

**Status: raw, untriaged scanner output. Not confirmed vulnerabilities. No
production code was changed.**

## Summary

| Source | Observations | Scope | Detail |
|---|---|---|---|
| gosec v2.30.0 | 57 (High 8, Medium 18, Low 31) | Go backend | [E10](../experiments/E10_STATIC_ANALYSIS.md) |
| Bandit 1.9.4 | 5 (High 2, Medium 3) | experiment scripts only | [E10](../experiments/E10_STATIC_ANALYSIS.md) |
| Semgrep 1.188.0 | 0 | UI TypeScript/JavaScript | [E10](../experiments/E10_STATIC_ANALYSIS.md) |
| ZAP 2.17.1 baseline, UI | CSP `unsafe-inline` (2), SRI missing (4), COEP/COOP/CORP (3 each), Permissions-Policy (2), X-Content-Type-Options (5), dangerous JS functions (1) | local compose deployment | [E11](../experiments/E11_DYNAMIC_ANALYSIS.md) |
| ZAP 2.17.1 baseline, API | Cross-domain misconfiguration (5 in attempt 1, 4 in attempt 2) | local compose deployment | [E11](../experiments/E11_DYNAMIC_ANALYSIS.md) |

## Leading gosec rules

| Rule | CWE | Count |
|---|---|---:|
| G104 unchecked error | CWE-703 | 23 |
| G304 file path from variable | CWE-22 | 12 |
| G115 integer conversion | CWE-190 | 8 |
| G706 log injection | CWE-117 | 8 |
| G301 directory permissions | CWE-276 | 5 |
| G705 XSS via taint | CWE-79 | 1 |

## Review requirements before any claim
- G104/G304 are frequently false positives where paths are validated or
  errors are intentionally ignored; each site needs reading.
- G706: BOMHort already sanitises log parameters in many places
  (`sanitizeLogParam`, recent CWE-117 commits upstream); findings may be
  in paths that already sanitise.
- CSP `unsafe-inline` for styles is common in Angular; SRI applies to
  third-party hosted resources.
- CORS must be compared with the configured allowed origins in the default
  `.env.example`.

## Relation to dependency intelligence
None of these observations concerns a third-party package version,
lifecycle, publication status or provenance. They are documented to show
that these scanners and dependency intelligence answer different questions
(H3), not as part of the mentorship scope.

## Next step
Offer the per-finding CSV to maintainers if they want it; otherwise no
action. Upstream already runs CodeQL and Scorecard.
