# E10 Static application security testing (SAST)

## Research question
What do standard SAST tools report on BOMHort's source, and do those
findings overlap with what dependency scanning reports?

## Motivation
Hypothesis H3: SAST, DAST and dependency scanning find disjoint classes of
problems. This experiment documents the SAST side; it is not part of the
mentorship deliverables.

## Existing implementation
BOMHort's upstream CI already runs CodeQL (Go, TypeScript) and OpenSSF
Scorecard. E10 uses different tools and is not a replacement.

## Hypothesis
Findings concern code patterns (error handling, file paths, integer
conversion), none of which a dependency scanner reports.

## Test environment

| Item | Value |
|---|---|
| Commit | `f0f390d` (`exp02-security-intel`) |
| CI run | [47882296855](https://github.com/codingnoobno1/BOMHort/actions/runs/47882296855), attempts 1 and 2, job E10 |
| Go | go1.26.9 linux/amd64 |
| gosec | **v2.30.0** pinned in [`install_tools.sh`](https://github.com/codingnoobno1/BOMHort/blob/f0f390d2d7714b4804a8d690cac94169ef0321b8/hack/experiments/security-intel/install_tools.sh) (`go install …@v2.30.0`); the binary reported `dev` because `go install` does not stamp a version. Commit `a24a430` records the module version: run [47914343201](https://github.com/codingnoobno1/BOMHort/actions/runs/47914343201) reports `gosec=v2.30.0` with the same 62 findings |
| Semgrep | 1.188.0, rulesets `p/javascript`, `p/typescript` fetched at run time (not content-pinned), `--metrics=off` |
| Bandit | 1.9.4 |

## Methodology
[`run_sast.sh`](https://github.com/codingnoobno1/BOMHort/blob/f0f390d2d7714b4804a8d690cac94169ef0321b8/hack/experiments/security-intel/run_sast.sh):

| Tool | Scope | Command |
|---|---|---|
| Bandit | Python **experiment scripts** in `hack/experiments` (BOMHort has no production Python) | `bandit -r hack/experiments -f json` |
| Semgrep | TypeScript/JavaScript: `ui/src`, `ui/e2e`, `ui/packages`, the E8 fixture app | `semgrep scan --config p/javascript --config p/typescript` |
| gosec | Go backend, `./...` (test files excluded by gosec default) | `gosec -fmt json -no-fail -quiet ./...` |

No tool was run with autofix. Findings were normalised by
[`analyze_sast.py`](https://github.com/codingnoobno1/BOMHort/blob/f0f390d2d7714b4804a8d690cac94169ef0321b8/hack/experiments/security-intel/analyze_sast.py)
into one CSV (`e10_sast_findings.csv` in the `e10-sast` artifact).

## Positive and negative controls
None. Tool errors were recorded: 0 for all three tools.

## Reproduction commands
```bash
export OUT=$PWD/out
bash hack/experiments/security-intel/install_tools.sh bandit semgrep gosec
bash hack/experiments/security-intel/run_sast.sh
```

## Results (identical in attempts 1 and 2 and run 47914343201)

| Tool | Findings | Severity |
|---|---:|---|
| gosec | 57 | High 8, Medium 18, Low 31 |
| Bandit | 5 | High 2, Medium 3 (all in experiment scripts) |
| Semgrep | 0 | — |
| **Total** | **62** | |

Run [47922156059](https://github.com/codingnoobno1/BOMHort/actions/runs/47922156059)
(`592e52a`): gosec and Semgrep unchanged; Bandit 8 (High 3, Medium 5),
because the commit added experiment code: two more `urllib.request.urlopen`
calls (`probe_bomhort.py` evidence capture, `validate_versions.py`; B310
3 → 5) and a SHA-1 cache key in `test_stale_cache.py` (B324 2 → 3). BOMHort
code is unaffected.

**Raw findings: 62 (65 at `592e52a`). Manually confirmed vulnerabilities: 0;
no triage was performed.**

Leading rules, with scanner rule ID and CWE separated:

| Tool | Rule | CWE | Count | Rule meaning |
|---|---|---|---:|---|
| gosec | G104 | CWE-703 | 23 | Unchecked error return |
| gosec | G304 | CWE-22 | 12 | File path from variable |
| gosec | G115 | CWE-190 | 8 | Integer conversion overflow |
| gosec | G706 | CWE-117 | 8 | Log injection |
| gosec | G301 | CWE-276 | 5 | Directory permissions |
| gosec | G705 | CWE-79 | 1 | XSS via taint |
| Bandit | B310 (blacklist) | CWE-22 | 3 | `urllib.urlopen` with variable URL |
| Bandit | B324 (hashlib) | CWE-327 | 2 | Weak hash (SHA-1 used as a cache key in `pilot.py`) |

The CWE values are those the CI report printed next to each rule
(`G104 703` etc.); the run before `a24a430` combined them in one column.

## Failed controls
None.

## Interpretation
- None of these findings concerns a third-party package version; none would
  appear in npm audit, Trivy or a dependency-intelligence signal.
- Raw scanner findings are **not confirmed vulnerabilities**. G104 and G304
  in particular have high false-positive rates in server code that already
  validates paths. No production code was changed.
- The Bandit findings are in the experiment scripts, not in BOMHort.

## Limitations
- No triage was performed. Per-finding locations are in the artifact CSV.
- Semgrep rulesets are not content-pinned; re-runs may differ.

## Proposed production contribution
None for the mentorship. Findings can be offered to maintainers for triage
separately, if they want them.

## Related issues
None of #509/#510/#529/#516. Context for H3 only.
