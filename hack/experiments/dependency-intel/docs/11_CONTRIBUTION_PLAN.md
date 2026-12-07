# 11 Contribution plan

## How work reaches upstream
1. Discuss in the issue first (design note per issue), per the repository's
   contribution rules: non-trivial work is proposed before code.
2. Small PRs in the order of [08_TWELVE_WEEK_ROADMAP.md](08_TWELVE_WEEK_ROADMAP.md),
   each with tests and documentation.
3. Schema changes and new dependencies only after maintainer approval.
4. Every commit carries a human DCO sign-off.
5. Experiment branches (`exp01`, `exp02-security-intel`) stay on the fork;
   their scripts are not proposed for upstream as they are.

## What could be offered before the mentorship, if maintainers want it

| Item | Form | Condition |
|---|---|---|
| `/vulnerabilities` 404 question | Comment or issue | Maintainers' view on intended behaviour |
| Coverage numbers for #509/#510/#529 | One concise comment per issue, linking this documentation | Avoid duplicating others' numbers |
| E10/E11 raw findings | Share CSV privately on request | Only if wanted; untriaged |

None of these has been posted. Posting needs the applicant's decision.

## Validation for each production PR
- Unit tests with recorded fixtures (no live network in tests).
- Offline test: unreachable source → `not_evaluated`.
- Disposable compose stack: ingest fixtures, query the new fields.
- For UI changes: browser check and Playwright test, as the repository's
  review procedure requires.
