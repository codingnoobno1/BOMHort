"""E10: normalise Bandit, Semgrep and gosec output into one finding list.

Usage: python3 -I analyze_sast.py <sast-dir> <repo-root>
Writes findings.csv and analysis.json. A tool whose output is missing is
reported as "unavailable", never as zero findings.
"""
import csv, json, os, sys
from collections import Counter

d, repo = sys.argv[1], os.path.abspath(sys.argv[2])


def load(name):
    try:
        with open(os.path.join(d, name), encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def rel(p):
    p = os.path.abspath(os.path.join(repo, p)) if not os.path.isabs(p) else p
    return os.path.relpath(p, repo).replace("\\", "/")


rows, state, errors = [], {}, {}
b = load("bandit.json")
state["bandit"] = "ok" if b is not None else "unavailable"
for r in (b or {}).get("results", []):
    rows.append({"tool": "bandit", "language": "python", "rule": r["test_id"], "rule_name": r["test_name"], "cwe": str((r.get("issue_cwe") or {}).get("id", "")),
                 "severity": r["issue_severity"], "confidence": r["issue_confidence"], "file": rel(r["filename"]), "line": r["line_number"], "message": r["issue_text"][:200]})
errors["bandit"] = len((b or {}).get("errors", []))

s = load("semgrep.json")
state["semgrep"] = "ok" if s is not None else "unavailable"
for r in (s or {}).get("results", []):
    ex = r.get("extra", {})
    path = r["path"]
    rows.append({"tool": "semgrep", "language": "typescript" if path.endswith((".ts", ".tsx")) else ("javascript" if path.endswith((".js", ".mjs", ".cjs")) else os.path.splitext(path)[1].lstrip(".")),
                 "rule": r["check_id"], "rule_name": "", "cwe": ";".join(c.split(":")[0] for c in (ex.get("metadata") or {}).get("cwe", []) if isinstance(c, str)),
                 "severity": ex.get("severity"), "confidence": (ex.get("metadata") or {}).get("confidence", ""),
                 "file": rel(path), "line": r["start"]["line"], "message": (ex.get("message") or "")[:200]})
errors["semgrep"] = len((s or {}).get("errors", []))

g = load("gosec.json")
state["gosec"] = "ok" if g is not None else "unavailable"
for r in (g or {}).get("Issues") or []:
    rows.append({"tool": "gosec", "language": "go", "rule": r["rule_id"], "rule_name": "", "cwe": str((r.get("cwe") or {}).get("id", "")), "severity": r["severity"],
                 "confidence": r["confidence"], "file": rel(r["file"]), "line": r["line"], "message": r["details"][:200]})
errors["gosec"] = len((g or {}).get("Golang errors") or {})


def scope(f):
    if "_test.go" in f or "/e2e/" in f or ".spec." in f or "/tests/" in f: return "test"
    if f.startswith("hack/"): return "experiment"
    return "production"


for r in rows:
    r["scope"] = scope(r["file"])
out = {
    "tool_state": state, "tool_errors": errors,
    "scanned_files": {"semgrep": len(((s or {}).get("paths") or {}).get("scanned", [])),
                      "bandit_loc": ((b or {}).get("metrics") or {}).get("_totals", {}).get("loc"),
                      "gosec": (g or {}).get("Stats")},
    "by_tool_severity": {f"{k[0]}|{k[1]}": v for k, v in Counter((r["tool"], r["severity"]) for r in rows).items()},
    "by_tool_scope": {f"{k[0]}|{k[1]}": v for k, v in Counter((r["tool"], r["scope"]) for r in rows).items()},
    "top_rules": [{"tool": t, "rule": ru, "name": n, "cwe": c, "count": k}
                  for (t, ru, n, c), k in Counter((r["tool"], r["rule"], r["rule_name"], r["cwe"]) for r in rows).most_common(25)],
    "findings": len(rows),
}
json.dump(out, open(os.path.join(d, "analysis.json"), "w"), indent=1)
cols = ["tool", "language", "scope", "rule", "rule_name", "cwe", "severity", "confidence", "file", "line", "message"]
with open(os.path.join(d, "findings.csv"), "w", newline="", encoding="utf-8") as f:
    w = csv.DictWriter(f, fieldnames=cols); w.writeheader(); w.writerows(sorted(rows, key=lambda r: (r["tool"], r["file"], r["line"])))
print(json.dumps(out, indent=1))
