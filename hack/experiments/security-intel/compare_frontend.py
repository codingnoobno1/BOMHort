"""E9 join: one row per installed npm package (name, version) of BOMHort's ui
lockfile, with what each tool says about it. Identity is the exact
(name, version) pair from package-lock.json; PURLs are decoded to the same pair.

Usage: python3 -I compare_frontend.py <frontend-dir>
Writes components.csv and analysis.json into that directory.
"""
import csv, glob, json, os, sys
from collections import Counter
from urllib.parse import unquote

d = sys.argv[1]
repo = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))


def load(path, default=None):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def npm_purl_key(purl):
    """pkg:npm/%40scope/name@1.2.3?x -> ('@scope/name', '1.2.3')"""
    if not purl or not purl.startswith("pkg:npm/"):
        return None
    body = purl[len("pkg:npm/"):].split("?")[0].split("#")[0]
    name, _, ver = body.rpartition("@")
    return (unquote(name), unquote(ver)) if name else None


lock = load(os.path.join(repo, "ui", "package-lock.json"), {})
pkgs = {}  # (name, version) -> {paths, dev}
for path, p in (lock.get("packages") or {}).items():
    if not path or p.get("link") or "version" not in p:
        continue
    name = p.get("name") or path.rsplit("node_modules/", 1)[-1]
    e = pkgs.setdefault((name, p["version"]), {"paths": [], "dev": True})
    e["paths"].append(path)
    e["dev"] = e["dev"] and bool(p.get("dev") or p.get("devOptional"))
direct = set((lock.get("packages", {}).get("", {}).get("dependencies") or {}))
direct_dev = set((lock.get("packages", {}).get("", {}).get("devDependencies") or {}))

# npm audit: per package name, with the lockfile paths ("nodes") it affects.
audit = load(os.path.join(d, "npm-audit.json"), None)
audit_state = "ok" if isinstance(audit, dict) and "vulnerabilities" in audit else "unavailable"
audit_hit = {}
for name, v in ((audit or {}).get("vulnerabilities") or {}).items():
    for node in v.get("nodes") or []:
        audit_hit[node] = v.get("severity")

# Trivy filesystem scan of the lockfile.
trivy = load(os.path.join(d, "trivy-fs.json"), None)
trivy_state = "ok" if isinstance(trivy, dict) else "unavailable"
trivy_hit, trivy_lic = {}, {}
for r in (trivy or {}).get("Results") or []:
    for v in r.get("Vulnerabilities") or []:
        k = npm_purl_key((v.get("PkgIdentifier") or {}).get("PURL")) or (v.get("PkgName"), v.get("InstalledVersion"))
        trivy_hit.setdefault(k, []).append(f'{v.get("VulnerabilityID")}:{v.get("Severity")}')
    for l in r.get("Licenses") or []:
        trivy_lic[l.get("PkgName")] = l.get("Name")

# npm outdated, default invocation (coverage measured against --all in the report).
outdated = load(os.path.join(d, "npm-outdated.json"), None)
outdated_state = "ok" if isinstance(outdated, dict) else "unavailable"
npm_latest = {}
for name, v in (outdated or {}).items():
    for x in (v if isinstance(v, list) else [v]):
        npm_latest[(name, x.get("current"))] = x.get("latest")

# Existing evaluators (pilot): E2 distance, E4 publication, E5 EOL, E7.
pres = os.path.join(d, "pilot", "results")
dist = {npm_purl_key(x["purl"]): x for x in load(os.path.join(pres, "distance_detail_live_corpus-ui.json"), []) if npm_purl_key(x["purl"])}
pub = {(x["name"], x["version"]): x for x in load(os.path.join(pres, "publication_detail_live_corpus-ui.json"), []) if x.get("system") == "NPM"}
pilot = load(os.path.join(pres, "pilot_live_corpus-ui.json"), {})
eol = {npm_purl_key(m["purl"]): m for m in (pilot.get("E5_eol") or {}).get("matches", []) if npm_purl_key(m["purl"])}

# SBOM coverage: is every installed package in the npm sbom?
sbom = load(os.path.join(d, "sbom", "bomhort-ui.cdx.json"), {})
in_sbom = set()
stack = list(sbom.get("components") or [])
while stack:
    c = stack.pop(); stack.extend(c.get("components") or [])
    k = npm_purl_key(c.get("purl"))
    if k: in_sbom.add(k)

rows, cat = [], Counter()
for (name, ver), e in sorted(pkgs.items()):
    k = (name, ver)
    a_sev = next((audit_hit[p] for p in e["paths"] if p in audit_hit), None)
    t = trivy_hit.get(k, [])
    di, pu, eo = dist.get(k, {}), pub.get(k), eol.get(k)
    row = {
        "name": name, "version": ver, "scope": "direct" if name in direct else ("direct-dev" if name in direct_dev else "transitive"),
        "dev_only": e["dev"], "in_npm_sbom": k in in_sbom,
        "npm_audit": (a_sev or "none") if audit_state == "ok" else "unavailable",
        "trivy_vulns": ";".join(t) if trivy_state == "ok" else "unavailable",
        "latest_depsdev": di.get("latest"), "distance": di.get("class", "not_evaluated"), "distance_why": di.get("why", ""),
        "npm_outdated_latest": npm_latest.get(k, ""),
        "depsdev_answered": pu.get("answered") if pu else "not_requested",
        "deprecated": (pu or {}).get("isDeprecated"), "deprecated_reason": (pu or {}).get("deprecatedReason", ""),
        "published_at": (pu or {}).get("publishedAt"),
        "provenance": bool(pu and (pu.get("slsa") or pu.get("attestation"))) if pu and pu.get("answered") else None,
        # endoflife.date tracks runtimes/frameworks, not most libraries: absence is "no source", not a finding.
        "lifecycle": eo["state"] if eo else "no_lifecycle_source",
    }
    vulnerable = row["npm_audit"] not in ("none", "unavailable") or bool(t)
    row["any_vuln"] = vulnerable
    if not vulnerable:
        if row["distance"] == "major": cat["no_vuln_but_major_behind"] += 1
        if row["distance"] in ("minor", "patch"): cat["no_vuln_but_minor_or_patch_behind"] += 1
        if row["deprecated"]: cat["no_vuln_but_deprecated"] += 1
        if row["lifecycle"] == "eol": cat["no_vuln_but_eol"] += 1
    rows.append(row)

# Scanner agreement (no ground truth: these are disagreements, not proven FP/FN).
agree = Counter()
if audit_state != "ok" or trivy_state != "ok":
    agree["not_computed_tool_unavailable"] = len(rows)
    rows_for_agreement = []
else:
    rows_for_agreement = rows
for r in rows_for_agreement:
    a = r["npm_audit"] not in ("none", "unavailable"); t = bool(r["trivy_vulns"]) and r["trivy_vulns"] != "unavailable"
    agree[{(True, True): "both", (True, False): "npm_audit_only", (False, True): "trivy_only", (False, False): "neither"}[(a, t)]] += 1

steps = dict(l.strip().split("=", 1) for l in open(os.path.join(d, "steps.txt")) if "=" in l)
out = {
    "steps": steps, "installed_packages": len(rows), "direct": sum(r["scope"] != "transitive" for r in rows),
    "in_npm_sbom": sum(r["in_npm_sbom"] for r in rows),
    "tool_state": {"npm_audit": audit_state, "trivy_fs": trivy_state, "npm_outdated": outdated_state,
                   "pilot": "ok" if pilot else "unavailable"},
    "npm_audit_metadata": (audit or {}).get("metadata", {}).get("vulnerabilities"),
    "scanner_agreement": dict(agree),
    "distance": dict(Counter(r["distance"] for r in rows)),
    "deprecated": sum(bool(r["deprecated"]) for r in rows),
    "provenance": dict(Counter(str(r["provenance"]) for r in rows)),
    "lifecycle": dict(Counter(r["lifecycle"] for r in rows)),
    "not_vulnerable_but": dict(cat),
    "examples_not_vulnerable_but_deprecated": [f'{r["name"]}@{r["version"]}: {r["deprecated_reason"][:100]}' for r in rows if r["deprecated"] and not r["any_vuln"]][:15],
    "examples_not_vulnerable_but_major_behind": [f'{r["name"]}@{r["version"]} -> {r["latest_depsdev"]} ({r["scope"]})' for r in rows if r["distance"] == "major" and not r["any_vuln"] and r["scope"] != "transitive"][:15],
    "pilot_E6": (pilot.get("E6_registry_crosscheck") or {}).get("NPM"),
    "pilot_E7": pilot.get("E7_integrity"),
}
json.dump(out, open(os.path.join(d, "analysis.json"), "w"), indent=1, default=str)
with open(os.path.join(d, "components.csv"), "w", newline="", encoding="utf-8") as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0]) if rows else ["name"]); w.writeheader(); w.writerows(rows)
print(json.dumps({k: v for k, v in out.items() if not k.startswith("examples") and not k.startswith("pilot_")}, indent=1, default=str))
