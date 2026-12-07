"""E12: which signals does a running BOMHort expose per component, through its
existing read API, for the SBOMs this experiment generated?

Usage: python3 -I probe_bomhort.py <stack-dir> [api-base]
Writes signals.csv, analysis.json and raw/ (every API response) into <stack-dir>.

Per component and signal the state is exactly one of:
  available     the API returned a value
  negative      the feature exists and answered "nothing" (e.g. no vulnerability)
  missing       the feature exists, but this component has no value
  unsupported   no API field carries the signal (checked against every key seen)
  failed_lookup the API call itself failed
"""
import csv, json, os, re, sys, urllib.error, urllib.request
from collections import Counter, defaultdict

d = sys.argv[1]
api = (sys.argv[2] if len(sys.argv) > 2 else "http://localhost:8080").rstrip("/")
raw = os.path.join(d, "raw"); os.makedirs(raw, exist_ok=True)
SIGNALS = ["installed_version", "known_vulnerabilities", "license", "latest_stable_version", "version_distance",
           "lifecycle_status", "publication_status", "artifact_digest_consistency", "provenance_availability"]
# Key names that would indicate the signal exists somewhere in the API.
HINTS = {"latest_stable_version": r"latest", "version_distance": r"distance|behind|outdated",
         "lifecycle_status": r"eol|end_of_life|lifecycle|support", "publication_status": r"deprecat|yank|retract|unlist",
         "artifact_digest_consistency": r"checksum|hash|integrity|sha256|digest", "provenance_availability": r"provenance|attest|slsa"}
keys_seen = Counter()


def get(path, name):
    try:
        with urllib.request.urlopen(api + path, timeout=60) as r:
            body = json.load(r)
        json.dump(body, open(os.path.join(raw, name), "w"), indent=1)
        walk_keys(body)
        return 200, body
    except urllib.error.HTTPError as e:
        return e.code, None
    except Exception as e:
        return type(e).__name__, None


def walk_keys(x, depth=0):
    if depth > 6: return
    if isinstance(x, dict):
        for k, v in x.items():
            keys_seen[k] += 1; walk_keys(v, depth + 1)
    elif isinstance(x, list):
        for v in x[:200]: walk_keys(v, depth + 1)


def items(body):
    if isinstance(body, list): return body
    if isinstance(body, dict):
        for k in ("data", "items", "sboms", "vulnerabilities"):
            if isinstance(body.get(k), list): return body[k]
    return []


st, sboms = get("/api/v1/sboms?page_size=500", "sboms.json")
sbom_list = items(sboms)
rows, per_sbom = [], []
for s in sbom_list:
    sid, src = s.get("sbom_id"), s.get("source_file", "")
    st_dep, deps = get(f"/api/v1/sboms/{sid}/dependencies", f"deps-{sid}.json")
    st_v, vulns = get(f"/api/v1/sboms/{sid}/vulnerabilities?page_size=500", f"vulns-{sid}.json")
    st_d, detail = get(f"/api/v1/sboms/{sid}/detail", f"detail-{sid}.json")
    vuln_by_purl = defaultdict(list)
    for v in items(vulns):
        vuln_by_purl[v.get("purl")].append(v.get("vuln_id"))
    nodes = items(deps) if st_dep == 200 else []
    per_sbom.append({"source_file": src, "sbom_id": sid, "deps_http": st_dep, "vulns_http": st_v, "detail_http": st_d,
                     "components": len(nodes), "vuln_findings": len(items(vulns)),
                     "image_digest": (detail or {}).get("image_digest", "")})
    for n in nodes:
        r = {"sbom": src, "name": n.get("name"), "version": n.get("version"), "purl": n.get("purl"),
             "record_kind": "package_with_purl" if n.get("purl") else "no_purl"}
        r["installed_version"] = "available" if n.get("version") else "missing"
        if st_v != 200:
            r["known_vulnerabilities"] = "failed_lookup"
        else:
            r["known_vulnerabilities"] = "available" if vuln_by_purl.get(n.get("purl")) else "negative"
        lic = (n.get("license") or "").strip()
        r["license"] = "available" if lic and lic.upper() not in ("NOASSERTION", "NONE", "UNKNOWN") else "missing"
        r["license_source"] = n.get("license_source", "")
        r["vuln_ids"] = ";".join(sorted(filter(None, vuln_by_purl.get(n.get("purl"), []))))
        rows.append(r)

# A signal is "unsupported" only if no key in any response looks like it.
hint_keys = {sig: sorted(k for k in keys_seen if re.search(p, k, re.I)) for sig, p in HINTS.items()}
for r in rows:
    for sig in HINTS:
        r[sig] = "unsupported" if not hint_keys[sig] else "needs_manual_review"

# Negative control: a well-formed but unknown SBOM id must be a failed lookup (404), not "no findings".
# Full request/response evidence (status, content type, raw body) for every per-SBOM route.
UNKNOWN = "00000000-0000-4000-8000-000000000000"


def evidence(route, sid=UNKNOWN):
    url = f"{api}/api/v1/sboms/{sid}/{route}"
    try:
        with urllib.request.urlopen(url, timeout=60) as r:
            status, ctype, body = r.status, r.headers.get("Content-Type", ""), r.read(65536)
    except urllib.error.HTTPError as e:
        status, ctype, body = e.code, e.headers.get("Content-Type", ""), e.read(65536)
    except Exception as e:
        status, ctype, body = type(e).__name__, "", b""
    return {"request": f"GET /api/v1/sboms/{sid}/{route}", "status": status, "content_type": ctype,
            "body": body.decode("utf-8", "replace")}


unknown_sbom = {route: evidence(route) for route in ("vulnerabilities", "dependencies", "detail", "licenses")}
# Contrast: the same route for an SBOM that exists and has no findings, if there is one.
empty_known = next((s for s in per_sbom if s["vulns_http"] == 200 and s["vuln_findings"] == 0), None)
if empty_known:
    unknown_sbom["contrast_existing_sbom_without_findings"] = dict(
        evidence("vulnerabilities", empty_known["sbom_id"]), source_file=empty_known["source_file"])
json.dump(unknown_sbom, open(os.path.join(raw, "control-unknown-sbom.json"), "w"), indent=1)
neg_status = unknown_sbom["vulnerabilities"]["status"]

state = {sig: dict(Counter(r[sig] for r in rows)) for sig in SIGNALS}
out = {"api": api, "sboms_http": st, "sboms": per_sbom, "components": len(rows), "signal_state": state,
       "keys_matching_signal_hints": hint_keys, "license_source": dict(Counter(r["license_source"] for r in rows)),
       "control_unknown_sbom_http": neg_status,
       "control_unknown_sbom_ok": neg_status in (404, 400),
       "control_unknown_sbom_routes": {k: {"status": v["status"], "body": v["body"][:200]} for k, v in unknown_sbom.items()}}
json.dump(out, open(os.path.join(d, "analysis.json"), "w"), indent=1)
with open(os.path.join(d, "signals.csv"), "w", newline="", encoding="utf-8") as f:
    cols = ["sbom", "name", "version", "purl", "record_kind"] + SIGNALS + ["license_source", "vuln_ids"]
    w = csv.DictWriter(f, fieldnames=cols); w.writeheader(); w.writerows(rows)
print(json.dumps({k: v for k, v in out.items() if k != "sboms"}, indent=1))
for s in per_sbom: print(s)
