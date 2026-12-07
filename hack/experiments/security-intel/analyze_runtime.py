"""E8 analysis: does each SBOM name the Node.js runtime and its exact version,
and what do endoflife.date and the official Node.js schedule say about it?

Usage: python3 -I analyze_runtime.py <runtime-dir>   (reads meta.jsonl, sbom/)
Writes analysis.json and runtime.csv into the same directory.
"""
import csv, datetime, glob, json, os, re, sys, urllib.request

d = sys.argv[1]
TODAY = datetime.date.today()


def get_json(url):
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "bomhort-experiment"}), timeout=30) as r:
            return json.load(r), "ok"
    except Exception as e:  # recorded, never silently treated as "no data"
        return None, f"failed: {type(e).__name__}"


def components(doc):
    """(name, version, purl, type) of every package in an SPDX 2 or CycloneDX document."""
    if "packages" in doc:
        for p in doc["packages"]:
            purl = next((r.get("referenceLocator", "") for r in p.get("externalRefs", []) if r.get("referenceType") == "purl"), "")
            yield p.get("name", ""), p.get("versionInfo", ""), purl, p.get("primaryPackagePurpose", "")
    stack = list(doc.get("components") or [])
    while stack:
        c = stack.pop()
        yield c.get("name", ""), c.get("version", ""), c.get("purl", ""), c.get("type", "")
        stack.extend(c.get("components") or [])


def is_node_runtime(name, purl):
    n = name.lower()
    # The runtime itself, not npm packages whose name merely contains "node".
    if purl.startswith("pkg:npm/"):
        return False
    return n in ("node", "nodejs", "node.js") or bool(re.match(r"pkg:(generic|binary|deb/[^/]+)/(node|nodejs)@", purl))


schedule, sched_state = get_json("https://raw.githubusercontent.com/nodejs/Release/main/schedule.json")
eol, eol_state = get_json("https://endoflife.date/api/v1/products/nodejs/")
eol_rel = {r["name"]: r for r in (eol or {}).get("result", {}).get("releases", [])}

rows = []
for m in map(json.loads, open(os.path.join(d, "meta.jsonl"))):
    major = m["major"]
    s = (schedule or {}).get(f"v{major}", {})
    e = eol_rel.get(major, {})
    row = dict(m)
    row.update({
        "official_end": s.get("end"), "official_state": ("eol" if s.get("end") and s["end"] < str(TODAY) else "supported") if s else "unknown",
        "endoflife_eol_from": e.get("eolFrom"), "endoflife_is_eol": e.get("isEol"),
        "endoflife_is_maintained": e.get("isMaintained"), "endoflife_latest": (e.get("latest") or {}).get("name"),
        "lifecycle_sources_agree": (bool(e.get("isEol")) == (s.get("end", "9") < str(TODAY))) if s and e else None,
        "runtime_version_matches": m.get("node_reported", "").lstrip("v") == m["expected_version"] if m.get("node_reported") else None,
    })
    for tool in ("trivy", "syft"):
        for ext in ("cdx", "spdx"):
            f = os.path.join(d, "sbom", f"{tool}-node{major}.{ext}.json")
            key = f"{tool}_{ext}"
            if not os.path.exists(f):
                row[key] = "sbom_missing"; continue
            try:
                doc = json.load(open(f, encoding="utf-8"))
            except ValueError:
                row[key] = "sbom_unparseable"; continue
            comps = list(components(doc))
            hits = [(n, v, p) for n, v, p, _ in comps if is_node_runtime(n, p)]
            row[key + "_components"] = len(comps)
            if not hits:
                row[key] = "runtime_absent"
            elif any(v.lstrip("v") == m["expected_version"] for _, v, _ in hits):
                row[key] = "runtime_exact"
            else:
                row[key] = "runtime_wrong_version"
            row[key + "_hits"] = [f"{n}@{v} {p}" for n, v, p in hits][:5]
    vf = os.path.join(d, f"trivy-vuln-node{major}.json")
    if os.path.exists(vf):
        res = json.load(open(vf, encoding="utf-8")).get("Results") or []
        sev = {}
        for r in res:
            for v in r.get("Vulnerabilities") or []:
                sev[v.get("Severity", "UNKNOWN")] = sev.get(v.get("Severity", "UNKNOWN"), 0) + 1
        row["trivy_vulns_by_severity"] = sev
        row["trivy_vuln_targets"] = sorted({f'{r.get("Class")}:{r.get("Type")}' for r in res})
    rows.append(row)

out = {"date": str(TODAY), "schedule_source": sched_state, "endoflife_source": eol_state, "rows": rows}
json.dump(out, open(os.path.join(d, "analysis.json"), "w"), indent=1)
cols = ["major", "expected_version", "build", "node_reported", "runtime_version_matches", "os", "size_bytes",
        "trivy_cdx", "trivy_spdx", "syft_cdx", "syft_spdx", "official_end", "official_state",
        "endoflife_eol_from", "endoflife_is_eol", "endoflife_is_maintained", "lifecycle_sources_agree", "base_image", "image_id"]
with open(os.path.join(d, "runtime.csv"), "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=cols, extrasaction="ignore"); w.writeheader(); w.writerows(rows)
for r in rows:
    print(r["major"], r["build"], r.get("node_reported"), {k: r.get(k) for k in ("trivy_cdx", "trivy_spdx", "syft_cdx", "syft_spdx")}, r["official_state"], r.get("endoflife_is_eol"))
