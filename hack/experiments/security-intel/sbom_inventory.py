"""SBOM normalisation: what kind of record is each SBOM entry?

Usage: python3 -I sbom_inventory.py <out-csv> <sbom.json> [<sbom.json> ...]
Writes <out-csv> and <out-csv minus .csv>.json.

Per document it separates:
  records_total       entries BOMHort's native parser would turn into package rows
                      (CycloneDX: top-level components[]; SPDX 2: packages[])
  file_records        of those, CycloneDX type=file (SPDX keeps files in files[])
  spdx_files          SPDX files[] entries (not ingested as packages)
  nested_components   CycloneDX components nested inside components (not ingested)
  valid_purl          records with a parseable pkg:type/name@version PURL
  exact_version       records with a non-empty version that is not a range
  unique_identities   distinct PURLs without qualifiers/subpath (name@version if no PURL)
  runtime_components  records that name the Node.js runtime (same rule as E8)
"""
import csv, json, os, re, sys
from collections import Counter

PURL = re.compile(r"^pkg:[a-z0-9.+-]+/[^@?#]+@[^?#]+")
RANGE = re.compile(r"[<>=^~*|]|\s|^$")


def is_node_runtime(name, purl):
    if purl.startswith("pkg:npm/"):
        return False
    return name.lower() in ("node", "nodejs", "node.js") or bool(re.match(r"pkg:(generic|binary|deb/[^/]+)/(node|nodejs)@", purl))


def records(doc):
    """(name, version, purl, type) for entries the native parser ingests, plus counts of the rest."""
    extra = Counter()
    if doc.get("bomFormat") == "CycloneDX":
        top = doc.get("components") or []
        stack = [c2 for c in top for c2 in (c.get("components") or [])]
        while stack:
            c = stack.pop(); extra["nested_components"] += 1; stack.extend(c.get("components") or [])
        return [(c.get("name", ""), c.get("version", ""), c.get("purl", ""), c.get("type", "")) for c in top], extra, "cyclonedx"
    if "spdxVersion" in doc:
        extra["spdx_files"] = len(doc.get("files") or [])
        out = []
        for p in doc.get("packages") or []:
            purl = next((r.get("referenceLocator", "") for r in p.get("externalRefs", []) if r.get("referenceType") == "purl"), "")
            out.append((p.get("name", ""), p.get("versionInfo", ""), purl, p.get("primaryPackagePurpose", "")))
        return out, extra, "spdx"
    return [], extra, "unknown"


def inventory(path):
    doc = json.load(open(path, encoding="utf-8"))
    recs, extra, fmt = records(doc)
    ident = set()
    for n, v, p, _ in recs:
        ident.add(p.split("?")[0].split("#")[0] if p else f"{n}@{v}")
    return {
        "sbom": os.path.basename(path), "format": fmt,
        "records_total": len(recs),
        "file_records": sum(t == "file" for *_, t in recs),
        "spdx_files": extra.get("spdx_files", 0),
        "nested_components": extra.get("nested_components", 0),
        "valid_purl": sum(bool(PURL.match(p or "")) for _, _, p, _ in recs),
        "exact_version": sum(not RANGE.search(v or "") and (v or "").upper() not in ("NOASSERTION", "UNKNOWN") for _, v, _, _ in recs),
        "unique_identities": len(ident),
        "runtime_components": sum(is_node_runtime(n, p or "") for n, _, p, _ in recs),
        "record_types": dict(Counter(t or "(none)" for *_, t in recs)),
    }


out_csv, files = sys.argv[1], [f for f in sys.argv[2:] if os.path.exists(f)]
rows = []
for f in sorted(files):
    try:
        rows.append(inventory(f))
    except (OSError, ValueError) as e:
        rows.append({"sbom": os.path.basename(f), "format": f"unparseable: {type(e).__name__}"})
cols = ["sbom", "format", "records_total", "file_records", "spdx_files", "nested_components", "valid_purl",
        "exact_version", "unique_identities", "runtime_components"]
with open(out_csv, "w", newline="", encoding="utf-8") as fh:
    w = csv.DictWriter(fh, fieldnames=cols, extrasaction="ignore"); w.writeheader(); w.writerows(rows)
json.dump(rows, open(out_csv[:-4] + ".json", "w"), indent=1)
for r in rows:
    print({k: r.get(k) for k in cols})
