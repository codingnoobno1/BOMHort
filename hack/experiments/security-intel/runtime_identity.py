"""E8 extension: where, if anywhere, does each SBOM carry the Node.js runtime
identity, and which image vulnerabilities are attributable to Node.js itself?

Usage: python3 -I runtime_identity.py <runtime-dir>
Reads meta.jsonl, image-<major>.json (docker image inspect), sbom/*.json,
sbom-variants/*.json and trivy-vuln-node<major>.json. Writes identity.json and
vuln_attribution.csv.

Identity sources checked per SBOM, never inferred beyond what is written:
  purl_or_name  component whose PURL/name is the runtime (E8 rule)
  cpe           any cpe containing ':nodejs:node.js:' or ':nodejs:node:'
  properties    any property value equal to the exact version, with its name
  anywhere      every JSON path whose string value contains the exact version
Image metadata (outside the SBOM): ENV NODE_VERSION and labels.
"""
import csv, glob, json, os, re, sys
from collections import Counter

d = sys.argv[1]


def walk(x, path="$"):
    if isinstance(x, dict):
        for k, v in x.items():
            yield from walk(v, f"{path}.{k}")
    elif isinstance(x, list):
        for i, v in enumerate(x):
            yield from walk(v, f"{path}[{i}]")
    else:
        yield path, x


def generic_path(p):
    return re.sub(r"\[\d+\]", "[]", p)


def identity(doc, version):
    hits = {"cpe": [], "properties": [], "anywhere": Counter()}
    for path, val in walk(doc):
        if not isinstance(val, str):
            continue
        low = val.lower()
        if "cpe" in path.lower() and re.search(r":nodejs:node(\.js)?:", low):
            hits["cpe"].append(val)
        if version in val:
            hits["anywhere"][generic_path(path)] += 1
            if path.endswith(".value") and ".properties[" in path:
                hits["properties"].append(path)
    return {"cpe": sorted(set(hits["cpe"]))[:5], "properties": hits["properties"][:5],
            "anywhere": dict(hits["anywhere"].most_common(10))}


rows, vulns = [], []
for m in map(json.loads, open(os.path.join(d, "meta.jsonl"))):
    major, ver = m["major"], m["expected_version"]
    insp = None
    try:
        insp = json.load(open(os.path.join(d, f"image-{major}.json")))[0]
    except (OSError, ValueError, IndexError):
        pass
    env = dict(e.split("=", 1) for e in ((insp or {}).get("Config") or {}).get("Env") or [] if "=" in e)
    row = {"major": major, "expected_version": ver,
           "image_env_NODE_VERSION": env.get("NODE_VERSION", "absent" if insp else "inspect_unavailable"),
           "image_labels": json.dumps(((insp or {}).get("Config") or {}).get("Labels") or {})}
    for f in sorted(glob.glob(os.path.join(d, "sbom", f"*-node{major}.*.json")) + glob.glob(os.path.join(d, "sbom-variants", f"*-node{major}.*.json"))):
        name = os.path.relpath(f, d).replace("\\", "/")
        try:
            doc = json.load(open(f, encoding="utf-8"))
        except (OSError, ValueError):
            row[name] = "unparseable"; continue
        i = identity(doc, ver)
        row[name] = ("cpe " if i["cpe"] else "") + ("properties " if i["properties"] else "") + \
                    (f"version_string_at:{list(i['anywhere'])[:3]}" if i["anywhere"] else "version_string_absent")
        row[name + "::detail"] = i
    rows.append(row)

    # Vulnerability attribution: OS packages vs npm's bundled packages vs the runtime itself.
    vf = os.path.join(d, f"trivy-vuln-node{major}.json")
    if os.path.exists(vf):
        by = Counter()
        for r in json.load(open(vf, encoding="utf-8")).get("Results") or []:
            for v in r.get("Vulnerabilities") or []:
                pkg = (v.get("PkgName") or "").lower()
                cls = "nodejs_runtime" if pkg in ("node", "nodejs", "node.js") else \
                      ("os_package_named_nodejs" if r.get("Class") == "os-pkgs" and "nodejs" in pkg else
                       f'{r.get("Class")}:{r.get("Type")}')
                by[(cls, v.get("Severity", "UNKNOWN"))] += 1
        for (cls, sev), n in sorted(by.items()):
            vulns.append({"major": major, "attribution": cls, "severity": sev, "count": n})

json.dump({"rows": rows, "vuln_attribution": vulns}, open(os.path.join(d, "identity.json"), "w"), indent=1)
with open(os.path.join(d, "vuln_attribution.csv"), "w", newline="") as fh:
    w = csv.DictWriter(fh, fieldnames=["major", "attribution", "severity", "count"]); w.writeheader(); w.writerows(vulns)
for r in rows:
    print({k: v for k, v in r.items() if not k.endswith("::detail")})
