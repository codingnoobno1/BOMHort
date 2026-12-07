"""Dependency-intelligence pilot for BOMHort #509 / #510 / #529.

Reads every SBOM in ../corpus (exported from seebom-labs/BOMHort upstream/main),
queries deps.dev and endoflife.date once per unique key (responses cached in
../raw/cache), and writes ../results/*.json + a markdown summary.

Run:  python -I scripts/pilot.py [--corpus=DIR] [--offline-sim] [--skip-crosscheck]
      EXP_DIR=<dir> sets where corpus/, raw/ and results/ live.
  --offline-sim  point deps.dev at an unreachable host to check that every
                 failed lookup is classified not_evaluated, never current.
"""
import json, os, re, sys, time, hashlib, urllib.request, urllib.error, urllib.parse
from collections import Counter, defaultdict
from datetime import date

ROOT = os.environ.get("EXP_DIR") or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CORPUS_NAME = next((a.split("=",1)[1] for a in sys.argv if a.startswith("--corpus=")), "corpus")
CORPUS, RAW, RESULTS = (os.path.join(ROOT, d) for d in (CORPUS_NAME, "raw", "results"))
CACHE = os.path.join(RAW, "cache")
TODAY = date(2026, 12, 7)
UA = {"User-Agent": "generic-research-client", "Accept": "application/json"}
OFFLINE = "--offline-sim" in sys.argv
DEPSDEV = "http://127.0.0.1:9" if OFFLINE else "https://api.deps.dev"
SYSTEMS = {"golang": "GO", "npm": "NPM", "pypi": "PYPI", "maven": "MAVEN", "cargo": "CARGO", "nuget": "NUGET"}
UNKNOWN_LIC = {"", "NOASSERTION", "NONE"}
stats_http = Counter()

# ---------------------------------------------------------------- HTTP + cache
def http(method, url, body=None, use_cache=True):
    """Returns (status, json|None). status: int HTTP code, or 'timeout'/'conn'."""
    key = hashlib.sha1((method + url + (json.dumps(body, sort_keys=True) if body else "")).encode()).hexdigest()
    path = os.path.join(CACHE, key + ".json")
    if use_cache and not OFFLINE and os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            c = json.load(f)
        return c["status"], c["body"]
    data = json.dumps(body).encode() if body is not None else None
    hdr = dict(UA, **({"Content-Type": "application/json"} if body is not None else {}))
    req = urllib.request.Request(url, data=data, headers=hdr, method=method)
    t0 = time.time()
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            status, payload = r.status, json.loads(r.read(20 << 20))
    except urllib.error.HTTPError as e:
        status, payload = e.code, None
    except (TimeoutError, OSError) as e:
        status = "timeout" if "timed out" in str(e) else "conn"
        payload = None
    stats_http[(url.split("/")[2], status)] += 1
    stats_http[("latency_ms", url.split("/")[2])] += int((time.time() - t0) * 1000)
    # Only definite answers are cached; transient failures are retried next run.
    if not OFFLINE and (status == 200 or status == 404):
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"status": status, "body": payload}, f)
        time.sleep(0.25)
    return status, payload

def outcome(status):
    if status == 200: return "ok"
    if status == 404: return "not_found"
    return "not_evaluated"  # timeout, conn refused, 429, 5xx: never "current"

# ---------------------------------------------------------------- SBOM parsing
def parse_purl(p):
    m = re.match(r"pkg:([^/]+)/([^?#]+)(?:\?([^#]*))?", p)
    if not m: return None
    typ, rest, q = m.group(1).lower(), m.group(2), m.group(3) or ""
    name, ver = rest, ""
    at = rest.rfind("@")
    if at > 0: name, ver = rest[:at], rest[at + 1:]
    name, ver = urllib.parse.unquote(name), urllib.parse.unquote(ver)
    quals = dict(kv.split("=", 1) for kv in q.split("&") if "=" in kv)
    return {"type": typ, "name": name, "version": ver, "qualifiers": {k: urllib.parse.unquote(v) for k, v in quals.items()}}

def cdx_license(c):
    out = []
    for l in c.get("licenses") or []:
        if "expression" in l: out.append(l["expression"])
        lic = l.get("license") or {}
        out.append(lic.get("id") or lic.get("name") or "")
    return " AND ".join(x for x in out if x)

def components(doc):
    """Yields (purl, license, kind, name, version) for SPDX 2, CycloneDX and SPDX 3."""
    if "packages" in doc:  # SPDX 2.x
        for p in doc["packages"]:
            purls = [r["referenceLocator"] for r in p.get("externalRefs", []) if r.get("referenceType") == "purl"]
            lic = p.get("licenseConcluded") or p.get("licenseDeclared") or ""
            if lic in ("NOASSERTION", "NONE"):
                lic = p.get("licenseDeclared") if p.get("licenseDeclared") not in (None, "NOASSERTION", "NONE") else lic
            prim = p.get("primaryPackagePurpose", "")
            for u in purls or [None]:
                yield u, lic, prim, p.get("name", ""), p.get("versionInfo", "")
    elif doc.get("bomFormat") == "CycloneDX":
        stack = list(doc.get("components") or [])
        md = (doc.get("metadata") or {}).get("component")
        if md: stack.append(md)
        while stack:
            c = stack.pop()
            stack.extend(c.get("components") or [])
            yield c.get("purl"), cdx_license(c), c.get("type", ""), c.get("name", ""), c.get("version", "")
    else:  # SPDX 3 JSON-LD
        for el in doc.get("@graph", []):
            if not isinstance(el, dict) or "software_Package" not in str(el.get("type", "")): continue
            yield (el.get("software_packageUrl"), "", el.get("software_primaryPurpose", ""),
                   el.get("name", ""), el.get("software_packageVersion", ""))

def load_corpus():
    rows = []
    for fn in sorted(os.listdir(CORPUS)):
        with open(os.path.join(CORPUS, fn), encoding="utf-8") as f:
            doc = json.load(f)
        for purl, lic, kind, name, ver in components(doc):
            rows.append({"sbom": fn, "purl": purl, "license": (lic or "").strip(), "kind": kind, "name": name, "version": ver})
    return rows

# ---------------------------------------------------------------- versions
PSEUDO = re.compile(r"(^|[.-])(0\.)?\d{14}-[0-9a-f]{12}$")
def vparse(v):
    v = (v or "").strip()
    if v.startswith("v"): v = v[1:]
    v = v.replace("+incompatible", "")
    if PSEUDO.search(v): return None, "pseudo"
    m = re.match(r"^(\d+)(?:\.(\d+))?(?:\.(\d+))?(.*)$", v)
    if not m: return None, "unparseable"
    pre = m.group(4)
    t = (int(m.group(1)), int(m.group(2) or 0), int(m.group(3) or 0))
    is_pre = bool(re.match(r"^[-.]?(rc|alpha|beta|a|b|dev|pre|snapshot|m)\d*", pre, re.I)) if pre else False
    return (t, is_pre), "ok"

def distance(installed, latest):
    a, why = vparse(installed)
    if a is None: return "unknown", why
    b, why2 = vparse(latest)
    if b is None: return "unknown", "latest_" + why2
    (ia, _), (la, _) = a, b
    if ia == la: return "current", ""
    if ia > la: return "current", "ahead_of_default"
    if ia[0] < la[0]: return "major", ""
    if ia[1] < la[1]: return "minor", ""
    return "patch", ""

def no_exact(v):
    v = (v or "").strip()
    return (not v or v.lower() == "unknown" or "${" in v or bool(re.search(r"[\s,]", v)))

def is_range(v):
    return bool(re.search(r"[<>=^~*|]|\s", v or ""))

def pkg_url(system, name):
    return f"{DEPSDEV}/v3/systems/{system.lower()}/packages/{urllib.parse.quote(name, safe='')}"

def depsdev_name(p):
    n = p["name"]
    if p["type"] == "maven":
        if n.count("/") != 1: return None
        return n.replace("/", ":")
    if p["type"] == "pypi": return re.sub(r"[-_.]+", "-", n.lower())
    if p["type"] == "nuget": return n.lower()
    return n

# ---------------------------------------------------------------- EOL
EOL_MAP = {  # hand-kept name map: (purl type, name) -> endoflife.date product
    ("golang", "stdlib"): "go", ("generic", "go"): "go", ("generic", "golang"): "go",
    ("generic", "openssl"): "openssl", ("apk", "openssl"): "openssl", ("deb", "openssl"): "openssl",
    ("generic", "python"): "python", ("generic", "node"): "nodejs", ("generic", "nodejs"): "nodejs",
    ("generic", "java"): "eclipse-temurin", ("generic", "nginx"): "nginx", ("apk", "nginx"): "nginx",
}
DISTRO = {"alpine": "alpine-linux", "debian": "debian", "ubuntu": "ubuntu", "rhel": "rhel", "wolfi": None}

def eol_index():
    st, d = http("GET", "https://endoflife.date/api/v1/products/full")
    prods = {p["name"]: p for p in d["result"]}
    by_purl = {}
    for p in d["result"]:
        for i in p.get("identifiers", []):
            if i["type"] == "purl":
                pp = parse_purl(i["id"])
                if pp: by_purl[(pp["type"], pp["name"].lower())] = p["name"]
    return prods, by_purl

def match_cycle(prod, version):
    v = (version or "").lstrip("v")
    rels = prod.get("releases", [])
    for r in rels:  # longest cycle name that is a prefix at a dot boundary
        pass
    best = None
    for r in rels:
        c = r["name"]
        if v == c or v.startswith(c + ".") or v.startswith(c + "-") or v.startswith(c + "r"):
            if best is None or len(c) > len(best["name"]): best = r
    return best

def eol_state(rel):
    if rel is None: return "no_cycle"
    if rel.get("isEol"): return "eol"
    return "supported"

def versionbatch(keys):
    """All versionbatch responses for keys, following nextPageToken.
    Returns (responses, number of keys whose page failed = not evaluated)."""
    resps, failed = [], 0
    for i in range(0, len(keys), 500):
        chunk, token, got = keys[i:i + 500], "", 0
        for _ in range(len(chunk)):
            body = {"requests": chunk}
            if token: body["pageToken"] = token
            st, b = http("POST", f"{DEPSDEV}/v3alpha/versionbatch", body)
            if st != 200 or not b:
                failed += len(chunk) - got; break
            page = b.get("responses", [])
            resps += page; got += len(page)
            nxt = b.get("nextPageToken", "")
            if not nxt or nxt == token: break
            token = nxt
    return resps, failed

# ---------------------------------------------------------------- E6
def goesc(m):
    return "".join("!" + c.lower() if c.isupper() else c for c in m)

def retracted(modfile, ver):
    """True if ver is covered by a retract directive in modfile text."""
    body = re.sub(r"//[^\n]*", "", modfile)
    items = []
    for blk in re.findall(r"retract\s*\((.*?)\)", body, re.S): items += blk.strip().splitlines()
    items += re.findall(r"^retract\s+([^(\n].*)$", body, re.M)
    def key(v):
        a, _ = vparse(v); return a[0] if a else None
    k = key(ver)
    for it in items:
        it = it.strip()
        if not it: continue
        m = re.match(r"\[\s*(\S+)\s*,\s*(\S+)\s*\]", it)
        if m:
            lo, hi = key(m.group(1)), key(m.group(2))
            if k and lo and hi and lo <= k <= hi: return True
        elif it.strip() == ver: return True
    return False

def crosscheck(keys, out):
    """Compare registry-native yanked/retracted/deprecated with deps.dev isDeprecated."""
    dd = {}
    for r in versionbatch(keys)[0]:
            k = r["request"]["versionKey"]
            if r.get("version"): dd[(k["system"], k["name"], k["version"])] = bool(r["version"].get("isDeprecated"))
    res = {}
    def tally(system, native_fn, cap):
        t = Counter(); ex = []
        for (s_, n, v), dep in list(dd.items()):
            if s_ != system or t["checked"] >= cap: continue
            nat = native_fn(n, v)
            if nat is None: t["native_not_evaluated"] += 1; continue
            t["checked"] += 1
            t[f"native_{'flagged' if nat else 'clean'}__depsdev_{'deprecated' if dep else 'not'}"] += 1
            if nat != dep and len(ex) < 10: ex.append({"name": n, "version": v, "native": nat, "depsdev_isDeprecated": dep})
        return dict(t, disagreements=ex)
    def cargo(n, v):
        st, b = http("GET", f"https://crates.io/api/v1/crates/{urllib.parse.quote(n)}/{urllib.parse.quote(v)}")
        time.sleep(0.75)
        return bool(b["version"].get("yanked")) if st == 200 and b else None
    def pypi(n, v):
        st, b = http("GET", f"https://pypi.org/pypi/{urllib.parse.quote(n)}/{urllib.parse.quote(v)}/json")
        if st != 200 or not b: return None
        return bool(b.get("info", {}).get("yanked") or any(u.get("yanked") for u in b.get("urls", [])))
    def npm(n, v):
        st, b = http("GET", f"https://registry.npmjs.org/{n.replace('/', '%2F')}/{urllib.parse.quote(v)}")
        return bool(b.get("deprecated")) if st == 200 and b else None
    latest_mod = {}
    def golang(n, v):
        if n not in latest_mod:
            st, b = http("GET", f"https://proxy.golang.org/{goesc(n)}/@latest")
            if st != 200 or not b: latest_mod[n] = None
            else:
                url = f"https://proxy.golang.org/{goesc(n)}/@v/{goesc(b['Version'])}.mod"
                try:
                    with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=20) as r:
                        latest_mod[n] = r.read(1 << 20).decode("utf-8", "replace")
                except Exception:
                    latest_mod[n] = None
        mf = latest_mod[n]
        return None if mf is None else retracted(mf, v)
    res["CARGO_yanked"] = tally("CARGO", cargo, 400)
    res["PYPI_yanked"] = tally("PYPI", pypi, 400)
    res["NPM_deprecated"] = tally("NPM", npm, 600)
    res["GO_retracted"] = tally("GO", golang, 600)
    return res

# ---------------------------------------------------------------- main
def main():
    os.makedirs(CACHE, exist_ok=True); os.makedirs(RESULTS, exist_ok=True)
    rows = load_corpus()
    sboms = sorted({r["sbom"] for r in rows})
    out = {"corpus": {"sboms": len(sboms), "components": len(rows), "upstream_commit": "82e3301", "date": str(TODAY)}}

    # E1 inventory -------------------------------------------------------
    uniq = {}
    no_purl = 0
    for r in rows:
        if not r["purl"]: no_purl += 1; continue
        p = parse_purl(r["purl"])
        if not p: no_purl += 1; continue
        key = r["purl"].split("?")[0].split("#")[0]
        u = uniq.setdefault(key, dict(p, purl=key, sboms=set(), unknown_license=True, full=r["purl"]))
        u["sboms"].add(r["sbom"])
        if r["license"] not in UNKNOWN_LIC: u["unknown_license"] = False
    inv = defaultdict(Counter)
    for u in uniq.values():
        t = u["type"]; c = inv[t]
        c["unique"] += 1
        has_v = not no_exact(u["version"])
        c["version_is_range"] += is_range(u["version"])
        c["has_version"] += has_v
        c["license_unknown"] += u["unknown_license"]
        if t in SYSTEMS and u["unknown_license"] and not has_v:
            c["hits_GetPackage_today"] += 1  # only path where the resolver downloads the version list
    out["E1_inventory"] = {"components_without_purl": no_purl, "by_type": {k: dict(v) for k, v in sorted(inv.items(), key=lambda kv: -kv[1]["unique"])}}

    # E2 latest version + distance --------------------------------------
    names = {}
    for u in uniq.values():
        if u["type"] in SYSTEMS:
            n = depsdev_name(u)
            if n: names.setdefault((SYSTEMS[u["type"]], n), []).append(u)
    pkg = {}
    for (sysname, n) in sorted(names):
        st, body = http("GET", pkg_url(sysname, n))
        pkg[(sysname, n)] = (outcome(st), st, body)
    dist = defaultdict(Counter); reasons = defaultdict(Counter); detail = []
    dep_status = Counter()
    for (sysname, n), us in names.items():
        oc, st, body = pkg[(sysname, n)]
        default = None; versions = []
        if oc == "ok":
            versions = body.get("versions", [])
            default = next((v["versionKey"]["version"] for v in versions if v.get("isDefault")), None)
        for u in us:
            ver = u["version"]
            if oc != "ok":
                cls, why = ("not_evaluated", f"http_{st}") if oc == "not_evaluated" else ("unknown", "package_not_in_depsdev")
            elif not ver or ver.lower() == "unknown" or "${" in ver:
                cls, why = "unknown", "no_version_in_sbom"
            elif is_range(ver):
                cls, why = "unknown", "version_is_range"
            elif default is None:
                cls, why = "unknown", "no_default_version"
            else:
                cls, why = distance(ver, default)
                known = {v["versionKey"]["version"] for v in versions}
                if ver not in known and ("v" + ver) not in known and ver.lstrip("v") not in known:
                    why = (why + ";" if why else "") + "installed_not_listed"
                vrec = next((v for v in versions if v["versionKey"]["version"] in (ver, "v" + ver.lstrip("v"))), None)
                if vrec is not None:
                    dep_status["listed"] += 1
                    dep_status["deprecated" if vrec.get("isDeprecated") else "not_deprecated"] += 1
            dist[u["type"]][cls] += 1
            if why: reasons[u["type"]][why.split(";")[0]] += 1
            detail.append({"purl": u["purl"], "latest": default, "class": cls, "why": why})
    out["E2_distance"] = {"by_type": {k: dict(v) for k, v in dist.items()},
                          "unknown_reasons": {k: dict(v) for k, v in reasons.items()},
                          "requests": len(names)}

    # E3 Go major-module blind spot -------------------------------------
    go_next = []
    checked = 0
    for (sysname, n), us in names.items():
        if sysname != "GO" or pkg[(sysname, n)][0] != "ok" or n == "stdlib": continue
        m = re.match(r"^(.*?)/v(\d+)$", n)
        base, major = (m.group(1), int(m.group(2))) if m else (n, 1)
        # gopkg.in uses .vN, skip it
        if n.startswith("gopkg.in/"): continue
        checked += 1
        cand = f"{base}/v{major + 1}"
        st, body = http("GET", pkg_url("GO", cand))
        if st == 200:
            d = next((v["versionKey"]["version"] for v in body.get("versions", []) if v.get("isDefault")), None)
            dv, _ = vparse(d)
            go_next.append({"module": n, "newer_major_module": cand, "its_default": d,
                            "stable": bool(dv and not dv[1] and not (d or "").count("-")),
                            "pkg_default_class": next((x["class"] for x in detail if x["purl"].startswith(f"pkg:golang/{n}@")), None)})
    out["E3_go_major_blindspot"] = {"modules_checked": checked, "with_newer_major_module": len(go_next),
                                     "with_stable_newer_major": sum(g["stable"] for g in go_next), "examples": go_next}

    # E4 #529 publication status via versionbatch ----------------------
    keys = []
    for (sysname, n), us in names.items():
        for u in us:
            v = u["version"]
            if not no_exact(v) and not is_range(v):
                keys.append({"versionKey": {"system": sysname, "name": n, "version": v}})
    seen = set(); keys = [k for k in keys if not (json.dumps(k, sort_keys=True) in seen or seen.add(json.dumps(k, sort_keys=True)))]
    e4 = Counter(); dep_list = []; ages = []
    resps, failed = versionbatch(keys)
    if failed: e4["batch_not_evaluated"] += failed
    if True:
        for r in resps:
            v = r.get("version")
            if not v: e4["version_unknown_to_depsdev"] += 1; continue
            e4["answered"] += 1
            if v.get("publishedAt"):
                e4["has_publishedAt"] += 1
                y, mo, d = map(int, v["publishedAt"][:10].split("-"))
                ages.append((TODAY - date(y, mo, d)).days)
            if v.get("isDeprecated"):
                e4["deprecated"] += 1
                dep_list.append({"key": r["request"]["versionKey"], "reason": (v.get("deprecatedReason") or "")[:120]})
    ages.sort()
    out["E4_publication_status"] = dict(e4, requested=len(keys), deprecated_examples=dep_list[:20],
                                        age_days_median=ages[len(ages) // 2] if ages else None,
                                        older_than_2y=sum(a > 730 for a in ages))

    # E5 end of life -----------------------------------------------------
    prods, by_purl = eol_index()
    e5 = Counter(); eol_hits = []
    distros = {}
    for u in uniq.values():
        t, n = u["type"], u["name"]
        short = n.split("/")[-1].lower()
        prod = EOL_MAP.get((t, short)) or EOL_MAP.get((t, n.lower())) or by_purl.get((t, n.lower()))
        via = "map" if (EOL_MAP.get((t, short)) or EOL_MAP.get((t, n.lower()))) else ("purl_identifier" if prod else None)
        d = u["qualifiers"].get("distro", "")
        if d:
            dm = re.match(r"([a-z]+)-?([\d.]+)?", d)
            if dm and DISTRO.get(dm.group(1)):
                distros[d] = (DISTRO[dm.group(1)], dm.group(2))
        if not prod:
            e5["unmatched"] += 1; continue
        rel = match_cycle(prods[prod], u["version"]) if prod in prods else None
        s = eol_state(rel)
        e5[f"matched_{via}"] += 1; e5[f"cycle_{s}"] += 1
        eol_hits.append({"purl": u["purl"], "product": prod, "cycle": rel and rel["name"], "state": s,
                         "eol_from": rel and rel.get("eolFrom")})
    distro_res = []
    for d, (prod, ver) in sorted(distros.items()):
        rel = match_cycle(prods[prod], ver or "") if prod in prods else None
        distro_res.append({"distro_qualifier": d, "product": prod, "cycle": rel and rel["name"], "state": eol_state(rel),
                           "eol_from": rel and rel.get("eolFrom")})
    out["E5_eol"] = dict(e5, unique_purls=len(uniq), matches=eol_hits, os_from_distro_qualifier=distro_res)

    out["http"] = {f"{h}|{s}": c for (h, s), c in stats_http.items()}
    if "--skip-crosscheck" not in sys.argv:
        out["E6_registry_crosscheck"] = crosscheck(keys, out)
    tag = ("offline_sim" if OFFLINE else "live") + "_" + CORPUS_NAME
    with open(os.path.join(RESULTS, f"pilot_{tag}.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2, default=list)
    with open(os.path.join(RESULTS, f"distance_detail_{tag}.json"), "w", encoding="utf-8") as f:
        json.dump(detail, f, indent=1)
    print(json.dumps({k: v for k, v in out.items() if k not in ("E5_eol",)}, indent=1, default=list)[:6000])
    print(json.dumps({k: v for k, v in out["E5_eol"].items() if k != "matches"}, indent=1))
    print("EOL matches:", json.dumps(out["E5_eol"]["matches"], indent=0)[:3000])

if __name__ == "__main__":
    main()
