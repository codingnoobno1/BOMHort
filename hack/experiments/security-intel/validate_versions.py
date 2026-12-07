"""E9 validation against npm registry metadata (#509, #516, #529).

Usage: python3 -I validate_versions.py <frontend-dir> <repo-root> [--hash]

For every installed (name, version) in ui/package-lock.json, reads the npm
abbreviated packument (Accept: application/vnd.npm.install-v1+json) and records:

  dist_tag_latest     the registry's `latest` dist-tag
  latest_stable       highest version without a prerelease part
  latest_any          highest version including prereleases
  latest_caret_compat highest stable version within ^installed (same major;
                      same minor for 0.x; exact for 0.0.x)
  declared_range /    for direct dependencies: the range in ui/package.json and
  latest_in_declared  the highest stable version it allows (simple ^ ~ = >= x ranges)
  other_dist_tags     dist-tags other than latest that point into the installed major
  installed_is_prerelease, registry_deprecated (the version's own `deprecated`)
  distance_registry   current/patch/minor/major vs latest_stable ("ahead" if newer)
  depsdev_class       E2 classification against deps.dev's default (from the pilot)

With --hash, also downloads each tarball (bytes only: never extracted or run),
computes SHA-512 and compares it with the lockfile integrity and the registry
metadata integrity. Metadata comparison and independent hashing are separate
columns.

Writes registry_validation.csv and registry_validation.json. Every lookup that
does not return 200 is `not_evaluated`, never counted as current.
"""
import base64, csv, hashlib, json, os, re, sys, time, urllib.error, urllib.parse, urllib.request
from collections import Counter

d, repo = sys.argv[1], sys.argv[2]
DO_HASH = "--hash" in sys.argv
UA = {"User-Agent": "generic-research-client"}
SEM = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$")


def parse(v):
    m = SEM.match(v or "")
    if not m:
        return None
    pre = m.group(4)
    pre_key = (1,) if pre is None else (0,) + tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre.split("."))
    return (int(m.group(1)), int(m.group(2)), int(m.group(3))), pre is not None, pre_key


def key(v):
    p = parse(v)
    return (p[0], p[2]) if p else ((-1, -1, -1), (0,))


def satisfies(v, rng):
    """Simple npm ranges: ^x.y.z ~x.y.z =x.y.z x.y.z >=x.y.z x / x.y / x.x. None = unparsed."""
    p = parse(v)
    if not p or p[1]:
        return False if p else None
    (M, m, pt), _, _ = p
    rng = rng.strip()
    if rng in ("*", "latest", ""):
        return True
    mm = re.match(r"^(\^|~|>=|=)?v?(\d+)(?:\.(\d+|x|\*))?(?:\.(\d+|x|\*))?$", rng)
    if not mm or " " in rng or "||" in rng:
        return None
    op, a = mm.group(1) or "", int(mm.group(2))
    b = None if mm.group(3) in (None, "x", "*") else int(mm.group(3))
    c = None if mm.group(4) in (None, "x", "*") else int(mm.group(4))
    lo = (a, b or 0, c or 0)
    if op == ">=":
        return (M, m, pt) >= lo
    if op == "^":
        if a > 0: return M == a and (M, m, pt) >= lo
        if (b or 0) > 0: return M == 0 and m == b and (M, m, pt) >= lo
        return (M, m, pt) == lo
    if op == "~":
        return M == a and (b is None or m == b) and (M, m, pt) >= lo
    # exact or x-range
    return M == a and (b is None or m == b) and (c is None or pt == c)


def fetch(url, accept=None, raw=False, limit=64 << 20):
    h = dict(UA)
    if accept: h["Accept"] = accept
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=h), timeout=60) as r:
            b = r.read(limit + 1)
            if len(b) > limit: return "too_large", None
            return r.status, (b if raw else json.loads(b))
    except urllib.error.HTTPError as e:
        return e.code, None
    except Exception as e:
        return type(e).__name__, None


def dist(inst, latest):
    a, b = parse(inst), parse(latest)
    if not a or not b: return "unknown"
    if a[0] == b[0]: return "current"
    if a[0] > b[0]: return "ahead"
    if a[0][0] < b[0][0]: return "major"
    if a[0][1] < b[0][1]: return "minor"
    return "patch"


lock = json.load(open(os.path.join(repo, "ui", "package-lock.json"), encoding="utf-8"))
root = lock.get("packages", {}).get("", {})
declared = {**(root.get("devDependencies") or {}), **(root.get("dependencies") or {})}
pkgs = {}
for path, p in (lock.get("packages") or {}).items():
    if path and not p.get("link") and "version" in p:
        name = p.get("name") or path.rsplit("node_modules/", 1)[-1]
        pkgs.setdefault((name, p["version"]), p.get("integrity", ""))

pilot_dist = {}
try:
    for x in json.load(open(os.path.join(d, "pilot", "results", "distance_detail_live_corpus-ui.json"), encoding="utf-8")):
        body = x["purl"][len("pkg:npm/"):].split("?")[0]
        n, _, v = body.rpartition("@")
        pilot_dist[(urllib.parse.unquote(n), urllib.parse.unquote(v))] = x.get("class")
except (OSError, ValueError, KeyError):
    pass

packuments, rows, stats = {}, [], Counter()
for (name, ver), lock_integrity in sorted(pkgs.items()):
    if name not in packuments:
        st, doc = fetch("https://registry.npmjs.org/" + name.replace("/", "%2F"), accept="application/vnd.npm.install-v1+json")
        stats[f"packument|{st}"] += 1
        packuments[name] = (st, doc)
        time.sleep(0.05)
    st, doc = packuments[name]
    row = {"name": name, "version": ver, "scope": "direct" if name in declared else "transitive",
           "depsdev_class": pilot_dist.get((name, ver), "not_evaluated")}
    if st != 200 or not doc:
        row.update(state="not_evaluated", http=st); rows.append(row); continue
    versions = doc.get("versions") or {}
    tags = doc.get("dist-tags") or {}
    allv = [v for v in versions if parse(v)]
    stable = [v for v in allv if not parse(v)[1]]
    inst = parse(ver)
    caret = [v for v in stable if inst and satisfies(v, "^" + ver.split("-")[0]) is True]
    rng = declared.get(name, "")
    in_rng = [v for v in stable if rng and satisfies(v, rng) is True]
    other_tags = {t: v for t, v in tags.items() if t != "latest" and parse(v) and inst and parse(v)[0][0] == inst[0][0]
                  and parse(tags.get("latest", "")) and parse(v)[0][0] != parse(tags["latest"])[0][0]}
    meta = versions.get(ver) or {}
    row.update(state="ok", http=200,
               dist_tag_latest=tags.get("latest", ""), latest_stable=max(stable, key=key) if stable else "",
               latest_any=max(allv, key=key) if allv else "",
               latest_caret_compat=max(caret, key=key) if caret else "",
               declared_range=rng, latest_in_declared=(max(in_rng, key=key) if in_rng else ("unparsed_range" if rng and satisfies(ver, rng) is None else "")),
               other_dist_tags=json.dumps(other_tags) if other_tags else "",
               installed_is_prerelease=bool(inst and inst[1]),
               installed_in_registry=ver in versions,
               registry_deprecated=bool(meta.get("deprecated")),
               distance_registry=dist(ver, max(stable, key=key)) if stable else "unknown",
               distance_vs_dist_tag=dist(ver, tags.get("latest", "")),
               registry_integrity=(meta.get("dist") or {}).get("integrity", ""),
               lockfile_integrity=lock_integrity)
    row["metadata_digest_match"] = ("match" if row["registry_integrity"] == lock_integrity else "mismatch") if row["registry_integrity"] and lock_integrity else "unverifiable"
    if DO_HASH:
        tb = (meta.get("dist") or {}).get("tarball")
        hst, data = fetch(tb, raw=True) if tb else ("no_tarball", None)
        stats[f"tarball|{hst}"] += 1
        if hst == 200 and data is not None:
            computed = "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode()
            row["computed_sha512_vs_lockfile"] = "match" if computed == lock_integrity else ("mismatch" if lock_integrity.startswith("sha512-") else "unverifiable")
            row["computed_sha512_vs_registry"] = "match" if computed == row["registry_integrity"] else ("mismatch" if row["registry_integrity"].startswith("sha512-") else "unverifiable")
            row["tarball_bytes"] = len(data)
        else:
            row["computed_sha512_vs_lockfile"] = row["computed_sha512_vs_registry"] = f"not_evaluated:{hst}"
    rows.append(row)

ok = [r for r in rows if r.get("state") == "ok"]
agree = Counter((r["depsdev_class"], r["distance_registry"]) for r in ok)
behind_depsdev = [r for r in ok if r["depsdev_class"] in ("major", "minor", "patch")]
summary = {
    "installed": len(rows), "evaluated": len(ok), "not_evaluated": len(rows) - len(ok), "http": dict(stats),
    "distance_registry_latest_stable": dict(Counter(r["distance_registry"] for r in ok)),
    "distance_vs_dist_tag_latest": dict(Counter(r["distance_vs_dist_tag"] for r in ok)),
    "depsdev_vs_registry": {f"{a}->{b}": n for (a, b), n in sorted(agree.items())},
    "depsdev_behind_confirmed_by_registry": sum(r["distance_registry"] in ("major", "minor", "patch") for r in behind_depsdev),
    "depsdev_behind_total": len(behind_depsdev),
    "dist_tag_latest_is_not_latest_stable": sum(r["dist_tag_latest"] != r["latest_stable"] for r in ok),
    "latest_any_is_prerelease": sum(bool(parse(r["latest_any"]) and parse(r["latest_any"])[1]) for r in ok),
    "installed_is_prerelease": sum(r["installed_is_prerelease"] for r in ok),
    "behind_but_caret_compatible_update_exists": sum(r["distance_registry"] in ("minor", "patch") and r["latest_caret_compat"] not in ("", r["version"]) for r in ok),
    "major_behind_with_dist_tag_on_installed_major": sum(r["distance_registry"] == "major" and bool(r["other_dist_tags"]) for r in ok),
    "direct_dependencies": sum(r["scope"] == "direct" for r in ok),
    "direct_latest_in_declared_below_latest_stable": sum(r["scope"] == "direct" and r["latest_in_declared"] not in ("", "unparsed_range") and r["latest_in_declared"] != r["latest_stable"] for r in ok),
    "registry_deprecated": sum(r["registry_deprecated"] for r in ok),
    "metadata_digest": dict(Counter(r["metadata_digest_match"] for r in ok)),
}
if DO_HASH:
    summary["computed_sha512_vs_lockfile"] = dict(Counter(r.get("computed_sha512_vs_lockfile") for r in ok))
    summary["computed_sha512_vs_registry"] = dict(Counter(r.get("computed_sha512_vs_registry") for r in ok))
json.dump({"summary": summary, "rows": rows}, open(os.path.join(d, "registry_validation.json"), "w"), indent=1)
cols = ["name", "version", "scope", "state", "http", "depsdev_class", "distance_registry", "distance_vs_dist_tag", "dist_tag_latest",
        "latest_stable", "latest_any", "latest_caret_compat", "declared_range", "latest_in_declared", "other_dist_tags",
        "installed_is_prerelease", "installed_in_registry", "registry_deprecated", "metadata_digest_match",
        "computed_sha512_vs_lockfile", "computed_sha512_vs_registry", "tarball_bytes"]
with open(os.path.join(d, "registry_validation.csv"), "w", newline="", encoding="utf-8") as fh:
    w = csv.DictWriter(fh, fieldnames=cols, extrasaction="ignore"); w.writeheader(); w.writerows(rows)
print(json.dumps(summary, indent=1))
