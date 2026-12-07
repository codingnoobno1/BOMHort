"""Turns results/pilot_*.json into results/REPORT-data.md (tables only)."""
import json, os, sys
ROOT = os.environ.get("EXP_DIR") or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
R = os.path.join(ROOT, "results")

def pct(a, b): return f"{100 * a / b:.0f}%" if b else "-"

def tables(name):
    """name is the result tag, e.g. live_corpus-github or offline_sim_corpus."""
    d = json.load(open(os.path.join(R, f"pilot_{name}.json"), encoding="utf-8"))
    L = [f"## Corpus `{name}`", "", f"SBOMs: {d['corpus']['sboms']}, component entries: {d['corpus']['components']}, "
         f"entries without a PURL: {d['E1_inventory']['components_without_purl']}", ""]
    L += ["### E1 Inventory (unique PURLs)", "", "| type | unique | exact version | version is a range | license unknown | reaches GetPackage today |", "|---|---:|---:|---:|---:|---:|"]
    for t, c in d["E1_inventory"]["by_type"].items():
        L.append(f"| {t} | {c.get('unique',0)} | {c.get('has_version',0)} | {c.get('version_is_range',0)} | {c.get('license_unknown',0)} | {c.get('hits_GetPackage_today',0)} |")
    tot = {k: sum(c.get(k, 0) for c in d["E1_inventory"]["by_type"].values()) for k in ("unique", "has_version", "version_is_range", "license_unknown", "hits_GetPackage_today")}
    L.append(f"| **all** | {tot['unique']} | {tot['has_version']} | {tot['version_is_range']} | {tot['license_unknown']} | {tot['hits_GetPackage_today']} |")
    L += ["", "### E2 Latest version and distance (deps.dev GetPackage, per unique PURL)", "",
          "| type | total | current | patch | minor | major | unknown | not evaluated | real answer |", "|---|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for t, c in d["E2_distance"]["by_type"].items():
        n = sum(c.values()); real = n - c.get("unknown", 0) - c.get("not_evaluated", 0)
        L.append(f"| {t} | {n} | {c.get('current',0)} | {c.get('patch',0)} | {c.get('minor',0)} | {c.get('major',0)} | {c.get('unknown',0)} | {c.get('not_evaluated',0)} | {real} ({pct(real, n)}) |")
    L += ["", "Why unknown:", ""]
    for t, c in d["E2_distance"]["unknown_reasons"].items():
        L.append(f"- {t}: " + ", ".join(f"{k} {v}" for k, v in sorted(c.items(), key=lambda kv: -kv[1])))
    g = d["E3_go_major_blindspot"]
    L += ["", f"### E3 Go major-version blind spot", "", f"Go modules probed for a `/v(N+1)` module: {g['modules_checked']}; with a newer major module on deps.dev: **{g['with_newer_major_module']}**, of which a stable release: **{g.get('with_stable_newer_major','?')}**", ""]
    for e in g["examples"][:10]:
        L.append(f"- `{e['module']}` → `{e['newer_major_module']}` (default {e['its_default']}); distance against its own path: {e['pkg_default_class']}")
    p = d["E4_publication_status"]
    L += ["", "### E4 Publication status from the versionbatch call (#529)", "",
          f"Exact versions requested: {p['requested']}; answered: {p.get('answered',0)}; unknown to deps.dev: {p.get('version_unknown_to_depsdev',0)}; "
          f"with publishedAt: {p.get('has_publishedAt',0)}; isDeprecated: **{p.get('deprecated',0)}**; median age {p.get('age_days_median')} days; older than 2 years: {p.get('older_than_2y')}", ""]
    for e in p["deprecated_examples"][:12]:
        k = e["key"]; L.append(f"- {k['system']} `{k['name']}@{k['version']}`: {e['reason']}")
    e5 = d["E5_eol"]
    L += ["", "### E5 End of life (endoflife.date)", "",
          f"Unique PURLs: {e5['unique_purls']}; unmatched: {e5.get('unmatched',0)}; matched via hand map: {e5.get('matched_map',0)}; via endoflife.date PURL identifier: {e5.get('matched_purl_identifier',0)}; "
          f"cycle EOL: **{e5.get('cycle_eol',0)}**, supported: {e5.get('cycle_supported',0)}, no matching cycle: {e5.get('cycle_no_cycle',0)}", ""]
    for m in e5["matches"]:
        L.append(f"- `{m['purl']}` → {m['product']} {m['cycle']} : {m['state']}" + (f" (eol {m['eol_from']})" if m.get("eol_from") else ""))
    for m in e5["os_from_distro_qualifier"]:
        L.append(f"- distro `{m['distro_qualifier']}` → {m['product']} {m['cycle']} : {m['state']}" + (f" (eol {m['eol_from']})" if m.get("eol_from") else ""))
    if "E6_registry_crosscheck" in d:
        L += ["", "### E6 Registry-native status vs deps.dev isDeprecated", "",
              "| check | versions checked | native flagged & deps.dev deprecated | native flagged, deps.dev not | native clean, deps.dev deprecated | both clean | native not evaluated |", "|---|---:|---:|---:|---:|---:|---:|"]
        for k, c in d["E6_registry_crosscheck"].items():
            L.append(f"| {k} | {c.get('checked',0)} | {c.get('native_flagged__depsdev_deprecated',0)} | {c.get('native_flagged__depsdev_not',0)} | {c.get('native_clean__depsdev_deprecated',0)} | {c.get('native_clean__depsdev_not',0)} | {c.get('native_not_evaluated',0)} |")
        for k, c in d["E6_registry_crosscheck"].items():
            for e in c.get("disagreements", [])[:6]:
                L.append(f"- {k}: `{e['name']}@{e['version']}` native={e['native']} deps.dev={e['depsdev_isDeprecated']}")
    h = d["http"]
    L += ["", "### Request cost", ""] + [f"- {k}: {v}" for k, v in sorted(h.items())]
    return "\n".join(L)

if __name__ == "__main__":
    out = "\n\n".join(tables(n) for n in sys.argv[1:])
    open(os.path.join(R, "REPORT-data.md"), "w", encoding="utf-8").write(out)
    sys.stdout.reconfigure(encoding="utf-8")
    print(out)
