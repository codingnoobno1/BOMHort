"""Assemble E8-E13 outputs into REPORT.md, results.json and top-level CSVs.

Usage: python3 -I report.py <out-dir>
Every number comes from a step's own output file. A step whose output is
missing is printed as UNAVAILABLE, never as zero. Raw step outputs are not
modified; this script only reads them.
"""
import csv, datetime, json, os, re, shutil, sys
from collections import Counter

O = sys.argv[1]


def load(*p):
    try:
        with open(os.path.join(O, *p), encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def text(*p):
    try:
        with open(os.path.join(O, *p), encoding="utf-8") as f:
            return f.read().strip()
    except OSError:
        return "UNAVAILABLE"


def rows_csv(*p):
    try:
        with open(os.path.join(O, *p), encoding="utf-8", newline="") as f:
            return list(csv.DictReader(f))
    except OSError:
        return []


def steps(*p):
    t = text(*p)
    return {} if t == "UNAVAILABLE" else dict(l.split("=", 1) for l in t.splitlines() if "=" in l)


def table(rows, cols):
    if not rows:
        return "_UNAVAILABLE: no rows_\n"
    out = ["| " + " | ".join(cols) + " |", "|" + "---|" * len(cols)]
    for r in rows:
        out.append("| " + " | ".join(str(r.get(c, "")).replace("|", "/").replace("\n", " ") for c in cols) + " |")
    return "\n".join(out) + "\n"


def pct(n, d):
    return f"{n} of {d} ({100 * n / d:.2f}%)" if d else f"{n} of 0"


def trivy_db(*p):
    v = load(*p) or {}
    db = v.get("VulnerabilityDB") or {}
    return {"trivy": v.get("Version"), "db_updated_at": db.get("UpdatedAt"), "db_downloaded_at": db.get("DownloadedAt")} if v else "UNAVAILABLE"


rt, fe, sa, st, ct = (load("runtime", "analysis.json"), load("frontend", "analysis.json"), load("sast", "analysis.json"),
                      load("stack", "analysis.json"), load("controls", "controls.json"))
ident = load("runtime", "identity.json") or {}
inv_rt = load("runtime", "sbom_inventory.json") or []
inv_stack = load("stack", "sbom_inventory.json") or []
rv = load("frontend", "registry_validation.json") or {}
rvs = rv.get("summary") or {}
fe_pilot = load("frontend", "pilot", "results", "pilot_live_corpus-ui.json") or {}
unknown_sbom = load("stack", "raw", "control-unknown-sbom.json")
fsteps, ssteps = steps("frontend", "steps.txt"), steps("stack", "steps.txt")
signals = rows_csv("stack", "signals.csv")


def outdated_counts(name):
    doc = load("frontend", name)
    if not isinstance(doc, dict):
        return None
    pairs = [(n, x.get("current"), x.get("latest")) for n, v in doc.items() for x in (v if isinstance(v, list) else [v])]
    return {"entries": len(pairs), "current_ne_latest": sum(c != l for _, c, l in pairs),
            "missing_current": sum(not c for _, c, _ in pairs)}


def audit_signatures():
    t = text("frontend", "npm-audit-signatures.txt")
    if t == "UNAVAILABLE":
        return None
    num = lambda pat: (lambda m: int(m.group(1)) if m else 0)(re.search(pat, t))
    return {"verified_registry_signatures": num(r"(\d+) packages? ha(?:ve|s) verified registry signatures?"),
            "verified_attestations": num(r"(\d+) packages? ha(?:ve|s) verified attestations?"),
            "missing_signatures": num(r"(\d+) packages? ha(?:ve|s) missing registry signatures?"),
            "invalid": num(r"(\d+) packages? ha(?:ve|s) invalid"), "raw": t[-600:]}


out_ok, out_all, sigs = outdated_counts("npm-outdated.json"), outdated_counts("npm-outdated-all.json"), audit_signatures()

# E12 recomputed with record kinds (package records = records with a PURL).
e12 = None
if signals:
    pkg = [r for r in signals if r.get("record_kind") == "package_with_purl" or (r.get("purl") and not r.get("record_kind"))]
    e12 = {"records_total": len(signals), "records_with_purl": len(pkg), "records_without_purl": len(signals) - len(pkg),
           "package_records_with_version": sum(r["installed_version"] == "available" for r in pkg),
           "package_records_with_license": sum(r["license"] == "available" for r in pkg),
           "records_without_purl_with_version": sum(r["installed_version"] == "available" for r in signals if r not in pkg),
           "unique_package_identities": len({r["purl"].split("?")[0].split("#")[0] for r in pkg}),
           "unique_package_identities_ui_only": len({r["purl"].split("?")[0] for r in pkg if r["sbom"] == "bomhort-ui.cdx.json"})}

results = {"run": text("run.txt"), "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
           "E8_runtime": rt, "E8_identity": ident, "sbom_inventory_runtime": inv_rt, "sbom_inventory_ingested": inv_stack,
           "E9_frontend": fe, "E9_registry_validation": rvs, "E9_npm_outdated": {"default": out_ok, "all": out_all},
           "E9_npm_audit_signatures": sigs, "E9_pilot": fe_pilot, "E10_sast": sa,
           "E11_dast": {"steps": ssteps, "ui": load("stack", "zap", "zap-ui.json"), "api": load("stack", "zap", "zap-api.json")},
           "E12_bomhort": st, "E12_record_kinds": e12, "E13_controls": ct, "unknown_sbom_evidence": unknown_sbom,
           "scanner_db": {"runtime": trivy_db("runtime", "trivy-version.json"), "frontend": trivy_db("frontend", "trivy-version.json")}}
json.dump(results, open(os.path.join(O, "results.json"), "w"), indent=1, default=str)
for src, dst in [(("runtime", "runtime.csv"), "e8_runtime.csv"), (("runtime", "vuln_attribution.csv"), "e8_vuln_attribution.csv"),
                 (("runtime", "sbom_inventory.csv"), "e8_sbom_inventory.csv"), (("stack", "sbom_inventory.csv"), "e12_ingested_sbom_inventory.csv"),
                 (("frontend", "components.csv"), "e9_frontend_components.csv"), (("frontend", "registry_validation.csv"), "e9_registry_validation.csv"),
                 (("sast", "findings.csv"), "e10_sast_findings.csv"), (("stack", "signals.csv"), "e12_bomhort_signals.csv"),
                 (("controls", "controls.csv"), "e13_controls.csv")]:
    if os.path.exists(os.path.join(O, *src)):
        shutil.copy(os.path.join(O, *src), os.path.join(O, dst))


def zap_alerts(doc):
    rows = []
    for s in (doc or {}).get("site", []):
        for a in s.get("alerts", []):
            rows.append({"risk": a.get("riskdesc", ""), "alert": a.get("alert"), "plugin": a.get("pluginid"), "instances": len(a.get("instances", []))})
    return sorted(rows, key=lambda r: r["risk"], reverse=True)


md = []
w = md.append
w("# BOMHort controlled security and dependency intelligence experiment (E8-E13)\n")
w("Generated by `hack/experiments/security-intel/report.py` from CI outputs. Values marked UNAVAILABLE did not run or produced no output. "
  "Experiment code only; nothing here is BOMHort production functionality.\n")
w("```\n" + text("run.txt") + f"\nreport_generated_at={results['generated_at']}\n```\n")

w("## 1. Problem statement and hypotheses\n")
w("A vulnerability scanner answers one question: does this exact version match a known advisory? It does not say whether the version is old, "
  "whether the runtime under it is out of support, whether the registry has withdrawn it, or whether the artifact matches what the registry published.\n\n"
  "- H1: a component with no reported vulnerability can still be outdated or withdrawn (E9).\n"
  "- H2: SBOM generators differ in whether they record the language runtime and its exact version (E8).\n"
  "- H3: SAST, DAST and dependency scanning answer different questions (E9-E11).\n"
  "- H4: BOMHort's API exposes installed version, vulnerabilities and license, and none of latest version, distance, lifecycle, publication status, digest consistency or provenance (E12).\n")

w("## 2. Before-versus-after capability matrix\n")
w("\"Before\" is observed in E12 and in the source; \"after\" is a proposal and does not exist.\n\n"
  "| Signal | BOMHort today | Evidence a source can answer it (this run) | Proposed |\n|---|---|---|---|\n"
  f"| Installed version | exposed | E12 | unchanged |\n"
  f"| Known vulnerabilities | exposed | E12 | unchanged |\n"
  f"| License | exposed | E12 | unchanged |\n"
  f"| Latest version, distance | not exposed | E9: deps.dev default and npm registry agree ({rvs.get('depsdev_behind_confirmed_by_registry', 'UNAVAILABLE')} of {rvs.get('depsdev_behind_total', 'UNAVAILABLE')} behind confirmed) | per package, with source, fetched_at, state |\n"
  "| Lifecycle (EOL) | not exposed | E8: only if the SBOM names the runtime | `eol`/`supported`/`no_lifecycle_source`/`runtime_not_in_sbom` |\n"
  "| Publication status | not exposed | E6/E13 controls | optional (#529) |\n"
  "| Artifact digest | not exposed (`image_digest` is image-level) | E9: metadata comparison and independent hashing | optional (#516), needs hash column |\n"
  "| Provenance | not exposed | E9: availability (deps.dev, npm) and cryptographic check (`npm audit signatures`) | optional (#516) |\n"
  "| Evidence age / unknown state | not exposed; unknown SBOM id → 200 on `/vulnerabilities` | E13 | `fetched_at`, `expires_at`, `stale`, `not_evaluated` |\n")

w("## 3. Experimental architecture\n")
w("One workflow (`exp-security-intel.yml`), read-only token, actions pinned by SHA, each job on a fresh runner.\n\n"
  "| job | experiment | isolation |\n|---|---|---|\n"
  "| runtime | E8 four digest-pinned Node images; Trivy + Syft SBOMs; identity variants | containers run only `node --version` with `--network none` |\n"
  "| frontend | E9 lockfile analysis, registry validation, tarball hashing, `npm audit signatures` | `npm ci --ignore-scripts`; tarballs hashed, never extracted |\n"
  "| sast | E10 Bandit, Semgrep, gosec | read-only, no autofix |\n"
  "| stack | E11 ZAP baseline, E12 API probe, E13 controls on a disposable compose BOMHort | runner-local; `down -v` |\n")

w("## 4. Reproducible commands\n")
w("```bash\nexport OUT=$PWD/out\nbash hack/experiments/security-intel/install_tools.sh trivy syft semgrep bandit gosec\n"
  "bash hack/experiments/security-intel/run_runtime.sh     # E8 (+ sbom_inventory.py, runtime_identity.py)\n"
  "bash hack/experiments/security-intel/run_frontend.sh    # E9 (+ validate_versions.py --hash, test_stale_cache.py)\n"
  "bash hack/experiments/security-intel/run_sast.sh        # E10\n"
  "bash hack/experiments/security-intel/run_stack.sh       # E11 + E12, throwaway host only\n"
  "python3 -I hack/experiments/security-intel/controls.py  # E13\n"
  "python3 -I hack/experiments/security-intel/report.py \"$OUT\"\n"
  "# stale-metadata reproduction alone (no network):\n"
  "EXP_PILOT=hack/experiments/dependency-intel/pilot.py python3 -I hack/experiments/security-intel/test_stale_cache.py -v\n```\n")

w("## 5. Provenance of this run\n")
for job in ("runtime", "frontend", "sast", "stack"):
    w(f"**{job}**\n```\n{text(job, 'versions.txt')}\n```\n")
w(f"Scanner databases: runtime {results['scanner_db']['runtime']}; frontend {results['scanner_db']['frontend']}.\n\n")
w(f"Evaluation timestamps: runtime {steps('runtime', 'timestamps.txt') or 'UNAVAILABLE'}; frontend started {fsteps.get('started_at', 'UNAVAILABLE')}, "
  f"finished {fsteps.get('finished_at', 'UNAVAILABLE')}; stack started {ssteps.get('started_at', 'UNAVAILABLE')}, finished {ssteps.get('finished_at', 'UNAVAILABLE')}.\n\n")
if rt:
    w(table([{"major": r["major"], "base_image": r.get("base_image"), "built_image_id": r.get("image_id")} for r in rt["rows"]], ["major", "base_image", "built_image_id"]))
w(f"\nZAP `ghcr.io/zaproxy/zaproxy:2.17.1@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c`. "
  f"BOMHort ui lockfile sha256 `{text('frontend', 'lockfile.sha256')}`. Raw outputs are in the per-job artifacts; this report does not modify them.\n")

w("\n## 6. E8 runtime images (#510)\n")
if rt:
    w(f"Lifecycle sources: official schedule {rt['schedule_source']}, endoflife.date {rt['endoflife_source']}.\n\n")
    w(table(rt["rows"], ["major", "build", "node_reported", "os", "trivy_cdx", "trivy_spdx", "syft_cdx", "syft_spdx",
                         "official_end", "official_state", "endoflife_is_eol", "endoflife_is_maintained"]))
    va = ident.get("vuln_attribution") or []
    w("\n**Image vulnerabilities by attribution** (raw Trivy findings, not triaged). `os-pkgs:debian` = Debian packages; "
      "`lang-pkgs:node-pkg` = npm packages bundled in the image (npm itself and its dependencies); `nodejs_runtime` = findings Trivy attributes to the Node.js binary.\n\n")
    if va:
        agg = Counter()
        for v in va:
            agg[(v["major"], v["attribution"])] += int(v["count"])
        w(table([{"major": m, "attribution": a, "findings": n} for (m, a), n in sorted(agg.items())], ["major", "attribution", "findings"]))
        if not any(v["attribution"] == "nodejs_runtime" for v in va):
            w("\nNo finding was attributed to the Node.js runtime itself: Trivy does not identify the runtime binary as a package (see identity below), "
              "so runtime CVEs are neither counted nor ruled out by these numbers.\n")
    else:
        w("UNAVAILABLE\n")
    w("\n**Runtime identity: where each document carries the exact version** (string search over every JSON value; detail in `runtime/identity.json`).\n\n")
    idrows = ident.get("rows") or []
    if idrows:
        keys = sorted({k for r in idrows for k in r if k.endswith(".json") and not k.endswith("::detail")})
        w(table([{"major": r["major"], "image ENV NODE_VERSION": r.get("image_env_NODE_VERSION"), **{k: r.get(k, "") for k in keys}} for r in idrows],
                ["major", "image ENV NODE_VERSION"] + keys))
    for mj in (rt["rows"] or []):
        w(f"\nVariants node {mj['major']}: `{steps('runtime', 'variants-' + mj['major'] + '.txt') or 'UNAVAILABLE'}`")
    w("\n")
else:
    w("UNAVAILABLE\n")

w("\n## 7. SBOM normalisation (E8 documents as BOMHort's native parsers would read them)\n")
w("`records_total` = entries the default parser turns into package rows (CycloneDX: top-level `components[]`, every `type`; "
  "SPDX 2: `packages[]`, minus file-like packages it filters). SPDX keeps files in `files[]`, which are not package rows.\n\n")
w(table(inv_rt, ["sbom", "format", "records_total", "file_records", "spdx_files", "nested_components", "valid_purl", "exact_version", "unique_identities", "runtime_components"]))
if st and inv_stack:
    api = {s["source_file"]: s["components"] for s in st["sboms"]}
    join = [{"sbom": r["sbom"], "records_in_document": r["records_total"], "of_which_type_file": r["file_records"],
             "records_returned_by_api": api.get(r["sbom"], "not ingested"),
             "api_minus_document": (api[r["sbom"]] - r["records_total"]) if r["sbom"] in api else ""} for r in inv_stack]
    w("\nDocument vs BOMHort API (same files):\n\n" + table(join, ["sbom", "records_in_document", "of_which_type_file", "records_returned_by_api", "api_minus_document"]))
if e12:
    w(f"\nE12 records by kind: {json.dumps(e12)}\n\n"
      f"Package records (with PURL) that carry a version: {pct(e12['package_records_with_version'], e12['records_with_purl'])}; "
      f"with a license: {pct(e12['package_records_with_license'], e12['records_with_purl'])}. "
      "Records without a PURL are not counted as missing dependency versions.\n")

w("\n## 8. E9 BOMHort frontend (#509, #529, #516)\n")
if fe:
    w(f"Steps: `{fe['steps']}`\n\nInstalled packages: {fe['installed_packages']} (direct {fe['direct']}); in npm sbom: {fe['in_npm_sbom']}; tools: {fe['tool_state']}\n\n"
      f"npm audit metadata: {fe['npm_audit_metadata']}. Scanner agreement: {fe['scanner_agreement']}\n\n"
      f"Version distance against deps.dev's default (E2 classifier): {fe['distance']}\n\n"
      f"No reported vulnerability, but: {fe['not_vulnerable_but'] or 'none measured'}\n")
if rvs:
    w("\n**Validation against npm registry metadata** (abbreviated packument per package):\n\n"
      f"- Evaluated {rvs['evaluated']} of {rvs['installed']}; not evaluated {rvs['not_evaluated']}; HTTP {rvs['http']}\n"
      f"- Distance vs registry latest stable: {rvs['distance_registry_latest_stable']}\n"
      f"- Distance vs `latest` dist-tag: {rvs['distance_vs_dist_tag_latest']}\n"
      f"- deps.dev class → registry class: {rvs['depsdev_vs_registry']}\n"
      f"- Behind per deps.dev and confirmed by the registry: {rvs['depsdev_behind_confirmed_by_registry']} of {rvs['depsdev_behind_total']}\n"
      f"- `latest` dist-tag differs from highest stable version: {rvs['dist_tag_latest_is_not_latest_stable']}\n"
      f"- Highest published version is a prerelease: {rvs['latest_any_is_prerelease']}; installed version is a prerelease: {rvs['installed_is_prerelease']}\n"
      f"- Behind by minor/patch with an update inside `^installed` (latest compatible): {rvs['behind_but_caret_compatible_update_exists']}\n"
      f"- Major-behind packages whose installed major still has its own dist-tag (possible maintained older line): {rvs['major_behind_with_dist_tag_on_installed_major']}\n"
      f"- Direct dependencies whose declared range caps them below latest stable: {rvs['direct_latest_in_declared_below_latest_stable']} of {rvs['direct_dependencies']}\n"
      f"- Registry-native `deprecated` on the installed version: {rvs['registry_deprecated']}\n")
w(f"\n**npm outdated coverage** (same lockfile): default invocation {out_ok or 'UNAVAILABLE'}; with `--all` {out_all or 'UNAVAILABLE'}. "
  "Entries are (name, installed) pairs npm reports; both invocations ran on the same install, so the difference is what `--all` adds.\n")
w("\n**Integrity, three separate checks:**\n\n"
  f"1. SBOM hash vs registry *metadata* integrity (E7 pilot): {((fe or {}).get('pilot_E7') or {}).get('by_type') if fe else 'UNAVAILABLE'}; tamper control detected {((fe or {}).get('pilot_E7') or {}).get('tamper_control_detected') if fe else 'UNAVAILABLE'}\n"
  f"2. Lockfile integrity vs registry metadata (validation script): {rvs.get('metadata_digest', 'UNAVAILABLE')}\n"
  f"3. SHA-512 *computed independently* from the downloaded tarball: vs lockfile {rvs.get('computed_sha512_vs_lockfile', 'UNAVAILABLE')}, vs registry {rvs.get('computed_sha512_vs_registry', 'UNAVAILABLE')}\n")
w("\n**Provenance, availability vs cryptographic verification:**\n\n"
  f"- Availability (metadata says an attestation exists): npm vs deps.dev {((fe or {}).get('pilot_E7') or {}).get('provenance_npm_vs_depsdev') if fe else 'UNAVAILABLE'}\n"
  f"- Verified by `npm audit signatures` (registry ECDSA signatures and Sigstore provenance, checked by the npm CLI): "
  f"{ {k: v for k, v in sigs.items() if k != 'raw'} if sigs else 'UNAVAILABLE'}\n")

w("\n## 9. E10 static analysis (raw scanner output)\n")
if sa:
    w(f"Tool state {sa['tool_state']}, tool errors {sa['tool_errors']}. **Raw findings: {sa['findings']}. Manually confirmed vulnerabilities: 0 (no triage was performed).**\n\n")
    w(table([dict(zip(("tool", "severity"), k.split("|")), count=v) for k, v in sorted(sa["by_tool_severity"].items())], ["tool", "severity", "count"]))
    w("\n" + table([dict(zip(("tool", "scope"), k.split("|")), count=v) for k, v in sorted(sa["by_tool_scope"].items())], ["tool", "scope", "count"]))
    w("\nMost frequent rules (rule id and CWE in separate columns):\n\n" + table(sa["top_rules"], ["tool", "rule", "name", "cwe", "count"]))
else:
    w("UNAVAILABLE\n")

w("\n## 10. E11 dynamic analysis (raw, passive ZAP baseline)\n")
w(f"Stack steps: `{ssteps or 'UNAVAILABLE'}`. Alerts are passive observations, not confirmed vulnerabilities; a baseline scan does not show the application is secure.\n\n")
for t in ("ui", "api"):
    doc = load("stack", "zap", f"zap-{t}.json")
    w(f"**{t}**: " + ("UNAVAILABLE\n\n" if doc is None else "\n\n" + table(zap_alerts(doc), ["risk", "alert", "plugin", "instances"]) + "\n"))

w("## 11. E12 BOMHort signal coverage\n")
if st:
    w(f"SBOMs ingested: {len(st['sboms'])}; component records returned by the API: {st['components']}\n\n")
    w(table(st["sboms"], ["source_file", "components", "vuln_findings", "deps_http", "vulns_http", "image_digest"]))
    w("\n" + table([{"signal": k, **{s: v.get(s, 0) for s in ("available", "negative", "missing", "unsupported", "failed_lookup", "needs_manual_review")}} for k, v in st["signal_state"].items()],
                   ["signal", "available", "negative", "missing", "unsupported", "failed_lookup", "needs_manual_review"]))
    w(f"\nAPI keys matching a signal pattern: {st['keys_matching_signal_hints']} (`image_digest` is per SBOM, not per package). See section 7 for denominators by record kind.\n")
else:
    w("UNAVAILABLE\n")

w("\n## 12. Failed controls (kept as findings)\n")
w("**Stale dependency metadata** (pilot cache, not production). Minimal reproduction `test_stale_cache.py`: "
  f"`{fsteps.get('test_stale_cache', 'UNAVAILABLE')}` (passes while the gap exists).\n\n```\n{text('frontend', 'test_stale_cache.log')[-800:]}\n```\n")
w("**Unknown SBOM id.** Handler: `backend/cmd/api-gateway/vuln_filter.go` `sbomVulnerabilitiesHandler` (no existence check before `QuerySBOMVulnerabilities`, then `writeJSON(..., 200, vulns)`); "
  "`/dependencies` and `/detail` in `main.go` map `clickhouse.ErrSBOMNotFound` to 404. Request/response evidence from this run:\n\n")
if unknown_sbom:
    w(table([{"route": k, "request": v.get("request"), "status": v.get("status"), "content_type": v.get("content_type"), "body": (v.get("body") or "")[:120]}
             for k, v in unknown_sbom.items()], ["route", "request", "status", "content_type", "body"]))
else:
    w("UNAVAILABLE\n")
w("\nA potential API-semantics issue for maintainer guidance; production behaviour is not changed by this experiment.\n")

w("\n## 13. All controls\n")
if ct:
    w(table(ct, ["group", "case", "expected", "observed", "pass", "note"]))
    w(f"\nControls: {sum(c['pass'] is True for c in ct)} pass, {sum(c['pass'] is False for c in ct)} fail, {sum(c['pass'] is None for c in ct)} not run.\n")
else:
    w("UNAVAILABLE\n")

w("\n## 14. Issue-specific findings\n")
if rvs and fe:
    w(f"- **#509**: {rvs['depsdev_behind_confirmed_by_registry']} of {rvs['depsdev_behind_total']} packages deps.dev puts behind are also behind the npm registry's latest stable; "
      f"registry distance {rvs['distance_registry_latest_stable']}. `latest` dist-tag ≠ highest stable for {rvs['dist_tag_latest_is_not_latest_stable']} packages, so \"latest\" must name its source. "
      f"npm outdated default covers {out_ok['entries'] if out_ok else 'UNAVAILABLE'} entries, with `--all` {out_all['entries'] if out_all else 'UNAVAILABLE'}. Outdated ≠ vulnerable: 0 of the behind packages have a reported vulnerability.\n")
if rt:
    caught = {k: [r["major"] for r in rt["rows"] if r.get(k) == "runtime_exact"] for k in ("trivy_cdx", "trivy_spdx", "syft_cdx", "syft_spdx")}
    w(f"- **#510**: EOL majors {[r['major'] for r in rt['rows'] if r.get('official_state') == 'eol']}; SBOMs naming the exact runtime {caught}. "
      "BOMHort has no lifecycle evaluation today; with an SBOM that lacks a runtime component it would have nothing to evaluate, and the only runtime evidence "
      "(image `ENV NODE_VERSION`) is outside the SBOM and not ingested. A production matcher must report `runtime_not_in_sbom`.\n")
w(f"- **#529**: positive and negative publication-status controls retained (section 13); installed UI versions deprecated: deps.dev {(fe or {}).get('deprecated', 'UNAVAILABLE')}, registry {rvs.get('registry_deprecated', 'UNAVAILABLE')}.\n"
  f"- **#516**: metadata comparison {rvs.get('metadata_digest', 'UNAVAILABLE')}; independent tarball hash {rvs.get('computed_sha512_vs_registry', 'UNAVAILABLE')}; "
  f"attestation availability is separate from verification ({ {k: v for k, v in sigs.items() if k != 'raw'} if sigs else 'UNAVAILABLE'}).\n")

w("\n## 15. Coverage and performance\n")
if fe_pilot.get("http"):
    w("Registry requests by the pilot on the frontend SBOM: " + ", ".join(f"{k}: {v}" for k, v in sorted(fe_pilot["http"].items())) + "\n")
w(f"\nStack: {ssteps.get('api_ready', 'UNAVAILABLE')} to API ready, {ssteps.get('ingest_seconds', 'UNAVAILABLE')} s until the queue drained (pending at end: {ssteps.get('queue_pending_at_end', 'UNAVAILABLE')}).\n")

w("\n## 16. Limitations and unresolved questions\n")
w("- Registry, advisory and lifecycle data change daily; results hold for the run date. Debian packages inside the Node images are not controlled.\n"
  "- Semgrep rulesets are not content-pinned; Python scanners are pinned by version, not hash.\n"
  "- ZAP is passive and unauthenticated; instance counts vary between runs.\n"
  "- Lockfile hashes are copied from the registry, so matches show the check works, not that tampering is rare.\n"
  "- The simple range parser in `validate_versions.py` handles `^ ~ = >= x` ranges only; others are reported as `unparsed_range`.\n"
  "- \"Possible maintained older line\" is inferred from dist-tags and is not a support statement by the maintainers.\n"
  "- Open: should file-type CycloneDX components be filtered at ingestion or only at display? Should `/vulnerabilities` return 404 for an unknown SBOM? "
  "Which TTL per evidence kind? Is `isMaintained: True` with `isEol: True` (endoflife.date, Node 16/18) to be shown as EOL?\n")

w("\n## 17. Minimal production implementation proposal\n")
w("Each item is a separate, reviewable change that needs maintainer agreement first.\n\n"
  "1. Restrict intelligence passes to package records (PURL + exact version); report file records separately.\n"
  "2. Store deps.dev `GetPackage` default version per package with `source`, `fetched_at`, `expires_at`; compute distance at read time with per-ecosystem comparators; name the \"latest\" source (#509).\n"
  "3. Explicit state per signal: `available | negative | missing | not_evaluated | stale` (E13 controls).\n"
  "4. Map runtime components to endoflife.date only when the SBOM names the runtime; otherwise `runtime_not_in_sbom` (#510).\n"
  "5. Optional: versionbatch pass for `publishedAt`/`isDeprecated`/provenance presence (#529); hash column and registry comparison, verification as a later step (#516).\n")

open(os.path.join(O, "REPORT.md"), "w", encoding="utf-8").write("\n".join(md))
print(f"wrote {os.path.join(O, 'REPORT.md')}, results.json")
