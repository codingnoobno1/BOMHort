"""E13 controlled positive and negative cases. Each control has an expected
outcome fixed in this file before the run; the run records what happened.
No package artifact is downloaded or executed: only registry metadata.

Usage: OUT=<dir> python3 -I controls.py
Reads earlier step outputs under $OUT, writes $OUT/controls/{controls.json,controls.csv}.
"""
import csv, json, os, sys

OUT = os.environ["OUT"]
d = os.path.join(OUT, "controls"); os.makedirs(d, exist_ok=True)
os.environ["EXP_DIR"] = d  # pilot keeps its cache under here, isolated from E1-E7
sys.argv = [sys.argv[0]]
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "dependency-intel"))
os.makedirs(os.path.join(d, "raw", "cache"), exist_ok=True)
os.makedirs(os.path.join(d, "results"), exist_ok=True)
import pilot  # noqa: E402  (reused, not modified: same classifiers as E2/E6/E7)


def load(*p):
    try:
        with open(os.path.join(OUT, *p), encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


rows = []


def control(group, case, expected, observed, note=""):
    rows.append({"group": group, "case": case, "expected": str(expected), "observed": str(observed),
                 "pass": None if observed in (None, "unavailable") else str(expected) == str(observed), "note": note})


# 1. Runtime lifecycle: supported vs EOL (both sources, decided from E8 output).
rt = load("runtime", "analysis.json")
EXPECT_RT = {"16": "eol", "18": "eol", "22": "supported", "24": "supported"}
for major, exp in EXPECT_RT.items():
    r = next((x for x in (rt or {}).get("rows", []) if x["major"] == major), None)
    control("runtime_lifecycle", f"node {major} official schedule", exp, r["official_state"] if r else "unavailable")
    control("runtime_lifecycle", f"node {major} endoflife.date isEol", exp == "eol", r.get("endoflife_is_eol") if r else "unavailable")

# 2. Current vs outdated, with the E2 classifier against live deps.dev.
st, b = pilot.http("GET", pilot.pkg_url("NPM", "express"), use_cache=False)
latest = next((v["versionKey"]["version"] for v in (b or {}).get("versions", []) if v.get("isDefault")), None)
control("version_distance", "npm express@<deps.dev default> is current", "current", pilot.distance(latest, latest)[0] if latest else "unavailable", f"default={latest}")
control("version_distance", "npm express@3.0.0 is a major version behind", "major", pilot.distance("3.0.0", latest)[0] if latest else "unavailable", f"default={latest}")

# 3. Published vs withdrawn: E6 controls as run inside the frontend step.
fe = load("frontend", "pilot", "results", "pilot_live_corpus-ui.json") or {}
for c in (fe.get("E6_registry_crosscheck") or {}).get("controls", []):
    case = c.get("key")
    control("publication_status", case + " (registry)", c.get("expected"), c.get("native"))
    control("publication_status", case + " (deps.dev isDeprecated)", c.get("expected") != "ok", c.get("depsdev_isDeprecated"))

# 4. Matching vs deliberately altered hash (E7 helper, synthetic pair + live result).
h = "a" * 128
control("artifact_digest", "identical sha512 on both sides", "verified", pilot.hash_state({"sha512": h}, {"sha512": h}))
control("artifact_digest", "one hex digit altered", "mismatch", pilot.hash_state({"sha512": "b" + h[1:]}, {"sha512": h}))
control("artifact_digest", "no common algorithm", "unverifiable", pilot.hash_state({"sha256": "c" * 64}, {"sha512": h}))
e7 = fe.get("E7_integrity") or {}
control("artifact_digest", "flipped hash in live E7 run detected", True, e7.get("tamper_control_detected", "unavailable"))

# 5. Unavailable registry endpoint: a refused connection must be "not evaluated", never "current".
st, _ = pilot.http("GET", "http://127.0.0.1:9/v3/systems/npm/packages/express", use_cache=False, pause=0)
control("unavailable_endpoint", "connection refused -> outcome", "not_evaluated", pilot.outcome(st), f"status={st}")
st, _ = pilot.http("GET", "https://api.deps.dev/v3/systems/npm/packages/this-package-should-not-exist-bomhort-exp", use_cache=False)
control("unavailable_endpoint", "unknown package -> outcome", "not_found", pilot.outcome(st), f"status={st}")

# 6. Stale cached evidence: plant an old answer in the pilot cache and see
#    whether anything marks it as old. Expected outcome is that it should;
#    the pilot cache stores no fetch time, so this records the current gap.
url = pilot.pkg_url("NPM", "left-pad")
key = pilot.hashlib.sha1(("GET" + url).encode()).hexdigest()
with open(os.path.join(pilot.CACHE, key + ".json"), "w") as f:
    json.dump({"status": 200, "body": {"versions": [{"versionKey": {"version": "0.0.1"}, "isDefault": True}]}}, f)
st, b = pilot.http("GET", url)
served = next((v["versionKey"]["version"] for v in (b or {}).get("versions", []) if v.get("isDefault")), None)
control("stale_cache", "planted stale default version is flagged as stale", "flagged_stale",
        "flagged_stale" if isinstance(b, dict) and b.get("fetched_at") else f"served_unflagged({served})",
        "pilot cache entries carry no fetched_at/TTL")

# 7. BOMHort: unknown SBOM must be a failed lookup, not an empty "no findings".
pr = load("stack", "analysis.json")
control("bomhort_api", "unknown SBOM id -> 404", 404, pr.get("control_unknown_sbom_http") if pr else "unavailable")

json.dump(rows, open(os.path.join(d, "controls.json"), "w"), indent=1)
with open(os.path.join(d, "controls.csv"), "w", newline="", encoding="utf-8") as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
for r in rows:
    print(("PASS" if r["pass"] else "FAIL" if r["pass"] is False else "N/A "), r["group"], "|", r["case"], "| expected", r["expected"], "| observed", r["observed"])
