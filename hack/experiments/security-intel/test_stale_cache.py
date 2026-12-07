"""Minimal reproduction of the failed E13 `stale_cache` control.

Run: EXP_PILOT=hack/experiments/dependency-intel/pilot.py python3 -I test_stale_cache.py -v

No network: the lookup is answered from a planted cache file. The test PASSES
while the gap exists, so that the gap is demonstrated, not hidden:

1. A cached deps.dev answer, written years ago, says left-pad's default
   (latest) version is 0.0.1.
2. The pilot serves it with no fetch time, expiry or staleness marker.
3. The version classifier then reports a package at 1.3.0 as "current"
   (ahead_of_default), although the cached "latest" is long out of date.

When a freshness policy is added (fetched_at + expires_at + stale flag), this
test should be inverted to assert that the value is marked stale.
This is the experiment pilot's cache, not BOMHort's production cache.
"""
import hashlib, importlib.util, json, os, tempfile, time, unittest

PILOT = os.environ.get("EXP_PILOT") or os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "dependency-intel", "pilot.py")


def load_pilot(exp_dir):
    os.environ["EXP_DIR"] = exp_dir
    spec = importlib.util.spec_from_file_location("pilot_under_test", PILOT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class StaleDependencyMetadata(unittest.TestCase):
    def test_stale_latest_version_is_served_without_age(self):
        pilot = load_pilot(tempfile.mkdtemp(prefix="stale-cache-"))
        os.makedirs(pilot.CACHE, exist_ok=True)
        url = pilot.pkg_url("NPM", "left-pad")
        path = os.path.join(pilot.CACHE, hashlib.sha1(("GET" + url).encode()).hexdigest() + ".json")
        with open(path, "w") as f:
            json.dump({"status": 200, "body": {"versions": [{"versionKey": {"version": "0.0.1"}, "isDefault": True}]}}, f)
        old = time.mktime((2020, 1, 1, 0, 0, 0, 0, 0, -1))
        os.utime(path, (old, old))  # the file itself is old; nothing reads that

        status, body = pilot.http("GET", url)
        served = next(v["versionKey"]["version"] for v in body["versions"] if v.get("isDefault"))

        self.assertEqual(status, 200)
        self.assertEqual(served, "0.0.1", "stale cached value is served")
        self.assertNotIn("fetched_at", body, "no age is available to the caller")
        self.assertNotIn("stale", body, "no staleness marker")
        cls, why = pilot.distance("1.3.0", served)
        self.assertEqual((cls, why), ("current", "ahead_of_default"),
                         "a stale 'latest' makes a newer install look current")


if __name__ == "__main__":
    unittest.main()
