#!/usr/bin/env python3
"""Look the pinned dependencies up in the public OSV vulnerability database (api.osv.dev).

Only package NAMES and VERSIONS from requirements.lock are sent. Nothing else leaves the machine.

  python tools/check_advisories.py               check requirements.lock          (exit 0 = nothing known, 1 = advisories found, 2 = lookup failed)
  python tools/check_advisories.py --self-test   prove the lookup works by checking a package version that is known to be vulnerable

Run it now and then (monthly is plenty), and before any deployment. A clean answer is only as fresh as the database.
"""
import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request

URL = "https://api.osv.dev/v1/querybatch"
LOCK = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "requirements.lock")


def pins(path):
    out = []
    for line in open(path, encoding="utf-8"):
        m = re.match(r"^([A-Za-z0-9_.-]+)==([^\s;\\#]+)", line.strip())
        if m:
            out.append((m.group(1), m.group(2)))
    return out


def lookup(packages):
    body = json.dumps({"queries": [{"package": {"name": n, "ecosystem": "PyPI"}, "version": v} for n, v in packages]}).encode()
    req = urllib.request.Request(URL, data=body, headers={"Content-Type": "application/json", "User-Agent": "advisory-check"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        results = json.load(resp)["results"]
    if len(results) != len(packages):
        raise RuntimeError("the answer did not match the question (wrong number of results)")
    return {pkg: [v["id"] for v in (res.get("vulns") or [])] for pkg, res in zip(packages, results)}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--lock", default=LOCK)
    ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args()
    packages = [("pyyaml", "5.3")] if a.self_test else pins(a.lock)
    if not packages:
        print("No pinned packages found.")
        return 2
    try:
        found = lookup(packages)
    except (urllib.error.URLError, OSError, ValueError, KeyError, RuntimeError) as e:
        print(f"The lookup failed ({e.__class__.__name__}); nothing can be said about the dependencies.")
        return 2
    bad = {pkg: ids for pkg, ids in found.items() if ids}
    for (name, version), ids in bad.items():
        print(f"{name}=={version}: " + ", ".join(ids) + "   (details: https://osv.dev/vulnerability/" + ids[0] + ")")
    if a.self_test:
        print("self-test " + ("passed: the known-vulnerable version was reported" if bad else "FAILED: nothing was reported for a vulnerable version"))
        return 0 if bad else 2
    print(f"{len(packages)} pinned packages checked, {len(bad)} with known advisories.")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
