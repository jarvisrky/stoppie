#!/usr/bin/env python3
"""Refresh atlas/atlas.json from MITRE's official ATLAS data, then check that our mapping still holds.

Run:  pip install pyyaml
      python3 atlas_update.py                 # newest release from github.com/mitre-atlas/atlas-data
      python3 atlas_update.py --file X.yaml   # a release you already downloaded
      python3 atlas_update.py --check         # only say whether a newer release exists

Nothing is replaced if the new data looks incomplete, or if a technique we map to was renamed,
moved or removed.
"""
import argparse
import hashlib
import json
import os
import sys
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
DB, RULES = HERE / "atlas" / "atlas.json", HERE / "atlas" / "behavior-map.json"
BASE = "https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/"
SITE = "https://atlas.mitre.org/"


def get(path: str) -> bytes:
    with urllib.request.urlopen(BASE + path, timeout=60) as r:
        return r.read(50_000_000)


def build(raw: bytes) -> dict:
    import yaml
    d = yaml.safe_load(raw)
    if not str(d.get("format-version", "")).startswith("6."):
        sys.exit(f"unknown ATLAS format {d.get('format-version')!r}; the updater needs a change")
    rel = d["relationships"]
    goals = lambda i: [r["target"] for r in rel.get(i, {}).get("achieves", [])]
    ref = lambda o: (o.get("attack-reference") or {}).get("id")
    short = lambda o: o["description"].split("\n")[0].strip()
    out = {
        "release": d["collection"]["version"], "released": str(d["collection"]["modified-date"]),
        "source": "https://github.com/mitre-atlas/atlas-data", "sha256": hashlib.sha256(raw).hexdigest(),
        "notice": "MITRE ATLAS, Copyright 2021-2026 MITRE, Apache License 2.0. Shortened: first paragraph of each entry only.",
        "tactics": {i: {"name": t["name"], "attack": ref(t), "about": short(t), "url": f"{SITE}tactics/{i}"}
                    for i, t in d["tactics"].items()},
        "techniques": {},
    }
    for i, t in d["techniques"].items():
        parent = i.rsplit(".", 1)[0] if i.count(".") == 2 else None
        out["techniques"][i] = {
            "name": t["name"], "parent": parent, "tactics": goals(i) or goals(parent), "attack": ref(t),
            "maturity": t.get("maturity"), "modified": str(t["modified-date"]), "about": short(t),
            "url": f"{SITE}techniques/{i}"}
    if len(out["tactics"]) < 10 or len(out["techniques"]) < 100 or not all(t["tactics"] for t in out["techniques"].values()):
        sys.exit("the new data looks incomplete; keeping the current database")
    return out


def check_rules(db: dict) -> list[str]:
    """Problems that make a mapped technique unsafe to report."""
    bad = []
    for key, r in json.loads(RULES.read_text())["behaviors"].items():
        t = db["techniques"].get(r["atlas"]) if r["atlas"] else None
        if r["atlas"] and not t:
            bad.append(f"{key}: {r['atlas']} is no longer in ATLAS")
        elif t and t["name"] != r["atlas_name"]:
            bad.append(f"{key}: {r['atlas']} is now called {t['name']!r}, mapped as {r['atlas_name']!r}")
        elif t and r["tactic"] not in t["tactics"]:
            bad.append(f"{key}: {r['atlas']} moved to {t['tactics']}")
    return bad


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--file", type=Path)
    p.add_argument("--check", action="store_true")
    a = p.parse_args()
    old = json.loads(DB.read_text()) if DB.exists() else None
    if a.file:
        raw = a.file.read_bytes()
    else:
        import yaml
        newest = yaml.safe_load(get("manifest.yaml"))[0]
        if old and old["release"] == str(newest["release"]):
            print(f"already on the newest release, {old['release']}")
            return
        print(f"newest release: {newest['release']} ({newest['release-date']}); installed: {old and old['release']}")
        if a.check:
            return
        raw = get(newest["versions"][0]["path"])
    new = build(raw)
    problems = check_rules(new)
    if problems:
        print("\n".join("REVIEW THE MAPPING  " + b for b in problems))
        sys.exit(f"kept release {old and old['release']}. Correct atlas/behavior-map.json, then run this again.")
    tmp = DB.with_suffix(".tmp")
    tmp.write_text(json.dumps(new, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp, DB)
    print(f"ATLAS {new['release']}: {len(new['tactics'])} tactics, {len(new['techniques'])} techniques and sub-techniques")
    if old:
        o, n = old["techniques"], new["techniques"]
        for i in sorted(n.keys() - o.keys()):
            print(f"  new      {i}  {n[i]['name']}")
        for i in sorted(o.keys() - n.keys()):
            print(f"  removed  {i}  {o[i]['name']}")
        for i in sorted(n.keys() & o.keys()):
            if (n[i]["name"], n[i]["tactics"]) != (o[i]["name"], o[i]["tactics"]):
                print(f"  changed  {i}  {o[i]['name']} -> {n[i]['name']}")
    print("mapping checked: every mapped technique still matches")


if __name__ == "__main__":
    main()
