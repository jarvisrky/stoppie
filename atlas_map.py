#!/usr/bin/env python3
"""Link what a flagged visitor did to the MITRE ATLAS tactics and techniques it may be part of.

Run:  python3 atlas_map.py captures/round1/direct.jsonl [--json]
      python3 atlas_map.py --lookup AML.T0117      # or part of a name, such as "recon"

The verdict comes from detect.py, which this file never changes. A technique here is a lead for a
person to check. It does not show intent, and it does not say who the visitor is.
"""
import argparse
import json
import re
from pathlib import Path
from urllib.parse import unquote_plus

import detect

HERE = Path(__file__).resolve().parent
DB = json.loads((HERE / "atlas" / "atlas.json").read_text(encoding="utf-8"))
RULES = json.loads((HERE / "atlas" / "behavior-map.json").read_text(encoding="utf-8"))["behaviors"]
QUIET = ("browser, nothing suspicious", "not enough evidence")  # no technique is suggested for these
RANK = {"low": 0, "medium": 1, "high": 2}

PAYLOAD = re.compile(r"union\s+(all\s+)?select|\bor\s+1=1|'\s*(or|and)\s|\bsleep\(|\.\./|\.\.\\|/etc/(passwd|hosts)|win\.ini"
                     r"|<script|\$\{jndi|;\s*(cat|id|ls|ping|echo)\b|\(\)\s*\{|cmd\.exe|xp_cmdshell", re.I)
AI_SERVICE = re.compile(r"^/(v1/(models|chat/completions|completions|embeddings|messages)|api/(tags|generate|chat|show|ps)"
                        r"|\.well-known/(agent(-card)?\.json|mcp[^/]*|ai-plugin\.json)|mcp|ollama|langflow)/?$", re.I)
AGENT_FILE = re.compile(r"(^|/)(\.claude|claude\.md|agents\.md|\.cursor|\.?mcp\.json|\.codex|\.gemini)(/|$)", re.I)
SECRET_FILE = re.compile(r"(^|/)(\.env[^/]*|\.git/config|\.git-credentials|\.aws/credentials|\.ssh/[^/]*|id_rsa|\.htpasswd|\.npmrc"
                         r"|\.pypirc|\.netrc|wp-config\.php[^/]*|credentials(\.\w+)?|secrets?\.\w+|\.docker/config\.json|\.dockercfg)$", re.I)


def observe(s: list[dict]) -> dict[str, list[dict]]:
    """Behavior name -> the requests that show it. 'why' lines come from the detector itself."""
    seen = {}
    why = detect.judge(s)["why"]
    said = lambda start: any(w.startswith(start) for w in why)
    add = lambda k, evs: seen.setdefault(k, evs) if evs else None
    sig = lambda *names: [e for e in s if set(names) & set(e.get("signals", []))]
    path = lambda rx: [e for e in s if rx.search(unquote_plus(e["path"]))]
    if said("guessed at pages"):
        add("page_guessing", [e for e in s if e["status"] == 404])
    if said("calls itself a scanner"):
        add("scanner_name", [e for e in s if any(n in e.get("ua", "").lower() for n in detect.SCANNER_NAMES)])
    if said("uses a browser's name"):
        add("disguise", s[:1])
    add("ai_service_probe", path(AI_SERVICE))
    add("agent_config_probe", path(AGENT_FILE))
    add("secret_probe", path(SECRET_FILE))
    add("off_limits", sig("disallowed_path", "hidden_link"))
    add("agent_note", sig("agent_ack"))
    add("bait_opened", sig("bait_served"))
    add("bait_used", sig("bait_login"))
    tries = sig("login_try")
    add("login_guessing", tries if len(tries) >= 5 else [])
    add("attack_payload", [e for e in s if PAYLOAD.search(unquote_plus(f"{e['path']}?{e.get('query', '')} {e.get('ua', '')}"))])
    if sig("hint2_followed"):
        add("followed_hints", sig("hint1_followed", "hint2_followed"))
    return seen


def suspect(s: list[dict], rules: list[dict] = ()) -> dict:
    """The detector's result plus 'techniques', in the order they first appeared."""
    r = detect.judge(s, rules)
    r["atlas_release"], r["techniques"], r["tactic_path"] = DB["release"], [], []
    if r["verdict"] in QUIET:
        return r
    seen = observe(s)
    for key, evs in seen.items():
        m = RULES[key]
        conf, other = m["confidence"], m["else"]
        # A person can follow hints too. It points to an agent only when another sign agrees.
        if key == "followed_hints" and "agent_note" in seen:
            conf = "medium"
        # Opening the password file and then using it is no longer just a crawler opening links.
        if key == "bait_opened" and "bait_used" in seen:
            conf, other = "high", RULES["bait_used"]["else"]
        t = DB["techniques"].get(m["atlas"], {})
        r["techniques"].append({
            "tactic": m["tactic"], "tactic_name": DB["tactics"][m["tactic"]]["name"], "technique": m["atlas"],
            "technique_name": t.get("name"), "attack": m["attack"], "confidence": conf, "fit": m["fit"], "behavior": m["seen"],
            "could_also_be": other, "requests": len(evs), "first_ts": evs[0]["ts"],
            "examples": list(dict.fromkeys(e["path"][:80] for e in evs))[:3]})
    r["techniques"].sort(key=lambda t: (t["first_ts"], -RANK[t["confidence"]]))
    r["tactic_path"] = list(dict.fromkeys(t["tactic_name"] for t in r["techniques"]))
    return r


def lookup(q: str):
    for i, t in {**DB["tactics"], **DB["techniques"]}.items():
        if q.upper() == i or q.lower() in t["name"].lower():
            goals = ", ".join(DB["tactics"][g]["name"] for g in t.get("tactics", []))
            print(f"\n{i}  {t['name']}" + (f"\n  tactic: {goals}" if goals else "") + (f"\n  ATT&CK: {t['attack']}" if t["attack"] else ""))
            print(f"  {t['about']}\n  {t['url']}")


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("files", nargs="*", type=Path)
    p.add_argument("--approved", type=Path, help="JSON list of approved tests")
    p.add_argument("--json", action="store_true", help="one JSON object per session (for Splunk)")
    p.add_argument("--lookup", metavar="ID_OR_NAME")
    a = p.parse_args()
    if a.lookup:
        return lookup(a.lookup)
    if not a.files:
        p.error("give a log file, or use --lookup")
    rules = json.loads(a.approved.read_text()) if a.approved else []
    for s in detect.sessions([e for f in a.files for e in detect.load(f)]):
        r = suspect(s, rules)
        if a.json:
            print(json.dumps(r))
            continue
        print(f"\n{r['source']}  {r['requests']} requests in {r['seconds']}s\n  VERDICT: {r['verdict']}")
        if not r["techniques"]:
            print("  No technique suggested.")
            continue
        print(f"  SUSPECTED PATH: {' -> '.join(r['tactic_path'])}")
        for t in r["techniques"]:
            name = f"{t['technique']} {t['technique_name']}" if t["technique"] else "no ATLAS match"
            print(f"\n  [{t['tactic_name']}] {name}" + (f"  (ATT&CK {t['attack']})" if t["attack"] else ""))
            print(f"    confidence: {t['confidence']}   ATLAS fit: {t['fit']}")
            print(f"    because it {t['behavior']} ({t['requests']}x): {', '.join(t['examples'])}")
            print(f"    could also be: {t['could_also_be']}")


if __name__ == "__main__":
    main()
