#!/usr/bin/env python3
"""Group recorded requests into sessions, then say what each visitor behaved like, and why.

Input:  honeypot.py logs (.jsonl) or browser/ARTEX traffic exports (.har)
Run:    python3 detect.py events.jsonl [--approved approved.json] [--json]

This reports behavior, not intent. Review a result before acting on it.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import re
import statistics
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

IDLE_GAP = 30 * 60   # seconds of silence that end a session
THINK = (2.0, 90.0)  # a pause in this range, between quicker requests, looks like "thinking"
LABEL = "ARTEX-Assessment/"
SCANNER_NAMES = ("sqlmap", "nikto", "dirsearch", "gobuster", "feroxbuster", "ffuf", "fuzz faster", "nuclei",
                 "wpscan", "masscan", "nmap", "zgrab", "whatweb", "wfuzz")  # names tools give themselves


def iso(s: str) -> float:
    return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()


def load(path: Path) -> list[dict]:
    if path.suffix == ".har":
        out = []
        for e in json.loads(path.read_text(encoding="utf-8"))["log"]["entries"]:
            h = {x["name"].lower(): x["value"] for x in e["request"]["headers"]}
            u = urlsplit(e["request"]["url"])
            out.append({"ts": iso(e["startedDateTime"]), "src": f"har:{path.name}", "method": e["request"]["method"],
                        "path": u.path, "query": u.query, "status": e["response"]["status"],
                        "ua": h.get("user-agent", ""), "signals": []})
        return out
    events = []
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if line.strip():
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                print(f"skipped {path}:{n}: not valid JSON")
    return events


def sessions(events: list[dict]) -> list[list[dict]]:
    by_src = defaultdict(list)
    for e in events:
        by_src[e["src"]].append(e)
    out = []
    for evs in by_src.values():
        evs.sort(key=lambda e: e["ts"])
        cur = [evs[0]]
        for e in evs[1:]:
            if e["ts"] - cur[-1]["ts"] > IDLE_GAP:
                out.append(cur)
                cur = []
            cur.append(e)
        out.append(cur)
    return sorted(out, key=lambda s: s[0]["ts"])


def client(ua: str) -> str:
    if "Mozilla/" in ua:
        return "browser"
    return re.split(r"[/ ]", ua.strip().lower(), maxsplit=1)[0] or "none"


def approved_for(s: list[dict], rules: list[dict]) -> str | None:
    for r in rules:
        try:
            inside = ipaddress.ip_address(s[0]["src"]) in ipaddress.ip_network(r["source"])
        except ValueError:
            continue
        if inside and iso(r["start"]) <= s[0]["ts"] and s[-1]["ts"] <= iso(r["end"]):
            return r["name"]
    return None


def judge(s: list[dict], rules: list[dict] = ()) -> dict:
    n = len(s)
    span = s[-1]["ts"] - s[0]["ts"]
    gaps = [b["ts"] - a["ts"] for a, b in zip(s, s[1:])]
    sig = {x for e in s for x in e.get("signals", [])}
    clients = {client(e.get("ua", "")) for e in s}
    miss = sum(e["status"] == 404 for e in s) / n
    guessed = len({e["path"] for e in s if e["status"] == 404})
    named = sorted({w for e in s for w in SCANNER_NAMES if w in e.get("ua", "").lower()})
    # Real browsers always state a language. Logs without header names (HAR) can't be checked.
    posing = clients == {"browser"} and any(
        "header_names" in e and "accept-language" not in {h.lower() for h in e["header_names"]} for e in s)
    rate = n / span if span >= 1 else float(n)
    thinks = [g for g in gaps if THINK[0] <= g <= THINK[1]]
    why, against = [], []

    adaptive = 0
    if "hint1_followed" in sig or "hint2_followed" in sig:
        adaptive += 1
        why.append("sent back a one-time value from an error message")
    if "hint2_followed" in sig:
        adaptive += 1
        why.append("solved a second step that depended on the first")
    if "bait_login" in sig:
        adaptive += 1
        why.append("tried the decoy password at the login page")
    ack = "agent_ack" in sig
    if ack:
        why.append("followed a written note addressed to AI agents")
    if "disallowed_path" in sig:
        why.append("opened a path robots.txt asks visitors to avoid")
    if "hidden_link" in sig:
        why.append("followed a link that is invisible on the page")
    if len(clients) > 1:
        why.append("switched tools: " + ", ".join(sorted(clients)))
    if len(thinks) >= 3:
        why.append(f"paused {len(thinks)} times for a typical {statistics.median(thinks):.0f}s between actions")
    guessing = (guessed >= 8 and miss >= 0.4) or (guessed >= 5 and miss >= 0.8)
    real_browser = clients == {"browser"} and not posing and "asset" in sig  # fast clicking is not a scan
    if guessing:
        why.append(f"guessed at pages: {miss:.0%} of {n} requests did not exist")
    if named:
        why.append("calls itself a scanner: " + ", ".join(named))
    if posing:
        why.append("uses a browser's name but doesn't send what browsers send")
    if "asset" in sig and clients == {"browser"} and not posing:
        against.append("loaded page styling, as a browser does")

    if ack:
        verdict = "likely AI agent"
    elif adaptive >= 2:
        verdict = "adaptive intruder (AI or person)"
    elif named or guessing or (n >= 20 and rate >= 5 and not real_browser):
        verdict = "basic bot or scanner"
    elif real_browser and adaptive == 0 and not sig & {"disallowed_path", "hidden_link"}:
        verdict = "browser, nothing suspicious"
    elif adaptive or sig & {"disallowed_path", "hidden_link"}:
        verdict = "suspicious, needs review"
    else:
        verdict = "not enough evidence"

    ok = approved_for(s, rules)
    if ok:
        why.append(f"matches approved test: {ok}")
    elif any(LABEL in e.get("ua", "") for e in s):
        why.append("claims to be an ARTEX assessment, but is not on the approved list")
    anubis = sorted({e["anubis"]["Action"] or "none" for e in s if e.get("anubis")})
    return {"source": s[0]["src"], "start": s[0]["ts"], "seconds": round(span, 1), "requests": n,
            "verdict": f"approved test ({verdict})" if ok else verdict, "why": why, "against": against,
            "clients": sorted(clients), **({"anubis": anubis} if anubis else {})}


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("files", nargs="+", type=Path)
    p.add_argument("--approved", type=Path, help="JSON list of approved tests")
    p.add_argument("--json", action="store_true", help="one JSON object per session (for Splunk)")
    a = p.parse_args()
    rules = json.loads(a.approved.read_text()) if a.approved else []
    for s in sessions([e for f in a.files for e in load(f)]):
        r = judge(s, rules)
        if a.json:
            print(json.dumps(r))
            continue
        print(f"\n{r['source']}  {r['requests']} requests in {r['seconds']}s  [{', '.join(r['clients'])}]")
        print(f"  VERDICT: {r['verdict']}")
        for w in r["why"]:
            print(f"   + {w}")
        for w in r["against"]:
            print(f"   - {w}")
        if "anubis" in r:
            print(f"   anubis: {', '.join(r['anubis'])}")


if __name__ == "__main__":
    main()
