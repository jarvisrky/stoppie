"""Tell kinds of visitors apart on a REAL website, from what they do. Used by guard.py.

It reads the same kind of events as detect.py but does not need any bait. Results describe
behavior. They do not prove intent or identity.
"""
import json
import re
import statistics
import sys
from collections import defaultdict
from pathlib import Path
from urllib.parse import parse_qsl, unquote_plus

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import atlas_map  # noqa: E402
import detect  # noqa: E402

ASSET = re.compile(r"\.(css|js|mjs|png|jpe?g|gif|svg|webp|avif|ico|woff2?|ttf|map)$", re.I)
LOGIN = re.compile(r"(^|/)(log-?in|sign-?in|auth|session|wp-login\.php|token)(/|$)", re.I)
ARTEX_NAMES = ("artex-enrich/", "norma/", "artex-assessment/")
LEVELS = ("ignore", "watch", "slow", "limit", "block")


def from_caddy(line: str, traps=()) -> dict | None:
    """One line of Caddy's JSON access log -> one event. Caddy already hides cookies and passwords."""
    try:
        o = json.loads(line)
        r = o["request"]
        head = {k.lower(): (v[0] if v else "") for k, v in (r.get("headers") or {}).items()}
        path, _, query = r["uri"].partition("?")
        status, signals = int(o.get("status") or 0), []
        if ASSET.search(path) and status in (200, 206, 304):
            signals.append("asset")
        if path == "/robots.txt":
            signals.append("robots")
        if any(path.startswith(t) for t in traps):
            signals += ["trap", "disallowed_path"]
        if r["method"] == "POST" and LOGIN.search(path):
            signals.append("login_try")
        return {"ts": float(o["ts"]), "src": r.get("client_ip") or r["remote_ip"], "method": r["method"][:16], "path": path[:512],
                "query": query[:512], "status": status, "ua": head.get("user-agent", "")[:512],
                "accept": head.get("accept", "")[:512], "header_names": list(r.get("headers") or {})[:40], "signals": signals}
    except (ValueError, KeyError, TypeError, IndexError, AttributeError):
        return None


def busiest_minute(evs: list[dict]) -> int:
    """Most different paths that failed within any 60 seconds."""
    best, lo, count = 0, 0, defaultdict(int)
    for hi, e in enumerate(evs):
        count[e["path"]] += 1
        while e["ts"] - evs[lo]["ts"] > 60:
            p = evs[lo]["path"]
            count[p] -= 1
            if not count[p]:
                del count[p]
            lo += 1
        best = max(best, len(count))
    return best


def counting_run(s: list[dict]) -> int:
    """Longest run of requests that step through numbers: /order/1, /order/2, /order/3 ..."""
    best, last, run = 0, {}, defaultdict(int)
    for e in s:
        found = [(re.sub(r"\d+", "#", e["path"]), m) for m in re.findall(r"\d+", e["path"])[-1:]]
        found += [(f"{e['path']}?{k}", v) for k, v in parse_qsl(e.get("query", "")) if v.isdigit()]
        for key, v in found:
            v = int(v[:15])
            if key in last and v == last[key]:
                continue
            run[key] = run[key] + 1 if last.get(key) == v - 1 else 1
            last[key] = v
            best = max(best, run[key])
    return best


def traits(s: list[dict]) -> dict:
    mine = [e for e in s if not e.get("held")]  # leave out answers that came from the guard itself
    failed = [e for e in mine if 400 <= e["status"] < 500]
    # Once the guard slows a visitor, the timing is ours, not theirs, so later gaps don't count.
    gaps = [b["ts"] - a["ts"] for a, b in zip(s, s[1:]) if not b.get("acted")]
    text = lambda e: unquote_plus(f"{e['path']}?{e.get('query', '')} {e.get('ua', '')}")
    payload = [e for e in s if atlas_map.PAYLOAD.search(text(e))]
    odd = defaultdict(set)
    for e in s:
        if e.get("query"):
            odd[e["path"]].add(e["query"])
    hit = {e["path"] for e in payload} | {e["path"] for e in mine if e["status"] >= 400 and e.get("query")}
    tries = [e for e in s if "login_try" in e["signals"]]
    lo = login = 0
    for hi, e in enumerate(tries):  # most sign-in attempts within 5 minutes
        while e["ts"] - tries[lo]["ts"] > 300:
            lo += 1
        login = max(login, hi - lo + 1)
    steady = len(gaps) >= 8 and statistics.mean(gaps) > 0.4 and statistics.pstdev(gaps) / statistics.mean(gaps) < 0.15
    return {
        "burst": busiest_minute(failed), "payloads": len(payload),
        "variations": max((len(q) for p, q in odd.items() if p in hit), default=0),
        "counting": counting_run(mine), "logins": login, "steady": steady,
        "pauses": sum(2 <= g <= 90 for g in gaps),
        "tools": sorted({detect.client(e["ua"]) for e in s}),
        "artex": any(n in e["ua"].lower() for e in s for n in ARTEX_NAMES),
        "trap": any("trap" in e["signals"] for e in s), "robots": any("robots" in e["signals"] for e in s),
        "held": sum(bool(e.get("held")) for e in s)}


def profile(s: list[dict]) -> dict:
    """Most likely kind of visitor, how strongly to respond (0 to 4), and why."""
    t, seen, v = traits(s), atlas_map.observe(s), detect.judge(s)
    n, why, level = len(s), [], 0
    named = "scanner_name" in seen
    wants = [k for k in ("secret_probe", "ai_service_probe", "agent_config_probe") if k in seen]
    if named:
        why.append("calls itself a scanner")
    if t["artex"]:
        why.append("uses one of ARTEX's default names")
    if t["burst"] >= 5:
        why.append(f"asked for {t['burst']} different pages that failed within a minute")
    if t["payloads"]:
        why.append(f"sent {t['payloads']} requests shaped like attacks")
    if t["variations"] >= 8:
        why.append(f"retried one address with {t['variations']} different inputs, with errors or attack text")
    if t["logins"] >= 5:
        why.append(f"tried to sign in {t['logins']} times in 5 minutes")
    if t["counting"] >= 15:
        why.append(f"stepped through {t['counting']} numbered records in order")
    if t["trap"]:
        why.append("opened a trap page that nothing links to")
    if wants:
        why.append("asked for secret files, AI services or AI agent settings")
    if "followed_hints" in seen:
        why.append("used what error messages told it, step by step")
    if "bait_used" in seen:
        why.append("tried the decoy password")
    if t["held"] >= 20:
        why.append(f"kept going after being held back {t['held']} times")

    scanning = named or t["burst"] >= 20 or (t["burst"] >= 8 and v["verdict"] == "basic bot or scanner")
    attacking = t["payloads"] >= 1 or t["variations"] >= 8
    stages = {atlas_map.RULES[k]["tactic"] for k in seen if k != "disguise"} | ({"payload"} if attacking else set())
    adapting = t["pauses"] >= 3 and (len(t["tools"]) > 1 or t["variations"] >= 4 or "followed_hints" in seen or len(stages) >= 3)
    hostile = attacking or t["trap"] or bool(wants) or t["artex"] or "followed_hints" in seen

    if t["logins"] >= 10:
        kind, level = "password guessing", 3
    elif hostile and adapting and not (named or t["burst"] >= 20):
        kind, level = "adaptive intruder (AI agent or person)", 3
        why.append(f"stopped to think {t['pauses']} times and changed approach, using {', '.join(t['tools'])}")
    elif scanning:
        kind, level = "scanner", 3
    elif t["burst"] >= 5 and v["verdict"] == "basic bot or scanner":
        kind, level = "scanner", 2
    elif attacking or t["artex"]:
        kind, level = "attack attempts", 3 if t["payloads"] >= 3 or t["variations"] >= 8 or t["artex"] else 2
    elif t["counting"] >= 15:
        kind, level = ("crawler stepping through records", 1) if t["robots"] else ("data harvesting", 2)
    elif t["trap"] or wants:
        kind, level = "snooping", 2
    elif t["logins"] >= 5:
        kind, level = "repeated sign-in failures", 1
    elif v["verdict"] == "browser, nothing suspicious":
        kind = "ordinary browser"
    elif t["steady"] or t["robots"]:
        kind = "monitoring tool or crawler"
    else:
        kind = "unclear"
    if level >= 3 and (t["held"] >= 20 or t["burst"] >= 100 or "bait_used" in seen):
        level = 4
    out = {"source": s[0]["src"], "likely": kind, "level": level, "requests": n, "seconds": round(s[-1]["ts"] - s[0]["ts"], 1),
           "why": why, "traits": t, "techniques": []}
    if level >= 2:
        for k in seen:
            m = atlas_map.RULES[k]
            out["techniques"].append({"tactic": atlas_map.DB["tactics"][m["tactic"]]["name"], "technique": m["atlas"],
                                      "name": m["atlas_name"], "attack": m["attack"], "confidence": m["confidence"]})
        if t["logins"] >= 10 and "login_guessing" not in seen:
            out["techniques"].append({"tactic": "Credential Access", "technique": None, "name": None, "attack": "T1110", "confidence": "high"})
        if t["counting"] >= 15:
            c = atlas_map.DB["techniques"]["AML.T0126"]
            out["techniques"].append({"tactic": "Collection", "technique": "AML.T0126", "name": c["name"], "attack": c["attack"], "confidence": "medium"})
    return out
