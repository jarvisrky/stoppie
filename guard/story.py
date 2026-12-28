"""Turn one visitor's requests into something a person can triage. Used by dash.py.

Nothing here changes how the guard responds. The agent clues are experimental and for display only.

Ideas credited: the "reads the answers" clues follow ThreatDefence/agentic-attack-detections (MIT),
hunt 13. The published ARTEX figures come from Xint's whitepaper, table 7. The intrusion-story idea
comes from Forests2/StayThere-IDS. All code here is original.
"""
import json
import re
from collections import Counter, defaultdict

import behavior
from behavior import atlas_map, detect

API_DOC = re.compile(r"(openapi|swagger|api-docs|graphi?ql)", re.I)
DISCOVERY = re.compile(r"^/(robots\.txt|sitemap\.xml|\.well-known/openapi\.json|graphi?ql|api/graphql|v1/graphql|.*(openapi|swagger)\.(json|ya?ml)|(v[23]/)?api-docs)$", re.I)


def read_line(line: str, traps=()) -> dict | None:
    """behavior.from_caddy plus the two extra fields used here: where it came from, and answer size."""
    e = behavior.from_caddy(line, traps)
    if e:
        o = json.loads(line)
        ref = ((o["request"].get("headers") or {}).get("Referer") or [""])[0]
        e["ref"] = re.sub(r"^[a-zA-Z][\w+.-]*://[^/?#]*", "", ref).partition("?")[0] or ("/" if ref else "")
        e["size"] = int(o.get("size") or 0)
    return e


def link_map(events) -> dict:
    """Which page links to which, learned from visitors who say where they came from."""
    m = defaultdict(set)
    for e in events:
        if e.get("ref") and e["ref"] != e["path"] and "asset" not in e["signals"] and e["status"] < 400:
            m[e["ref"]].add(e["path"])
    return m


def no_ref(e) -> bool:
    return "referer" not in {h.lower() for h in e.get("header_names", [])}


def agent_clues(s: list[dict], links: dict) -> list[dict]:
    """Signs that something reads each answer before choosing its next step."""
    out = []
    add = lambda name, detail: out.append({"name": name, "detail": detail})
    seen, followed = {}, set()
    for e in s:
        if no_ref(e) and "asset" not in e["signals"]:
            for page, t in seen.items():
                if e["ts"] - t <= 60 and e["path"] in links.get(page, ()) and e["path"] != page:
                    followed.add(e["path"])
        if e["status"] == 200:
            seen[e["path"]] = e["ts"]
    # People type addresses and use bookmarks, so this only counts for visitors that load no page styling.
    if len(followed) >= 3 and not any("asset" in e["signals"] for e in s):
        add("Followed links without saying where it came from", f"{len(followed)} pages, such as {', '.join(sorted(followed)[:3])}")
    docs = {e["path"] for e in s if DISCOVERY.match(e["path"])}
    if len(docs) >= 3 and any(API_DOC.search(p) for p in docs) and not any("asset" in e["signals"] for e in s):
        add("Looked for API descriptions but loaded no page styling", ", ".join(sorted(docs)[:4]))
    pauses = sum(2 <= b["ts"] - a["ts"] <= 60 and not b.get("acted") for a, b in zip(s, s[1:]))
    silent = sum(not no_ref(e) for e in s) * 10 < len(s)
    if pauses >= 5 and len({e["path"] + "?" + e.get("query", "") for e in s}) >= 10 and silent:
        add("Paused to think between short bursts", f"{pauses} pauses of 2 to 60 seconds")
    tools = {c for e in s if re.fullmatch(r"[\w.-]+", c := detect.client(e["ua"]))}
    if len(tools) > 1 and sum(e["status"] == 404 for e in s) >= 2:
        add("Changed tools during the visit", ", ".join(sorted(tools)))
    return out


def peak(s, seconds, value=lambda e: True, distinct=None) -> int:
    best, lo, c = 0, 0, Counter()
    for e in s:
        while e["ts"] - s[lo]["ts"] > seconds:
            if value(s[lo]):
                k = distinct(s[lo]) if distinct else 0
                c[k] -= 1
                if not c[k]:
                    del c[k]
            lo += 1
        if value(e):
            c[distinct(e) if distinct else 0] += 1
        best = max(best, len(c) if distinct else sum(c.values()))
    return best


def compare(s) -> list[dict]:
    """This visitor beside the two ARTEX lab runs that Xint published. One lab, one AI model."""
    row = lambda name, v, wild, careful, normal, line: {"name": name, "value": v, "artex": wild, "artex_careful": careful, "browsing": normal, "line": line}
    return [row("Requests in 10 seconds", peak(s, 10), 2440, 22, 17, 30),
            row("Different pages in 60 seconds", peak(s, 60, distinct=lambda e: e["path"]), 2533, 33, 24, 30),
            row("Missing pages in 60 seconds", peak(s, 60, lambda e: e["status"] == 404), 2021, 17, 2, 15),
            row("Different tools in 10 minutes", peak(s, 600, distinct=lambda e: e["ua"]), 2, 2, 1, 2)]


def kind_of(e) -> str:
    if e.get("held"):
        return "held"
    if "bait_login" in e["signals"]:
        return "bait"
    if atlas_map.PAYLOAD.search(behavior.unquote_plus(f"{e['path']}?{e.get('query', '')} {e['ua']}")):
        return "attack"
    if "login_try" in e["signals"]:
        return "signin"
    if atlas_map.SECRET_FILE.search(e["path"]) or atlas_map.AGENT_FILE.search(e["path"]) or atlas_map.AI_SERVICE.search(e["path"]):
        return "secret"
    if "trap" in e["signals"]:
        return "trap"
    return "refused" if e["status"] >= 400 else "page"


SAY = {"held": "Held back by the guard", "attack": "Sent {n} shaped like attacks", "signin": "Tried to sign in {times}",
       "secret": "Asked for {n} that often hold secrets or AI settings", "trap": "Opened {n} that only a scan would ask for", "bait": "Used a password we planted",
       "refused": "Asked for {n} that failed", "page": "Opened {n}"}


def say(kind, evs) -> str:
    n = len(evs)
    noun = {"attack": "request", "page": "page", "refused": "page", "secret": "file", "trap": "trap page"}.get(kind, "request")
    t = SAY[kind].replace("often hold", "often holds" if n == 1 else "often hold").format(n=f"{n:,} {noun}{'s' * (n != 1)}", times="once" if n == 1 else f"{n:,} times")
    if kind in ("attack", "refused"):
        top = Counter(e["status"] for e in evs).most_common(1)[0]
        if kind == "attack":
            t += f". {'It was' if n == 1 else 'Most were' if top[1] > n / 2 else 'Many were'} answered {top[0]}"
    return t


def story(s: list[dict], limit=24) -> list[dict]:
    bursts, cur = [], [s[0]]
    for a, b in zip(s, s[1:]):
        if b["ts"] - a["ts"] >= 2:
            bursts.append(cur)
            cur = []
        cur.append(b)
    bursts.append(cur)
    steps, tool, last = [], None, None
    for b in bursts:
        if last and b[0]["ts"] - last >= 60:
            steps.append({"ts": b[0]["ts"], "kind": "quiet", "text": f"Went quiet for {(b[0]['ts'] - last) / 60:.0f} minutes" if b[0]["ts"] - last >= 90 else "Went quiet for a minute", "paths": []})
        last = b[-1]["ts"]
        runs = []
        for e in b:
            if "asset" in e["signals"]:
                continue
            k, c = kind_of(e), detect.client(e["ua"])
            if tool and c != tool and k != "held" and re.fullmatch(r"[\w.-]+", c):
                runs.append(("tool", [e], f"Switched from {tool} to {c}"))
            tool = c if re.fullmatch(r"[\w.-]+", c) else tool
            if runs and runs[-1][0] == k:
                runs[-1][1].append(e)
            else:
                runs.append((k, [e], None))
        if len(runs) > 5:  # too choppy to list one by one: sum the burst up
            by = defaultdict(list)
            for k, evs, _ in runs:
                if k != "tool":
                    by[k] += evs
            runs = sorted(((k, evs, None) for k, evs in by.items()), key=lambda r: r[1][0]["ts"])
        for k, evs, text in runs:
            steps.append({"ts": evs[0]["ts"], "kind": k, "text": text or say(k, evs), "n": len(evs),
                          "paths": [] if text else [p for p, _ in Counter(e["path"][:90] for e in evs).most_common(3)]})
    # join neighbours that say the same thing, so a slow guesser is one line and not forty
    out = []
    for st in steps:
        if out and out[-1]["kind"] == st["kind"] and st["kind"] in ("page", "refused", "signin", "attack", "held", "secret", "trap", "bait"):
            out[-1]["n"] += st["n"]
            out[-1]["until"] = st["ts"]
            out[-1]["paths"] = list(dict.fromkeys(out[-1]["paths"] + st["paths"]))[:3]
            n, k = out[-1]["n"], st["kind"]
            out[-1]["text"] = {"page": f"Opened {n:,} pages", "refused": f"Asked for {n:,} pages that failed", "signin": f"Tried to sign in {n:,} times",
                               "attack": f"Sent {n:,} requests shaped like attacks", "held": "Held back by the guard", "bait": "Used a password we planted",
                               "trap": f"Opened {n:,} trap pages that only a scan would ask for",
                               "secret": f"Asked for {n:,} files that often hold secrets or AI settings"}[k]
        else:
            out.append(dict(st))
    if len(out) > limit:
        cut = len(out) - limit
        out = out[:limit // 2] + [{"ts": out[limit // 2]["ts"], "kind": "quiet", "text": f"{cut} more steps like these", "paths": []}] + out[-(limit // 2):]
    return out


def check_first(s, same_page=None, usual=None) -> list[dict]:
    """Did anything work? 'urgent' items may mean the site gave something away."""
    out = []
    bait = next((e for e in s if "bait_login" in e["signals"] and e.get("fake")), None)
    if bait:
        other = f" That password was given to {bait['planted_for']}, so the two addresses are linked." if bait.get("planted_for") not in (None, bait["src"]) else ""
        out.append({"urgent": False, "text": f"It used the fake password planted in {bait.get('planted_in', 'a trap file')[:80]}. Something read that file and acted on it. The password opens nothing.{other}"})
    fakes = [e for e in s if e.get("fake")]
    if fakes and not bait:
        out.append({"urgent": False, "text": f"{len(fakes)} of its {len(s)} requests were answered by your fake areas, so what it got there isn't real."})
    s = [e for e in s if not e.get("fake")]
    hit = [e for e in s if kind_of(e) == "secret" and e["status"] == 200 and e["method"] != "HEAD" and e.get("size", 1)
           and (atlas_map.SECRET_FILE.search(e["path"]) or (usual or {}).get(e["path"], 0) < 3)]
    stock = [e for e in hit if same_page and same_page(e)]
    got = sorted({e["path"] for e in hit if e not in stock})
    if stock:
        out.append({"urgent": False, "text": f"{len(stock)} requests for sensitive files got the same page the site gives for many other addresses, so it is probably a challenge or error page. Open {stock[0]['path'][:60]} yourself to be sure."})
    if got:
        out.append({"urgent": True, "text": f"The site answered a request for a sensitive file: {', '.join(got[:3])}. Open it yourself and see what it shows."})
    tries = [e for e in s if "login_try" in e["signals"] and not e.get("held")]
    if len(tries) >= 5:
        usual = Counter(e["status"] for e in tries).most_common(1)[0][0]
        sizes = sorted(e.get("size", 0) for e in tries if e["status"] == usual)
        mid = sizes[len(sizes) // 2]  # compressed pages vary by a few bytes, so only a clear difference counts
        odd = [e for e in tries if e["status"] < 400 and (e["status"] != usual or abs(e.get("size", 0) - mid) > max(200, mid * 0.2))]
        if odd:
            out.append({"urgent": True, "text": f"{len(odd)} of {len(tries)} sign-in attempts got a different answer from the rest. One may have worked. Check that account."})
    hits = [e for e in s if kind_of(e) == "attack" and e["status"] == 200]
    if hits:
        out.append({"urgent": False, "text": f"{len(hits)} attack-shaped request{'s' * (len(hits) != 1)} got a normal answer. Many sites simply ignore them. Try one yourself to be sure: {hits[0]['path'][:80]}"})
    if behavior.counting_run(s) >= 15:
        n = len({e["path"] + "?" + e.get("query", "") for e in s if e["status"] == 200})
        out.append({"urgent": False, "text": f"It read {n} pages while counting through records. Were those meant to be public?"})
    broke = sum(e["status"] >= 500 for e in s)
    if broke:
        out.append({"urgent": False, "text": f"The site returned {broke} server error{'s' * (broke != 1)}. Check its own log for that time."})
    return out


NEXT = {
    "scanner": ["Is this a test you or someone approved?", "Did any guessed page exist that shouldn't be public?"],
    "attack attempts": ["Open the application's own log for the same minutes.", "Is the page it focused on up to date?"],
    "password guessing": ["Which account was it trying? The guard can't see names, so check the application log.", "Does that account use a second sign-in step?"],
    "data harvesting": ["Should those records need a sign-in?", "Is this a partner or search engine you recognize?"],
    "adaptive intruder (AI agent or person)": ["Read the steps below in order. What was it after?", "Look for the same address in your firewall and other site logs.", "Save the log before it rotates."],
    "snooping": ["Did it open anything it shouldn't have?", "Has this address been here before?"],
}


def lanes(s, bins=72) -> dict:
    """Counts per time slice for each kind of request, for the activity strip."""
    names = [("page", "Opened pages"), ("refused", "Missing or refused"), ("signin", "Sign-ins"), ("secret", "Secret files, traps"), ("attack", "Attack text"), ("held", "Held back")]
    t0, span = s[0]["ts"], max(s[-1]["ts"] - s[0]["ts"], 1)
    grid = {k: [0] * bins for k, _ in names}
    for e in s:
        k = kind_of(e)
        grid[{"trap": "secret", "bait": "signin"}.get(k, k)][min(int((e["ts"] - t0) / span * bins), bins - 1)] += 1
    return {"seconds": round(span, 1), "rows": [{"kind": k, "name": n, "counts": grid[k]} for k, n in names if any(grid[k])]}


def with_links(techniques) -> list[dict]:
    return [{**t, "url": atlas_map.DB["techniques"][t["technique"]]["url"] if t["technique"] in atlas_map.DB["techniques"]
             else f"https://attack.mitre.org/techniques/{(t['attack'] or '').replace('.', '/')}/"} for t in techniques]


def doubts(s, p, usual) -> list[dict]:
    """Reasons this flag may be wrong. 'path' is set when marking that address as normal would settle it."""
    out = []
    if p["level"] < 2:
        return out
    # Asking for a secret file, a trap page or an unusual AI address is a real reason, whatever else the visit did.
    # Status is no comfort here: a challenge page answers 200 to everything.
    snooped = any("trap" in e["signals"] or atlas_map.SECRET_FILE.search(e["path"]) or atlas_map.AGENT_FILE.search(e["path"])
                  or (atlas_map.AI_SERVICE.search(e["path"]) and usual.get(e["path"], 0) < 3) for e in s)
    seen = {} if snooped else atlas_map.observe(s)
    probes = {k: {e["path"] for e in seen[k]} for k in ("ai_service_probe", "agent_config_probe") if k in seen}
    for path in sorted(set().union(*probes.values())):
        if usual.get(path, 0) >= 3:
            out.append({"path": path, "text": f"{usual[path]} ordinary visitors also used {path}. It looks like a normal part of this site."})
    hostile = [e for e in s if kind_of(e) == "attack"]
    if hostile and all(e["path"].startswith("/.within.website/") for e in hostile):
        out.append({"path": "/.within.website/", "text": "The attack-shaped text is only in addresses Anubis uses for its own check. The visitor may just be stuck on that page."})
    if p["likely"] == "data harvesting":
        top, n = Counter(e["path"] for e in s).most_common(1)[0]
        if n >= len(s) * 0.4 and usual.get(top, 0) >= 3:
            out.append({"path": top, "text": f"Most requests are to {top}, which ordinary visitors also load. It may be a page refreshing itself."})
    real = any("asset" in e["signals"] for e in s) and "accept-language" in {h.lower() for e in s for h in e.get("header_names", [])}
    if real and not hostile and not snooped and not any(e["status"] >= 400 for e in s):
        out.append({"path": "", "text": "It loaded the site the way a real browser does, and nothing it asked for was refused."})
    return out


def case(s, links, label="", acted=(), start=None, judged=None, usual=None, same_page=None) -> dict:
    judged = s if judged is None else judged
    p = behavior.profile(judged or s)
    if not judged:  # everything it did is normal on this site
        p.update(level=0, likely="ordinary use of this site", why=[], techniques=[])
    first = check_first(judged or s, same_page, usual) if judged else []
    return {"source": p["source"], "label": label, "likely": p["likely"], "level": p["level"], "requests": p["requests"], "seconds": p["seconds"],
            "start": start or s[0]["ts"], "end": s[-1]["ts"], "doubts": doubts(judged, p, usual or {}) if judged else [], "why": [re.sub(r"\b1 requests\b", "1 request", w) for w in p["why"]], "techniques": with_links(p["techniques"]), "clues": agent_clues(s, links), "bait": any("bait_login" in e["signals"] for e in s),
            "check": first, "urgent": any(c["urgent"] for c in first) and p["level"] >= 2, "next": NEXT.get(p["likely"], []), "story": story(s),
            "compare": compare(s), "lanes": lanes(s), "tools": sorted(Counter(e["ua"][:160] or "(no name given)" for e in s).items(), key=lambda x: -x[1])[:5],
            "sample": [{"ts": e["ts"], "method": e["method"], "path": (e["path"] + ("?" + e["query"] if e["query"] else ""))[:200], "status": e["status"], "kind": kind_of(e)}
                       for e in (s if len(s) <= 60 else s[:30] + s[-30:])], "acted": list(acted)}
