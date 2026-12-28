#!/usr/bin/env python3
"""Triage desk for Stoppie Guard: what needs a look, what happened, and what to do about it.

  Live:      python3 guard/dash.py --log access.log --trap /staff-archive/
             then open http://127.0.0.1:9401
  Snapshot:  python3 guard/dash.py --export triage.html --log one.jsonl two.jsonl
             one file to open or share; its buttons are switched off

It listens on this computer only. From another computer, use a tunnel:
  ssh -L 9401:127.0.0.1:9401 you@server
"""
import argparse
import hashlib
import ipaddress
import json
import os
import re
import secrets
import sys
import threading
import time
from collections import Counter, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import behavior  # noqa: E402
import evidence  # noqa: E402
from normal import Site  # noqa: E402
import reputation  # noqa: E402
import rules  # noqa: E402
import story  # noqa: E402

HERE = Path(__file__).resolve().parent
KEEP_EVENTS, KEEP_CASES, KEEP_DAYS, FIRST_READ = 1500, 10_000, 90, 150_000_000
STATUSES, VERDICTS = ("new", "looking", "closed"), ("", "attack", "approved", "harmless")


class Desk:
    def __init__(self, logs, traps=(), decisions=None, state=None, overrides=None, site=None, evidence_dir=None, rep=None, trap_log=None):
        self.rep = rep
        self.trap_log, self.trap_hits = {"path": Path(trap_log), "at": 0, "inode": None, "part": b""} if trap_log else None, {}
        self.site, self.evidence_dir = site or Site(), evidence_dir
        self.usual, self.sizes, self.groups, self.recheck, self.normal_was = {}, {}, {}, 0.0, ()
        self.logs = [{"path": Path(p), "at": None, "inode": None, "part": b"", "label": Path(p).stem if len(logs) > 1 else ""} for p in logs]
        self.traps, self.decisions, self.state_path, self.over = traps, decisions, state, overrides
        self.visits, self.open, self.cache, self.links = {}, {}, {}, {}
        self.lock, self.notes, self.unread = threading.RLock(), {}, 0
        if state and Path(state).exists():
            self.notes = json.loads(Path(state).read_text())

    # ---- reading ----
    def refresh(self):
        with self.lock:
            fresh = []
            for f in self.logs:
                try:
                    st = os.stat(f["path"])
                    if f["inode"] != st.st_ino or (f["at"] or 0) > st.st_size:
                        f.update(inode=st.st_ino, part=b"", at=max(0, st.st_size - FIRST_READ) if f["at"] is None else 0)
                    if st.st_size == f["at"]:
                        continue
                    with open(f["path"], "rb") as h:
                        h.seek(f["at"])
                        data = h.read()
                        f["at"] = h.tell()
                except OSError:
                    continue
                *lines, f["part"] = (f["part"] + data).split(b"\n")
                for line in lines:
                    if line.strip():
                        e = story.read_line(line.decode("utf-8", "replace"), self.traps)
                        if e:
                            fresh.append((f["label"], e))
                        else:
                            self.unread += 1
            if fresh and self.trap_log:
                self.read_traps()
                for _, e in fresh:
                    self.match_trap(e)
                old = max(e["ts"] for _, e in fresh) - 300
                self.trap_hits = {k: q for k, q in self.trap_hits.items() if q and q[-1]["ts"] > old}
            for page, to in story.link_map(e for _, e in fresh).items():
                if len(self.links) < 5000:
                    self.links.setdefault(page, set()).update(list(to)[:200])
            for label, e in fresh:
                who = (label, e["src"])
                v = self.visits.get(self.open.get(who))
                if not v or e["ts"] - v["events"][-1]["ts"] > behavior.detect.IDLE_GAP:
                    i = hashlib.sha256(f"{label}|{e['src']}|{e['ts']:.3f}".encode()).hexdigest()[:12]
                    v = self.visits[i] = {"id": i, "label": label, "start": e["ts"], "events": [], "total": 0, "trail": []}
                    self.open[who] = i
                v["events"].append(e)
                v["total"] += 1
                plain = "asset" not in e["signals"] and not e["path"].startswith("/.within.website/")
                if plain and len(v["trail"]) < 6:
                    v["trail"].append(e["path"])
                if plain and e["status"] == 200 and e["size"] and not e.get("fake"):
                    pages = self.sizes.setdefault(e["size"] // 64, set())
                    if len(pages) < 50:
                        pages.add(e["path"])
                if len(v["events"]) > KEEP_EVENTS:
                    del v["events"][:len(v["events"]) - KEEP_EVENTS]
                self.cache.pop(v["id"], None)
            if self.site.load() != self.normal_was:
                self.normal_was = self.site.paths
                self.cache.clear()
                self.recheck = 0
            if fresh:
                self.tidy()
                if time.time() - self.recheck > 60:  # what is usual here changes slowly
                    self.learn_usual()

    def read_traps(self):
        """What the fake areas answered. They write their line before replying, so it is always here before Caddy's."""
        f = self.trap_log
        try:
            st = os.stat(f["path"])
            if f["inode"] != st.st_ino or f["at"] > st.st_size:
                f.update(inode=st.st_ino, at=max(0, st.st_size - FIRST_READ), part=b"")
            with open(f["path"], "rb") as h:
                h.seek(f["at"])
                data = h.read()
                f["at"] = h.tell()
        except OSError:
            return
        *lines, f["part"] = (f["part"] + data).split(b"\n")
        for line in lines:
            try:
                t = json.loads(line)
                self.trap_hits.setdefault((t["src"], t["path"]), deque(maxlen=5000)).append(t)
            except (ValueError, KeyError, TypeError):
                continue

    def match_trap(self, e):
        """Pair one request in Caddy's log with the fake area that answered it."""
        q = self.trap_hits.get((e["src"], e["path"]))
        while q and q[0]["ts"] < e["ts"] - 60:
            q.popleft()
        if q and q[0]["ts"] <= e["ts"] + 2:
            t = q.popleft()
            e["fake"] = str(t.get("trap", ""))
            e["signals"] = e["signals"] + [x for x in t.get("signals", []) if x not in e["signals"]]
            if t.get("planted_for"):
                e["planted_for"], e["planted_in"] = str(t["planted_for"]), str(t.get("planted_in", ""))

    def tidy(self):
        newest = max((v["events"][-1]["ts"] for v in self.visits.values()), default=0)
        order = sorted(self.visits, key=lambda i: self.visits[i]["events"][-1]["ts"], reverse=True)
        for n, i in enumerate(order):
            if n >= KEEP_CASES or newest - self.visits[i]["events"][-1]["ts"] > KEEP_DAYS * 86400:
                self.visits.pop(i)
                self.cache.pop(i, None)

    def learn_usual(self):
        """Which addresses do visitors who behave like real browsers use? Judged by how they load the site, not by verdict."""
        by = {}
        for v in self.visits.values():
            s = v["events"]
            if any("asset" in e["signals"] for e in s) and "accept-language" in {h.lower() for h in s[-1]["header_names"]} \
                    and len({e["path"] for e in s if e["status"] >= 400}) < 5 \
                    and not any(story.kind_of(e) == "attack" and not e["path"].startswith("/.within.website/") for e in s):
                for p in {e["path"] for e in s if e["status"] < 400 and not e.get("fake")}:
                    by.setdefault(p, set()).add((v["label"], s[0]["src"]))
        self.usual, self.recheck = {p: len(x) for p, x in by.items()}, time.time()
        for i in [i for i, c in self.cache.items() if isinstance(c, dict) and c["level"] >= 2]:
            del self.cache[i]

    def same_page(self, e) -> bool:
        """True if many unrelated addresses gave an answer of this size, as a challenge or error page does."""
        n = e.get("size", 0) // 64
        return len(set().union(*(self.sizes.get(k, set()) for k in range(n - 2, n + 3)))) >= 8

    def link(self):
        """Group flagged visits that opened the same six addresses in the same order."""
        self.groups = {}
        for i, v in self.visits.items():
            t = tuple(v["trail"])
            if len(t) == 6 and self.cache.get(i, {}).get("level", 0) >= 2 and sum(self.usual.get(p, 0) < 3 for p in set(t)) >= 3:
                self.groups.setdefault(t, []).append(i)

    def linked(self, i) -> list:
        g = [k for k in self.groups.get(tuple(self.visits[i]["trail"]), []) if k != i and k in self.visits]
        if i not in self.groups.get(tuple(self.visits[i]["trail"]), []):
            return []
        return [{"id": k, "source": self.visits[k]["events"][0]["src"], "label": self.visits[k]["label"], "start": self.visits[k]["start"]}
                for k in sorted(g, key=lambda k: -self.visits[k]["start"])[:50]]

    def acts(self, v) -> list:
        """What the guard did to this visitor, from its own decision log."""
        p = v["label"] and self.logs[0]["path"].parent / f"{v['label']}.decisions" or self.decisions
        out, src = [], v["events"][0]["src"]
        try:
            key = (str(p), os.stat(p).st_mtime_ns)
            if self.cache.get("acts:" + str(p), (None,))[0] != key:
                self.cache["acts:" + str(p)] = (key, [json.loads(line) for line in Path(p).read_text(encoding="utf-8").splitlines()[-20000:] if line.strip()])
            for r in self.cache["acts:" + str(p)][1]:
                t = behavior.detect.iso(r["time"])
                if r["source"] == src and (v["label"] or v["start"] - 5 <= t <= v["events"][-1]["ts"] + 60) and r["level"] not in ("ignore", "watch"):
                    out.append({"ts": t, "action": r["action"], "level": behavior.LEVELS.index(r["level"]), "likely": r["likely"], "why": r["why"], "techniques": r["techniques"], "after": r["requests"], "seconds": r["seconds"]})
        except (OSError, ValueError, KeyError, TypeError):
            pass
        return out

    # ---- answering ----
    def full(self, i, over=None) -> dict:
        with self.lock:
            v = self.visits[i]
            if i not in self.cache:
                acts = self.acts(v)
                evs = marked(v, acts)
                judged = [e for e in evs if not self.site.normal(e)]
                c = story.case(evs, self.links, v["label"], acts, v["start"], judged, self.usual, self.same_page)
                if c["bait"] and c["level"] < 3:  # using a password we planted is never background noise
                    c["level"] = 3
                # A visit can calm down after the guard flags it. Never let it drop off the list for that.
                top = max(acts, key=lambda a: a["level"], default=None)
                if top and top["level"] > c["level"] and len(judged) == len(evs):
                    c.update(level=top["level"], likely=top["likely"], why=top["why"], techniques=story.with_links(top["techniques"]), next=story.NEXT.get(top["likely"], []))
                    c["urgent"] = any(x["urgent"] for x in c["check"])
                c.update(id=i, requests=v["total"], shown=len(v["events"]), seconds=round(v["events"][-1]["ts"] - v["start"], 1))
                self.cache[i] = c
            c = {**self.cache[i], **{"status": "new", "verdict": "", "note": ""}, **self.notes.get(i, {})}
            try:
                rule = next((r["do"] for n, r in (over if over is not None else rules.load(self.over) if self.over else {}).items()
                             if ipaddress.ip_address(c["source"]) in ipaddress.ip_network(n)), "")
            except ValueError:
                rule = ""
            look = self.rep.offer() if self.rep and c["level"] >= 2 and reputation.public(c["source"]) else ""
            return {**c, "rule": rule, "linked": self.linked(i), "lookup": look}

    def look_up(self, i) -> dict:
        """Ask others about a flagged address. Only when the person clicks, and the desk keeps working meanwhile."""
        c = self.full(i)
        if not c["lookup"]:
            raise ValueError("only flagged visits from public addresses can be looked up")
        found = self.rep.check(c["source"])
        with self.lock:
            self.notes[i] = {**self.notes.get(i, {"status": "new", "verdict": "", "note": ""}), "reputation": found}
            self.keep_notes()
            return self.full(i)

    def queue(self) -> dict:
        self.refresh()
        with self.lock:
            rows, over = [], rules.load(self.over) if self.over else {}
            for i in list(self.visits):
                self.full(i, over)
            self.link()
            for i in list(self.visits):
                c = self.full(i, over)
                rows.append({k: c[k] for k in ("id", "source", "label", "likely", "level", "requests", "seconds", "start", "end", "urgent", "status", "verdict", "rule")}
                            | {"why": c["why"][:1], "mitre": mitre(c["techniques"]), "clues": len(c["clues"]), "doubt": bool(c["doubts"]), "bait": c["bait"], "linked": len({x["source"] for x in c["linked"]} - {c["source"]}), "strip": strip(c["lanes"])})
            rows.sort(key=lambda r: (not r["urgent"], not r["bait"], -r["level"], -r["end"]))
            alike = Counter((r["likely"], r["start"] // 3600) for r in rows if r["level"] >= 2)
            for r in rows:
                r["alike"] = alike[(r["likely"], r["start"] // 3600)] - 1 if r["level"] >= 2 else 0
            closed = Counter(r["verdict"] for r in rows if r["status"] == "closed" and r["level"] >= 2)
            return {"rows": rows[:800], "total": len(rows), "marked": {k: closed[k] for k in VERDICTS[1:]}, "unread": self.unread, "now": time.time()}

    def mark(self, i, d) -> dict:
        with self.lock:
            if i not in self.visits:
                raise KeyError(i)
            n = dict(self.notes.get(i, {"status": "new", "verdict": "", "note": ""}))
            if d.get("status", n["status"]) not in STATUSES or d.get("verdict", n["verdict"]) not in VERDICTS:
                raise ValueError("unknown status or verdict")
            n.update({k: d[k] for k in ("status", "verdict") if k in d})
            if "note" in d:
                n["note"] = str(d["note"])[:2000]
            n["at"] = time.time()
            self.notes[i] = n
            self.keep_notes()
            return self.full(i)

    def keep_notes(self):
        if self.state_path:
            tmp = Path(self.state_path).with_suffix(".tmp")
            tmp.write_text(json.dumps(self.notes, indent=1))
            os.replace(tmp, self.state_path)


def marked(v, acts) -> list:
    """Mark what came after the guard first stepped in, so its delays and refusals aren't blamed on the visitor."""
    real = [a for a in acts if a["action"] in ("slow", "limit", "divert", "block")]
    if not real:
        return v["events"]
    skipped = v["total"] - len(v["events"])
    out = []
    for n, e in enumerate(v["events"], skipped):
        if n >= real[0]["after"]:
            e = {**e, "acted": True}
            if e["status"] in (403, 429) and any(a["action"] in ("limit", "block") for a in real):
                e["held"] = True
        out.append(e)
    return out


def mitre(techniques) -> list:
    """Suspected techniques, one line each. ATLAS first; ATT&CK where ATLAS has no match."""
    out = {}
    for t in techniques:
        k = t["technique"] or t["attack"]
        if k:
            m = out.setdefault((t["tactic"], k), {"tactic": t["tactic"], "id": k, "name": t["name"] or ("Brute Force" if k == "T1110" else k), "attack": [], "url": t["url"]})
            if t["attack"] and t["attack"] != k and t["attack"] not in m["attack"]:
                m["attack"].append(t["attack"])
    return list(out.values())


def strip(lanes, bins=36) -> list:
    """Small version of the activity strip: 0 quiet, 1 ordinary, 2 refused, 3 attack or sign-in, 4 held."""
    worth = {"page": 1, "refused": 2, "signin": 3, "secret": 3, "attack": 3, "held": 4}
    out = [0] * bins
    for r in lanes["rows"]:
        for n, c in enumerate(r["counts"]):
            if c:
                k = n * bins // len(r["counts"])
                out[k] = max(out[k], worth[r["kind"]])
    return out


def page(boot: dict, nonce: str) -> bytes:
    safe = json.dumps(boot).replace("<", "\\u003c").replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")
    return (HERE / "dash.html").read_text(encoding="utf-8").replace("__NONCE__", nonce).replace("__BOOT__", safe).encode()


class Web(BaseHTTPRequestHandler):
    protocol_version, timeout = "HTTP/1.1", 20

    def log_message(self, *a):
        pass

    def send(self, code, body, ctype="application/json", nonce=""):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        for k, v in (("Content-Type", f"{ctype}; charset=utf-8"), ("Content-Length", str(len(data))), ("Cache-Control", "no-store"),
                     ("X-Content-Type-Options", "nosniff"), ("X-Frame-Options", "DENY"), ("Referrer-Policy", "no-referrer"),
                     ("Content-Security-Policy", f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")):
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def local(self) -> bool:
        """Refuse other host names, so a web page elsewhere can't reach this one through your browser."""
        return re.fullmatch(r"(127\.0\.0\.1|localhost)(:\d+)?", self.headers.get("Host", "")) is not None

    def do_GET(self):
        d = self.server.desk
        if not self.local():
            return self.send(403, {"error": "open this page as 127.0.0.1 or localhost"})
        if self.path == "/":
            n = secrets.token_urlsafe(16)
            return self.send(200, page({"live": True, "token": self.server.token}, n), "text/html", n)
        if self.headers.get("X-Token") != self.server.token:
            return self.send(403, {"error": "reload the page"})
        if self.path == "/api/queue":
            return self.send(200, d.queue())
        if self.path == "/api/marks":
            return self.send(200, [{"id": i, **n} for i, n in d.notes.items()])
        m = re.fullmatch(r"/api/case/([0-9a-f]{12})", self.path)
        if m and m[1] in d.visits:
            return self.send(200, d.full(m[1]))
        self.send(404, {"error": "that visit is no longer in the log"})

    def do_POST(self):
        d, n = self.server.desk, self.headers.get("Content-Length", "")
        raw = self.rfile.read(int(n)) if n.isdigit() and int(n) <= 10_000 else None
        if raw is None or not self.local() or not secrets.compare_digest(self.headers.get("X-Token", "").encode(), self.server.token.encode()):
            self.close_connection = True
            return self.send(403, {"error": "reload the page"})
        try:
            b = json.loads(raw)
            m = re.fullmatch(r"/api/case/([0-9a-f]{12})", self.path)
            if m:
                return self.send(200, d.mark(m[1], b))
            if self.path == "/api/normal":
                d.site.add(b["path"])
                return self.send(200, {"ok": True})
            m = re.fullmatch(r"/api/evidence/([0-9a-f]{12})", self.path)
            if m:
                new = evidence.save([f["path"] for f in d.logs], Path(d.evidence_dir), d.traps, d.site, only=m[1])
                return self.send(200, {"saved": new[0]["file"] if new else "", "lines": new[0]["lines"] if new else 0})
            m = re.fullmatch(r"/api/reputation/([0-9a-f]{12})", self.path)
            if m:
                return self.send(200, d.look_up(m[1]))
            if self.path == "/api/rule":
                rules.change(d.over, b["do"], str(ipaddress.ip_address(b["who"])), float(b.get("hours", 1)))
                return self.send(200, {"ok": True})
        except (ValueError, KeyError, TypeError, AttributeError, OSError) as e:
            return self.send(400, {"error": f"not saved: {e}"})
        self.send(404, {"error": "not found"})


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--log", nargs="+", type=Path, required=True, help="Caddy JSON access log; several files are shown separately")
    p.add_argument("--trap", action="append", default=[], metavar="/PATH")
    p.add_argument("--trap-log", type=Path, help="log of the fake areas, if you run traps/traps.py")
    p.add_argument("--decisions", type=Path, default=Path("decisions.jsonl"))
    p.add_argument("--overrides", type=Path, default=Path("overrides.json"))
    p.add_argument("--state", type=Path, default=Path("triage.json"), help="where your notes are kept")
    p.add_argument("--site", type=Path, default=Path("site.json"), help="addresses that are normal on this site")
    p.add_argument("--evidence", type=Path, default=Path("evidence"), help="folder for saved visits")
    p.add_argument("--abuseipdb-key", type=Path, default=Path("abuseipdb.secret"), help="file holding your AbuseIPDB key (optional)")
    p.add_argument("--port", type=int, default=9401)
    p.add_argument("--export", type=Path, help="write one HTML file instead of running")
    p.add_argument("--title", default="")
    a = p.parse_args()
    if a.export:
        d = Desk(a.log, a.trap, a.decisions, site=Site(a.site), trap_log=a.trap_log)
        q = d.queue()
        a.export.write_bytes(page({"live": False, "title": a.title, "queue": q, "cases": {r["id"]: d.full(r["id"]) for r in q["rows"]}}, "snapshot"))
        print(f"wrote {a.export}: {q['total']} visits")
        return
    srv = ThreadingHTTPServer(("127.0.0.1", a.port), Web)
    srv.daemon_threads, srv.token = True, secrets.token_urlsafe(24)
    srv.desk = Desk(a.log, a.trap, a.decisions, a.state, a.overrides, Site(a.site), a.evidence, reputation.Reputation(key_file=a.abuseipdb_key), a.trap_log)
    print(f"triage desk on http://127.0.0.1:{a.port}", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
