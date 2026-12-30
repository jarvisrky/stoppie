#!/usr/bin/env python3
"""Stoppie Guard: watches a real website through Caddy and answers bad behavior in steps.

  Look back over an old log:   python3 guard/guard.py --read access.log
  Watch live, change nothing:  python3 guard/guard.py --log access.log
  Respond:                     add --mode soft   (slow, then limit or send to the decoy)
                               or  --mode full   (the same, plus temporary blocks)

It never sees passwords or page contents. A person can overrule it at any time with guardctl.py.
"""
import argparse
import ipaddress
import json
import os
import sys
import threading
import time
from collections import OrderedDict, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import behavior  # noqa: E402
from normal import Site  # noqa: E402

IDLE, KEEP, MAX_VISITORS = 30 * 60, 1500, 20_000
HOLD = 15 * 60           # a response lasts this long after the last bad sign
PER_MINUTE = 10          # requests a limited visitor may still make each minute
FIRST_BLOCK, LONGEST_BLOCK = 3600, 24 * 3600


class Visitor:
    def __init__(self):
        self.events, self.last, self.judged, self.level, self.until = deque(maxlen=KEEP), 0.0, 0.0, 0, 0.0
        self.kind, self.pending, self.recent, self.blocks, self.block_until, self.dirty = "unclear", 0, deque(), 0, 0.0, False


class Guard:
    def __init__(self, mode="watch", decoy=False, private=False, out=None, overrides=None, clock=time.time, site=None, maze=False):
        self.site = site or Site()
        self.mode, self.decoy, self.private, self.out, self.clock = mode, decoy or maze, private, out, clock
        self.maze = maze
        self.people, self.lock = OrderedDict(), threading.RLock()
        self.over_path, self.over, self.over_time = overrides, {}, 0.0
        self.sleepers = threading.BoundedSemaphore(50)

    def visitor(self, src) -> Visitor:
        v = self.people.get(src)
        if not v:
            v = self.people[src] = Visitor()
            if len(self.people) > MAX_VISITORS:
                self.people.popitem(last=False)
        self.people.move_to_end(src)
        return v

    # ---- what happened (from the log) ----
    def learn(self, e: dict):
        with self.lock:
            self.site.load()
            if self.site.normal(e):
                return
            v = self.visitor(e["src"])
            if v.events and e["ts"] - v.events[-1]["ts"] > IDLE:
                v.events.clear()
            if v.pending and e["status"] in (403, 429):
                v.pending -= 1
                e["held"] = True
            if self.mode != "watch" and v.level >= 2:
                e["acted"] = True
            v.events.append(e)
            v.dirty = True
            if len(v.events) < 40 or e["ts"] - v.judged >= 1:
                self.judge(e["src"], v)

    def judge(self, src, v):
        v.dirty, v.judged = False, v.events[-1]["ts"]
        p = behavior.profile(list(v.events))
        now = self.clock()
        if p["level"] >= 2:
            v.until = now + HOLD
        if p["level"] > v.level or (p["likely"] != v.kind and p["level"] == v.level and p["level"] >= 2):
            v.level, v.kind = p["level"], p["likely"]
            if v.level >= 4 and v.block_until < now:
                v.block_until = now + min(FIRST_BLOCK * 2 ** v.blocks, LONGEST_BLOCK)
                v.blocks += 1
            if v.level >= 1:
                self.report(src, v, p, now)

    def report(self, src, v, p, now):
        do = self.action(src, v, now)
        row = {"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)), "source": src, "likely": p["likely"],
               "level": behavior.LEVELS[p["level"]], "action": do if self.mode != "watch" else "none (watching)",
               "requests": p["requests"], "seconds": p["seconds"], "why": p["why"], "techniques": p["techniques"]}
        if self.out:
            with open(self.out, "a", encoding="utf-8") as f:
                f.write(json.dumps(row) + "\n")
        else:
            print(json.dumps(row), flush=True)

    # ---- what to do (asked by Caddy) ----
    def overrides(self) -> dict:
        try:
            m = os.stat(self.over_path).st_mtime_ns if self.over_path else 0
            if m != self.over_time:
                self.over, self.over_time = json.loads(Path(self.over_path).read_text()) if m else {}, m
        except (OSError, ValueError):
            pass  # keep the last good copy
        return self.over

    def action(self, src, v, now) -> str:
        if not self.private and not ipaddress.ip_address(src).is_global:
            return "allow"  # never punish a proxy or your own network by mistake
        if self.maze and v.level >= 3 and max(v.until, v.block_until) > now:
            return "divert"  # keep them busy instead of blocking them
        if v.level >= 4 and self.mode == "full" and v.block_until > now:
            return "block"
        if v.level >= 3 and v.until > now:
            return "divert" if self.decoy else "limit"
        return "slow" if v.level == 2 and v.until > now else "allow"

    def decide(self, src) -> str:
        with self.lock:
            now = self.clock()
            for net, r in self.overrides().items():
                if r["until"] > now and ipaddress.ip_address(src) in ipaddress.ip_network(net):
                    return r["do"]
            v = self.people.get(src)
            if self.mode == "watch" or not v:
                return "allow"
            if v.dirty and now - v.judged >= 1:
                self.judge(src, v)
            if v.level >= 2 and v.until <= now and v.block_until <= now:
                v.level = 0
                v.events.clear()
            do = self.action(src, v, now)
            if do == "divert" and self.maze:
                v.until = now + HOLD  # held for as long as they keep asking, and 15 minutes after
            if do == "limit":
                while v.recent and now - v.recent[0] > 60:
                    v.recent.popleft()
                if len(v.recent) < PER_MINUTE:
                    v.recent.append(now)
                    do = "slow"
            if do in ("limit", "block"):
                v.pending += 1
            return do


class Ask(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 30

    def log_message(self, *a):
        pass

    def do_GET(self):
        g = self.server.guard
        try:
            src = str(ipaddress.ip_address(self.headers.get("X-Stoppie-IP", "")))
            do = g.decide(src)
        except Exception:
            do = "allow"  # a fault in the guard must not take the site down
        if do == "slow":
            if g.sleepers.acquire(blocking=False):
                try:
                    time.sleep(self.server.delay)
                finally:
                    g.sleepers.release()
            do = "allow"
        code = {"limit": 429, "block": 403}.get(do, 200)
        body = b"" if code == 200 else b"Too many requests\n" if code == 429 else b"Forbidden\n"
        self.send_response(code)
        if code == 429:
            self.send_header("Retry-After", "60")
        self.send_header("X-Stoppie-Action", "divert" if do == "divert" else "allow")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def follow(path: Path, stop: threading.Event, start_at_end=True):
    """Yield new lines, including after the log is rotated."""
    f = None
    while not stop.is_set():
        if f is None:
            try:
                f = open(path, encoding="utf-8", errors="replace")
                if start_at_end:
                    f.seek(0, os.SEEK_END)
                start_at_end, part = False, ""
            except OSError:
                start_at_end = False
                time.sleep(0.5)
                continue
        line = f.readline()
        if line:
            part += line
            if part.endswith("\n"):
                yield part
                part = ""
            continue
        try:
            st = os.stat(path)
            if st.st_ino != os.fstat(f.fileno()).st_ino or st.st_size < f.tell():
                f.close()
                f = None
                continue
        except OSError:
            pass
        time.sleep(0.05)


def look_back(files, traps, site=None):
    evs = []
    for f in files:
        with open(f, encoding="utf-8", errors="replace") as lines:
            evs += [e for line in lines if (e := behavior.from_caddy(line, traps))]
    site = site or Site()
    site.load()
    return [behavior.profile(s) for s in behavior.detect.sessions([e for e in evs if not site.normal(e)])]


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--read", nargs="+", type=Path, help="report on saved Caddy JSON logs, then stop")
    p.add_argument("--json", action="store_true")
    p.add_argument("--log", type=Path, help="Caddy JSON access log to follow")
    p.add_argument("--mode", choices=("watch", "soft", "full"), default="watch")
    p.add_argument("--port", type=int, default=9400)
    p.add_argument("--trap", action="append", default=[], metavar="/PATH", help="page that nothing links to; repeatable")
    p.add_argument("--decoy", action="store_true", help="send level 3 visitors to the decoy instead of limiting them")
    p.add_argument("--maze", action="store_true", help="send level 3 and 4 visitors to maze.py and hold them there; never blocks")
    p.add_argument("--delay", type=float, default=2.0)
    p.add_argument("--out", type=Path, default=Path("decisions.jsonl"))
    p.add_argument("--overrides", type=Path, default=Path("overrides.json"))
    p.add_argument("--site", type=Path, default=Path("site.json"), help="addresses that are normal on this site")
    p.add_argument("--include-private", action="store_true", help="also act on private addresses (lab only)")
    a = p.parse_args()
    if a.read:
        for r in sorted(look_back(a.read, a.trap, Site(a.site)), key=lambda r: -r["level"]):
            if a.json:
                print(json.dumps(r))
            else:
                print(f"\n{r['source']}  {r['requests']} requests in {r['seconds']}s\n  LIKELY: {r['likely']}   RESPONSE LEVEL: {behavior.LEVELS[r['level']]}")
                for w in r["why"]:
                    print(f"   + {w}")
                for t in r["techniques"]:
                    print(f"   ~ {t['tactic']}: {t['technique'] or 'no ATLAS match'} {t['name'] or ''} ATT&CK {t['attack'] or '-'} ({t['confidence']})")
        return
    if not a.log:
        p.error("give --log to watch live, or --read to look back")
    g = Guard(a.mode, a.decoy, a.include_private, a.out, a.overrides, site=Site(a.site), maze=a.maze)
    srv = ThreadingHTTPServer(("127.0.0.1", a.port), Ask)  # this computer only
    srv.daemon_threads, srv.guard, srv.delay = True, g, a.delay
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    print(f"guard: mode {a.mode}, reading {a.log}, answering on 127.0.0.1:{a.port}", flush=True)
    try:
        for line in follow(a.log, threading.Event()):
            e = behavior.from_caddy(line, a.trap)
            if e:
                try:
                    g.learn(e)
                except Exception as err:
                    print(f"guard: skipped one log line: {type(err).__name__}", file=sys.stderr, flush=True)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
