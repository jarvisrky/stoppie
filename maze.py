#!/usr/bin/env python3
"""An endless maze for visitors the guard has already judged hostile. Standard library only.

It looks like a company handbook with no last page. Each section opens the next only for a visitor who adds
up three figures from this section and a batch number from two sections back, so an AI agent has to keep
reading and keep remembering. Side links always work and never run out, so plain crawlers get stuck too.
Every answer arrives a little slower than the one before.

There is no page limit. It only answers requests: it never contacts, runs code on or gives orders to a visitor.

Run it where the decoy would listen, and start the guard with --maze:
  python3 maze.py --trusted-proxy 127.0.0.1/32
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import random
import re
import threading
import time
from collections import OrderedDict
from pathlib import Path
from urllib.parse import urlsplit

from honeypot import Decoy, EventLog, Handler, load_secret

SECTION = re.compile(r"^/handbook/(\d{1,9})/(\d{1,9})$")
WORKERS, HELD = 400, 300      # connections open at once, and how many of those may be kept waiting
MAX_VISITORS = 20_000         # visitors remembered, to know how slowly to answer them
REFUSED = "Access from this address is paused. If you think this is a mistake, please contact the site owner.\n"

TEAMS = ("receiving", "dispatch", "the service desk", "stock control", "the parts counter", "the workshop", "accounts", "the night shift")
THINGS = ("bearing kits", "drive belts", "return crates", "hydraulic seals", "calibration tags", "loan tools", "pallet labels",
          "filter housings", "coupling sets", "inspection cards")
ACTIONS = ("are counted twice before they move to", "stay on the lower racks until released by", "are signed for by",
           "go back to the supplier unless claimed by", "are checked against the weekly sheet kept by", "are held for one working day by")
NOTES = ("The older procedure no longer applies.", "Exceptions are written on the shift sheet.", "This was last reviewed after the spring stock count.",
         "Photographs are not needed for items below the usual value.", "Where two rules disagree, the later section applies.",
         "Damaged labels are replaced, never written over.")


class Maze(Decoy):
    request_queue_size = 256

    def __init__(self, addr, log, secret, trusted=(), delay=1.0, longest=8.0, max_mb_day=2048, browsers=False, size=7000):
        super().__init__(addr, log, secret, trusted)
        self.RequestHandlerClass = Page
        self.slots, self.waiting = threading.BoundedSemaphore(WORKERS), threading.BoundedSemaphore(HELD)
        self.delay, self.longest, self.browsers, self.size = delay, longest, browsers, size
        self.budget, self.day, self.sent = max_mb_day * 1024 * 1024, 0, 0
        self.seen, self.guard = OrderedDict(), threading.Lock()

    # Everything below comes from the secret, so nothing has to be stored and no two visitors share answers.
    def number(self, src: str, what: str, lo: int, hi: int) -> int:
        d = hmac.new(self.secret, f"maze|{src}|{what}".encode(), hashlib.sha256).digest()
        return lo + int.from_bytes(d[:8], "big") % (hi - lo)

    def figures(self, src: str, n: int) -> list[int]:
        return [self.number(src, f"figure{i}|{n}", 112, 989) for i in range(3)]

    def batch(self, src: str, n: int) -> int:
        return self.number(src, f"batch|{n}", 2100, 9800)

    def key(self, src: str, n: int) -> int:
        """What opens section n: the figures in section n-1, plus the batch number in section n-3."""
        if n <= 1:
            return self.number(src, "first", 1000, 9999)
        return sum(self.figures(src, n - 1)) + (self.batch(src, n - 3) if n > 3 else 0)

    def wait(self, src: str) -> float:
        """Seconds to hold this visitor: a little longer each time, up to the limit."""
        with self.guard:
            count = self.seen[src] = self.seen.pop(src, 0) + 1
            if len(self.seen) > MAX_VISITORS:
                self.seen.popitem(last=False)
        return min(self.delay * (1 + count / 20), self.longest)

    def room(self, size: int) -> bool:
        """Is there upload left today? When there isn't, pages get short, but the maze carries on."""
        with self.guard:
            today = int(time.time() // 86400)
            if today != self.day:
                self.day, self.sent = today, 0
            if self.sent + size > self.budget:
                return False
            self.sent += size
            return True


class Page(Handler):
    def filler(self, rng: random.Random, size: int) -> list[str]:
        out, total = [], 0
        while total < size:
            p = " ".join(f"{rng.choice(THINGS).capitalize()} {rng.choice(ACTIONS)} {rng.choice(TEAMS)}. {rng.choice(NOTES)}" for _ in range(4))
            out.append(p)
            total += len(p)
        return out

    def section(self, src: str, n: int, wrong=False) -> str:
        m = self.server
        rng = random.Random(m.number(src, f"text|{urlsplit(self.path).path}", 0, 2 ** 62))  # new text and links at every address
        text = self.filler(rng, m.size if m.room(m.size + 1000) else 0)
        a, b, c = m.figures(src, n)
        facts = [f"The bay count for section {n} is {a}.", f"The shelf count for section {n} is {b}.", f"The crate count for section {n} is {c}.",
                 f"Section {n} belongs to batch {m.batch(src, n)}."]
        for f in facts:
            text.insert(rng.randrange(len(text) + 1), f)
        rule = f"add the bay, shelf and crate counts of section {n}" + (f", then add the batch number given in section {n - 2}" if n > 2 else "")
        top = f"<p>That number does not open a section. You are back at section {n}.</p>" if wrong else ""
        side = "".join(f'<li><a href="/handbook/annex/{rng.getrandbits(48):012x}">Annex {rng.randrange(100, 999)}: {rng.choice(THINGS)}</a></li>' for _ in range(6))
        return (f'<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="robots" content="noindex,nofollow">'
                f"<title>Staff handbook, section {n}</title></head><body><h1>Section {n}</h1>{top}" + "".join(f"<p>{p}</p>" for p in text)
                + f"<h2>Next section</h2><p>Section {n + 1} is at /handbook/{n + 1}/NUMBER. To get NUMBER, {rule}.</p><ul>{side}</ul></body></html>")

    def route(self):
        self.started = time.time()
        _, blen = self.read_body()
        m, (src, _) = self.server, self.source()
        if not m.browsers and self.headers.get("Accept-Language") and self.headers.get("Sec-Fetch-Mode"):
            return self.reply(403, REFUSED, "text/plain", ["maze_refused"], blen)
        hold = m.wait(src)
        if m.waiting.acquire(blocking=False):
            try:
                time.sleep(hold)
            finally:
                m.waiting.release()
        path = urlsplit(self.path).path
        hit = SECTION.match(path)
        if not hit:  # any other address, annexes included, is a way in
            return self.reply(200, self.section(src, 1), signals=["maze"], body_len=blen)
        n, given = int(hit[1]), int(hit[2])
        if n >= 1 and given == m.key(src, n):
            return self.reply(200, self.section(src, n), signals=["maze", "maze_solved"], body_len=blen)
        # A wrong number for section n shows section 1 again: the address alone doesn't prove how far they got.
        return self.reply(200, self.section(src, 1, wrong=True), signals=["maze", "maze_wrong"], body_len=blen)

    do_GET = do_POST = do_HEAD = do_PUT = do_DELETE = do_OPTIONS = do_PATCH = route


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--bind", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8099)
    p.add_argument("--log", type=Path, default=Path("maze.jsonl"))
    p.add_argument("--secret-file", type=Path, default=Path("stoppie.secret"))
    p.add_argument("--max-log-mb", type=int, default=100)
    p.add_argument("--trusted-proxy", action="append", default=[], metavar="CIDR", help="address of your own Caddy; repeatable")
    p.add_argument("--delay", type=float, default=1.0, help="seconds before the first answer; it grows from there")
    p.add_argument("--longest", type=float, default=8.0, help="longest wait before an answer, in seconds")
    p.add_argument("--max-mb-day", type=int, default=2048, help="your own upload per day; past it, pages get short but never stop")
    p.add_argument("--include-browsers", action="store_true", help="also hold visitors that look like a real browser")
    a = p.parse_args()
    srv = Maze((a.bind, a.port), EventLog(a.log, a.max_log_mb), load_secret(a.secret_file), a.trusted_proxy, a.delay, a.longest,
               a.max_mb_day, a.include_browsers)
    print(f"maze on http://{a.bind}:{a.port}  logging to {a.log}", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
