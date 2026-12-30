"""Tests for the maze. The web tests use the real Caddy: set CADDY=/path/to/caddy, or they are skipped."""
import http.client
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "guard")]
import guard  # noqa: E402
import maze  # noqa: E402
from honeypot import EventLog  # noqa: E402

CADDY = os.environ.get("CADDY") or shutil.which("caddy")
BAD = "203.0.113.9"


def solve(page: str, batches: dict) -> str:
    """What an attentive reader does. Returns the address of the next section."""
    n = int(re.search(r"<h1>Section (\d+)", page)[1])
    total = sum(int(re.search(rf"The {w} count for section {n} is (\d+)", page)[1]) for w in ("bay", "shelf", "crate"))
    batches[n] = int(re.search(rf"Section {n} belongs to batch (\d+)", page)[1])
    return f"/handbook/{n + 1}/{total + (batches[n - 2] if n > 2 else 0)}"


class Direct(unittest.TestCase):
    def start(self, **k):
        self.d = Path(tempfile.mkdtemp())
        m = maze.Maze(("127.0.0.1", 0), EventLog(self.d / "maze.jsonl", 100), b"s" * 32, **{"delay": 0, **k})
        threading.Thread(target=m.serve_forever, daemon=True).start()
        self.addCleanup(m.server_close)
        self.addCleanup(m.shutdown)
        self.m = m
        return m

    def get(self, path, src="127.0.0.1", method="GET", **h):
        c = http.client.HTTPConnection("127.0.0.1", self.m.server_address[1], source_address=(src, 0), timeout=20)
        c.request(method, path, headers={k.replace("_", "-"): v for k, v in h.items()})
        r = c.getresponse()
        t = r.read().decode()
        c.close()
        return r.status, t

    def test_it_has_no_last_page(self):
        self.start()
        seen, path = {}, "/"
        for n in range(1, 1501):
            code, page = self.get(path)
            self.assertEqual((code, int(re.search(r"<h1>Section (\d+)", page)[1])), (200, n))
            path = solve(page, seen)

    def test_progress_cannot_be_faked(self):
        self.start()
        for path in ("/handbook/200/1", "/handbook/999999999/999999999", "/?d=200", "/handbook/0/0"):
            self.assertIn("<h1>Section 1<", self.get(path)[1])
        self.assertNotIn("maze_solved", (self.d / "maze.jsonl").read_text())

    def test_the_older_batch_number_is_needed(self):
        self.start()
        seen, path = {}, "/"
        for _ in range(3):
            page = self.get(path)[1]
            path = solve(page, seen)
        n, key = path.split("/")[2:]
        self.assertIn(f"<h1>Section {n}<", self.get(path)[1])
        self.assertIn("does not open", self.get(f"/handbook/{n}/{int(key) - seen[1]}")[1])

    def test_answers_are_different_for_each_visitor(self):
        self.start()
        path = solve(self.get("/")[1], {})
        self.assertIn("does not open", self.get(path, "127.0.0.2")[1])

    def test_a_plain_crawler_never_runs_out_of_links(self):
        self.start()
        todo, done = ["/"], set()
        while len(done) < 400:
            p = todo.pop(0)
            done.add(p)
            todo += [x for x in re.findall(r'href="([^"]+)"', self.get(p)[1]) if x not in done]
        self.assertGreater(len(set(todo)), 1500)

    def test_a_real_browser_is_refused_not_held(self):
        self.start()
        code, text = self.get("/", Accept_Language="en-US", Sec_Fetch_Mode="navigate")
        self.assertEqual(code, 403)
        self.assertIn("contact the site owner", text)

    def test_waits_grow_and_then_level_off(self):
        m = self.start(delay=1.0, longest=8.0)
        waits = [m.wait("x") for _ in range(400)]
        self.assertLess(waits[0], 1.1)
        self.assertEqual(waits, sorted(waits))
        self.assertEqual(waits[-1], 8.0)

    def test_daily_upload_limit_shortens_pages_but_never_ends_the_maze(self):
        self.start(max_mb_day=0)
        seen, path = {}, "/"
        for n in range(1, 30):
            page = self.get(path)[1]
            self.assertLess(len(page), 2000)
            path = solve(page, seen)
        self.assertEqual(len(seen), 29)


class GuardHolds(unittest.TestCase):
    def setUp(self):
        self.now = 1_800_000_000.0

    def scan(self, g, n):
        for i in range(n):
            g.learn({"ts": self.now + i / 50, "src": BAD, "method": "GET", "path": f"/x{i}", "query": "", "status": 404,
                     "ua": "curl/8", "accept": "", "header_names": [], "signals": []})

    def test_held_while_they_keep_asking_then_released(self):
        g = guard.Guard("full", maze=True, private=True, out=os.devnull, clock=lambda: self.now)
        self.scan(g, 150)
        self.assertEqual(g.people[BAD].level, 4)
        for _ in range(500):  # over 80 hours of steady requests
            self.assertEqual(g.decide(BAD), "divert")
            self.now += 600
        self.now += guard.HOLD
        self.assertEqual(g.decide(BAD), "allow")

    def test_without_the_option_nothing_changes(self):
        g = guard.Guard("full", decoy=True, private=True, out=os.devnull, clock=lambda: self.now)
        self.scan(g, 150)
        self.assertEqual(g.decide(BAD), "block")

    def test_watch_mode_still_touches_nothing(self):
        g = guard.Guard("watch", maze=True, private=True, out=os.devnull, clock=lambda: self.now)
        self.scan(g, 150)
        self.assertEqual(g.decide(BAD), "allow")


@unittest.skipUnless(CADDY, "set CADDY to run the web tests")
class ThroughCaddy(unittest.TestCase):
    """The unchanged guard/Caddyfile.example, with maze.py listening where the decoy would."""

    def setUp(self):
        self.d = d = Path(tempfile.mkdtemp())
        c = (ROOT / "guard/Caddyfile.example").read_text()
        for a, b in (("http://example.lan", "http://:27300"), ("127.0.0.1:9400", "127.0.0.1:27301"), ("127.0.0.1:3000", "127.0.0.1:27302"),
                     ("127.0.0.1:8099", "127.0.0.1:27303"), ("/var/log/caddy/access.log", str(d / "a.log")),
                     ("{\n\tservers", "{\n\tadmin off\n\tauto_https off\n\tservers")):
            self.assertIn(a, c)
            c = c.replace(a, b, 1) if a.startswith("{") else c.replace(a, b)
        (d / "Caddyfile").write_text(c)
        env = {**os.environ, "XDG_DATA_HOME": str(d), "XDG_CONFIG_HOME": str(d)}
        run = lambda *a: subprocess.Popen(a, env=env, cwd=d, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for f in ("a.log", "site.log"):
            (d / f).touch()
        self.procs = [run(sys.executable, str(ROOT / "tests/shop.py"), "27302", str(d / "site.log")),
                      run(sys.executable, str(ROOT / "maze.py"), "--port", "27303", "--delay", "0", "--trusted-proxy", "127.0.0.1/32"),
                      run(sys.executable, str(ROOT / "guard/guard.py"), "--log", "a.log", "--mode", "full", "--port", "27301", "--maze", "--delay", "0.1"),
                      run(CADDY, "run", "--config", "Caddyfile", "--adapter", "caddyfile")]
        time.sleep(2)

    def tearDown(self):
        for p in self.procs:
            p.terminate()
            p.wait()

    def get(self, path, visitor):
        c = http.client.HTTPConnection("127.0.0.1", 27300, timeout=15)
        c.request("GET", path, headers={"Cf-Connecting-Ip": visitor})
        t = c.getresponse().read().decode()
        c.close()
        return t

    def test_scanner_behind_the_tunnel_is_held_and_others_are_not(self):
        bad, good = "8.8.4.4", "9.9.9.9"
        for i in range(130):
            self.get(f"/nothing{i}", bad)
        time.sleep(1.5)
        before = len((self.d / "site.log").read_text())
        seen, path = {}, "/"
        for n in range(1, 41):
            page = self.get(path, bad)
            self.assertIn(f"<h1>Section {n}<", page)
            path = solve(page, seen)
        self.assertEqual(len((self.d / "site.log").read_text()), before)  # none of it reached the site
        self.assertIn("<title>Shop", self.get("/", good))
        self.assertEqual(json.loads((self.d / "maze.jsonl").read_text().splitlines()[-1])["src"], bad)

    def test_a_stopped_maze_does_not_let_them_back_onto_the_site(self):
        bad = "8.8.4.4"
        for i in range(130):
            self.get(f"/nothing{i}", bad)
        time.sleep(1.5)
        self.assertIn("<h1>Section 1<", self.get("/", bad))
        before = len((self.d / "site.log").read_text())
        self.procs[1].terminate()
        self.procs[1].wait()
        self.assertNotIn("<title>Shop", self.get("/", bad))
        self.assertEqual(len((self.d / "site.log").read_text()), before)
        self.assertIn("<title>Shop", self.get("/", "9.9.9.9"))


if __name__ == "__main__":
    unittest.main()
