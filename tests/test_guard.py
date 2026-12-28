"""Tests for Stoppie Guard. The web tests use the real Caddy: set CADDY=/path/to/caddy, or they are skipped."""
import http.client
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "guard"))
import behavior  # noqa: E402
import guard  # noqa: E402

CADDY = os.environ.get("CADDY") or shutil.which("caddy")
WEB = "8.8.8.8"  # a public address, used only as a label


def ev(ts, path="/x", status=404, src=WEB, **k):
    return {"ts": ts, "src": src, "method": "GET", "path": path, "query": "", "status": status, "ua": "curl/8", "accept": "*/*",
            "header_names": ["User-Agent"], "signals": [], **k}


class Decisions(unittest.TestCase):
    def setUp(self):
        self.now = 1000.0
        self.dir = Path(tempfile.mkdtemp())

    def make(self, mode, **k):
        return guard.Guard(mode, out=self.dir / "d.jsonl", overrides=self.dir / "o.json", clock=lambda: self.now, **k)

    def scan(self, g, n=30, src=WEB):
        for i in range(n):
            g.learn(ev(self.now + i / 10, f"/p{i}", src=src))
        self.now += n / 10 + 1

    def test_watch_never_acts(self):
        g = self.make("watch")
        self.scan(g, 200)
        self.assertEqual({g.decide(WEB) for _ in range(50)}, {"allow"})
        self.assertIn("scanner", (self.dir / "d.jsonl").read_text())

    def test_soft_limits_but_never_blocks(self):
        g = self.make("soft")
        self.scan(g, 200)
        got = [g.decide(WEB) for _ in range(30)]
        self.assertEqual((got.count("slow"), got.count("limit")), (guard.PER_MINUTE, 30 - guard.PER_MINUTE))

    def test_full_block_expires_and_grows(self):
        g = self.make("full")
        self.scan(g, 200)
        self.assertEqual(g.decide(WEB), "block")
        self.now += guard.FIRST_BLOCK + 5
        self.assertEqual(g.decide(WEB), "allow")
        self.scan(g, 200)
        self.now += guard.FIRST_BLOCK + 5
        self.assertEqual(g.decide(WEB), "block")  # the second block is longer

    def test_private_addresses_are_left_alone(self):
        g = self.make("full")
        self.scan(g, 200, "10.0.0.5")
        self.assertEqual(g.decide("10.0.0.5"), "allow")

    def test_a_person_can_overrule(self):
        g = self.make("full")
        self.scan(g, 200)
        ctl = lambda *a: subprocess.run([sys.executable, str(ROOT / "guard/guardctl.py"), *a, "--overrides", str(self.dir / "o.json")], check=True, stdout=subprocess.DEVNULL)
        old = time.time
        ctl("allow", WEB, "--hours", "1")
        g.clock = old
        self.assertEqual(g.decide(WEB), "allow")
        ctl("block", "9.9.9.0/24")
        self.assertEqual(g.decide("9.9.9.9"), "block")
        ctl("allow", "9.9.9.9")
        self.assertEqual(g.decide("9.9.9.9"), "allow")  # allow beats a wider block

    def test_broken_override_file_is_ignored(self):
        g = self.make("watch")
        (self.dir / "o.json").write_text("{not json")
        self.assertEqual(g.decide(WEB), "allow")

    def test_own_delays_do_not_look_like_thinking(self):
        s = [ev(i * 3, "/search", 400, query=f"q={i}'", acted=True) for i in range(12)]
        self.assertEqual(behavior.traits(s)["pauses"], 0)

    def test_bad_log_lines(self):
        for line in ("", "nope", "{}", '{"request":{}}', '{"request":{"uri":5},"ts":1}', "[]", "null"):
            self.assertIsNone(behavior.from_caddy(line))

    def test_real_agent_session(self):
        got = {r["source"]: r["likely"] for r in guard.look_back([ROOT / "captures/guard-hand/agent.jsonl"], ["/staff-archive/"])}
        self.assertEqual(got, {"127.0.0.60": "adaptive intruder (AI agent or person)", "127.0.0.61": "attack attempts"})


class Published(unittest.TestCase):
    def test_round6_matches_the_published_table(self):
        for mode in ("watch", "full"):
            out = subprocess.run([sys.executable, str(ROOT / "guard/score_guard.py"), str(ROOT / "captures/round6" / mode)], capture_output=True, text=True).stdout
            for line in ("attack: 56/60", "harmless: 0/70", "right: 56/60"):
                self.assertIn(line, out)


class OutsideRecordings(unittest.TestCase):
    def test_scanners_recorded_by_another_team(self):
        """ffuf, gobuster, dirb, nikto and sqlmap, with their names hidden. See captures/outside."""
        for row in (ROOT / "captures/outside/threatdefence-web-requests.jsonl").read_text().splitlines():
            r, s = json.loads(row), []
            for q in r["first"]:
                path, _, query = q["target"].partition("?")
                s.append({"ts": q["t"], "src": WEB, "method": q["method"], "path": path[:512], "query": query[:512],
                          "status": int(q["status"] or 0), "ua": "curl/8.5.0", "accept": "", "signals": []})
            self.assertGreaterEqual(behavior.profile(s)["level"], 3, r["tool"])


@unittest.skipUnless(CADDY, "set CADDY to run the web tests")
class ThroughCaddy(unittest.TestCase):
    """Uses guard/Caddyfile.example itself, with only addresses and paths swapped."""

    def setUp(self):
        self.d = d = Path(tempfile.mkdtemp())
        c = (ROOT / "guard/Caddyfile.example").read_text()
        for a, b in (("http://example.lan", "http://:27100"), ("127.0.0.1:9400", "127.0.0.1:27101"), ("127.0.0.1:3000", "127.0.0.1:27102"),
                     ("127.0.0.1:8099", "127.0.0.1:27103"), ("/var/log/caddy/access.log", str(d / "a.log"))):
            self.assertIn(a, c)
            c = c.replace(a, b)
        c = c.replace("{\n\tservers", "{\n\tadmin off\n\tauto_https off\n\tservers", 1)
        (d / "Caddyfile").write_text(c)
        env = {**os.environ, "XDG_DATA_HOME": str(d), "XDG_CONFIG_HOME": str(d)}
        run = lambda *a: subprocess.Popen(a, env=env, cwd=d, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        (d / "a.log").touch()
        (d / "site.log").touch()
        self.site = run(sys.executable, str(ROOT / "tests/shop.py"), "27102", str(d / "site.log"))
        self.decoy = run(sys.executable, str(ROOT / "honeypot.py"), "--port", "27103", "--log", str(d / "decoy.jsonl"), "--trusted-proxy", "127.0.0.1/32")
        self.guard = run(sys.executable, str(ROOT / "guard/guard.py"), "--log", "a.log", "--mode", "full", "--port", "27101", "--decoy", "--delay", "0.1",
                         "--trap", "/staff-archive/", "--include-private")
        self.caddy = run(CADDY, "run", "--config", "Caddyfile", "--adapter", "caddyfile")
        time.sleep(2)

    def tearDown(self):
        for p in (self.caddy, self.guard, self.decoy, self.site):
            p.terminate()
            p.wait()

    def req(self, path="/", src="127.0.0.9", method="GET", body=None, **h):
        c = http.client.HTTPConnection("127.0.0.1", 27100, source_address=(src, 0), timeout=15)
        c.request(method, path, body, {k.replace("_", "-"): v for k, v in h.items()})
        r = c.getresponse()
        t = r.read().decode()
        c.close()
        return r.status, re.findall("<title>(.*?)</title>", t)[:1], t

    def scan(self, src, n=30, **h):
        for i in range(n):
            self.req(f"/nothing{i}", src, **h)
        time.sleep(1.5)

    def test_scanner_goes_to_the_decoy_and_others_do_not(self):
        self.scan("127.0.0.9")
        self.assertEqual(self.req("/")[1], ["Northgate Supply"])
        self.assertEqual(self.req("/", "127.0.0.10")[1], ["Shop"])
        self.assertEqual(json.loads((self.d / "decoy.jsonl").read_text().splitlines()[-1])["src"], "127.0.0.9")

    def test_site_survives_the_guard_stopping(self):
        self.guard.terminate()
        self.guard.wait()
        self.assertEqual(self.req("/")[1], ["Shop"])
        self.assertIn("Sign-in failed", self.req("/login", method="POST", body="user=a&password=b", Content_Type="application/x-www-form-urlencoded")[2])

    def test_faked_headers_do_nothing(self):
        self.assertEqual(self.req("/", X_Stoppie_Action="divert")[1], ["Shop"])
        self.scan("127.0.0.9", X_Stoppie_IP="127.0.0.77", Cf_Connecting_Ip="127.0.0.78", X_Forwarded_For="127.0.0.79")
        self.assertEqual(self.req("/", X_Stoppie_Action="allow", X_Stoppie_IP="127.0.0.80")[1], ["Northgate Supply"])
        for innocent in ("127.0.0.77", "127.0.0.78", "127.0.0.79"):
            self.assertEqual(self.req("/", innocent)[1], ["Shop"])

    def test_visitors_behind_the_tunnel_are_told_apart(self):
        self.scan("127.0.0.1", Cf_Connecting_Ip="198.51.100.7")
        self.assertEqual(self.req("/", "127.0.0.1", Cf_Connecting_Ip="198.51.100.7")[1], ["Northgate Supply"])
        self.assertEqual(self.req("/", "127.0.0.1", Cf_Connecting_Ip="198.51.100.8")[1], ["Shop"])

    def test_passwords_are_not_recorded(self):
        self.req("/login", method="POST", body="user=a&password=hunter2secret", Content_Type="application/x-www-form-urlencoded", Authorization="Bearer topsecret", Cookie="s=topsecret")
        time.sleep(0.5)
        for f in self.d.glob("*.*l*"):
            self.assertNotIn("secret", f.read_text() if f.name != "tripwire.secret" else "", f.name)


if __name__ == "__main__":
    unittest.main()
