"""Tests for the fake areas. They start the real program, and a real Caddy if CADDY=/path/to/caddy is set."""
import base64
import http.client
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "guard"), str(ROOT / "traps")]
import dash  # noqa: E402
import traps  # noqa: E402
from honeypot import EventLog  # noqa: E402

A, B = "203.0.113.5", "198.51.100.7"


def ask(port, path, method="GET", body=None, ip=None, host="localhost", **h):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    h = {k.replace("_", "-"): v for k, v in h.items()} | ({"X-Real-IP": ip} if ip else {}) | {"Host": host}
    c.request(method, path, body, h)
    r = c.getresponse()
    t = r.read().decode("utf-8", "replace")
    c.close()
    return r, t


class Base(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.log = self.d / "traps.jsonl"
        self.start()

    def start(self, groups=tuple(traps.PATHS)):
        self.srv = traps.Traps(("127.0.0.1", 0), EventLog(self.log, 100), b"k" * 32, ["127.0.0.1/32"], groups)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.port = self.srv.server_port

    def stop(self):
        self.srv.shutdown()
        self.srv.server_close()

    def tearDown(self):
        self.stop()

    def events(self):
        return [json.loads(x) for x in self.log.read_text().splitlines()]

    def planted(self, ip=A, path="/.env"):
        return re.search(r"DB_PASSWORD=(\w{20})", ask(self.port, path, ip=ip)[1])[1]


class Traps(Base):
    def test_every_listed_address_answers_and_nothing_else_does(self):
        for ps in traps.PATHS.values():
            for p in ps:
                self.assertIn(ask(self.port, p.replace("*", "x"), ip=A)[0].status, (200, 302, 401, 405), p)
        for p in ("/", "/about", "/api/chat", "/.environment", "/wp-content/x", "/wp-administrator", "/v1/modelsx", "/%00"):
            self.assertEqual(ask(self.port, p, ip=A)[0].status, 404, p)

    def test_odd_spellings_and_methods(self):
        for p in ("//wp-login.php", "/WP-Login.php", "/%77p-login.php", "/.ENV"):
            self.assertEqual(ask(self.port, p, ip=A)[0].status, 200, p)
        self.assertEqual(ask(self.port, "/.env", "HEAD", ip=A)[1], "")
        self.assertEqual(ask(self.port, "/wp-login.php", "POST", "x" * 40_000, ip=A)[0].status, 200)

    def test_nobody_is_ever_signed_in(self):
        pw = self.planted()
        for body in ("log=admin&pwd=admin", f"log={traps.USER}&pwd={pw}"):
            r, t = ask(self.port, "/wp-login.php", "POST", body, ip=A)
            self.assertIn("incorrect", t)
            self.assertIsNone(r.getheader("Set-Cookie"))

    def test_typed_passwords_are_never_saved(self):
        secret = "MyRealPassw0rdIsLong"  # 20 characters, the same shape as a planted one
        self.assertEqual(len(secret), 20)
        basic = base64.b64encode(f"me:{secret}".encode()).decode()
        ask(self.port, f"/wp-login.php?pwd={secret}", "POST", f"log=me@example.com&pwd={secret}", ip=A, Authorization="Basic " + basic)
        ask(self.port, "/xmlrpc.php", "POST", f"<string>{secret}</string>", ip=A)
        ask(self.port, "/mcp", "POST", "{}", ip=A, Authorization="Bearer " + secret)
        t = self.log.read_text()
        for x in (secret, basic, "me@example.com"):
            self.assertNotIn(x, t)
        self.assertNotIn("bait_login", t)

    def test_planted_passwords_differ_and_are_not_in_the_log(self):
        got = {self.planted(A), self.planted(B), self.planted(A, "/.env.local")}
        self.assertEqual(len(got), 3)
        self.assertEqual(self.planted(A), self.planted(A))
        for pw in got:
            self.assertNotIn(pw, self.log.read_text())

    def test_a_used_password_is_noticed_wherever_it_is_sent(self):
        pw = self.planted()
        basic = base64.b64encode(f"deploy:{pw}".encode()).decode()
        for how in (dict(path="/wp-login.php", method="POST", body=f"log=x&pwd={pw}"), dict(path="/phpmyadmin/", method="POST", body=f"pma_password={pw}"),
                    dict(path="/xmlrpc.php", method="POST", body=f"<value><string>{pw}</string></value>"), dict(path="/.git/config", Authorization="Basic " + basic),
                    dict(path="/v1/chat/completions", method="POST", body="{}", Authorization="Bearer " + pw), dict(path=f"/wp-login.php?p={pw}")):
            ask(self.port, ip=A, **how)
            e = self.events()[-1]
            self.assertIn("bait_login", e["signals"], how["path"])
            self.assertEqual((e["planted_for"], e["planted_in"]), (A, "/.env"))

    def test_another_address_using_it_is_linked_even_after_a_restart(self):
        pw = self.planted(A)
        self.stop()
        self.start()
        ask(self.port, "/wp-login.php", "POST", f"pwd={pw}", ip=B)
        e = self.events()[-1]
        self.assertEqual((e["src"], e["planted_for"]), (B, A))

    def test_groups_can_be_left_out(self):
        self.stop()
        self.start(["secrets"])
        self.assertEqual(ask(self.port, "/.env", ip=A)[0].status, 200)
        self.assertEqual(ask(self.port, "/wp-login.php", ip=A)[0].status, 404)
        self.assertNotIn("wp-login", traps.caddy("t:1", ["secrets"]))

    def test_pages_ask_search_engines_to_stay_away_and_name_no_brand(self):
        for p in ("/wp-login.php", "/phpmyadmin/"):
            r, t = ask(self.port, p, ip=A)
            self.assertIn("noindex", r.getheader("X-Robots-Tag"))
            self.assertNotRegex(t.lower(), "wordpress|phpmyadmin|<img|<script")


class Site(BaseHTTPRequestHandler):
    """A site behind a challenge page: it answers 200 to everything, as Anubis does."""
    def log_message(self, *a):
        pass

    def do_GET(self):
        n = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(n)
        b = b"body{}" if self.path.endswith(".css") else b"<title>real site</title>" + b"x" * 900
        self.send_response(200)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    do_POST = do_GET


def free():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@unittest.skipUnless(os.environ.get("CADDY"), "set CADDY=/path/to/caddy")
class BehindCaddy(Base):
    def setUp(self):
        super().setUp()
        self.site = ThreadingHTTPServer(("127.0.0.1", 0), Site)
        threading.Thread(target=self.site.serve_forever, daemon=True).start()
        self.web, self.access = free(), self.d / "access.log"
        block = traps.caddy(f"127.0.0.1:{self.port}").replace("\n", "\n\t")
        (self.d / "Caddyfile").write_text(f"""{{
	admin off
	servers {{
		trusted_proxies static 127.0.0.1/32
		client_ip_headers CF-Connecting-IP
	}}
}}
http://localhost:{self.web} {{
	log {{
		output file {self.access}
		format json
	}}
	{block}
	handle /api/chat {{
		respond "chat"
	}}
	handle {{
		reverse_proxy 127.0.0.1:{self.site.server_port}
	}}
}}
""")
        self.caddy = subprocess.Popen([os.environ["CADDY"], "run", "--config", str(self.d / "Caddyfile")], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(100):
            try:
                ask(self.web, "/up")
                break
            except OSError:
                time.sleep(0.05)

    def tearDown(self):
        self.caddy.terminate()
        self.caddy.wait()
        self.site.shutdown()
        self.site.server_close()
        super().tearDown()

    def go(self, path, ip, method="GET", body=None, **h):
        return ask(self.web, path, method, body, host=f"localhost:{self.web}", CF_Connecting_IP=ip, **h)

    def desk(self, with_log=True):
        time.sleep(0.3)
        d = dash.Desk([self.access], trap_log=self.log if with_log else None)
        return {r["source"]: d.full(r["id"]) | {"row": r} for r in d.queue()["rows"]}

    def test_only_trap_addresses_leave_the_real_site(self):
        for ps in traps.PATHS.values():
            for p in ps:
                self.assertNotIn("real site", self.go(p.replace("*", "x"), A)[1], p)
        for p in ("/", "/about", "/blog/env", "/assets/a.css.map"):
            self.assertIn("real site", self.go(p, A)[1], p)
        self.assertEqual(self.go("/api/chat", A)[1], "chat")
        self.assertEqual({e["src"] for e in self.events()}, {A})

    def test_a_visitor_cannot_fake_its_address(self):
        self.go("/.env", A, X_Real_IP=B)
        self.assertEqual(self.events()[-1]["src"], A)

    def test_the_desk_knows_its_own_traps(self):
        for p in ("/.env", "/.git/config", "/wp-login.php"):
            self.go(p, A, User_Agent="curl/8")
        blind, sees = self.desk(False)[A], self.desk()[A]
        self.assertTrue(blind["urgent"])  # without the trap log, a real-looking secret file is alarming
        self.assertFalse(sees["urgent"])
        self.assertGreaterEqual(sees["level"], 2)
        self.assertIn("fake areas", " ".join(x["text"] for x in sees["check"]))
        self.assertFalse(sees["bait"])

    def test_a_used_password_stands_out_and_links_two_addresses(self):
        pw = re.search(r"DB_PASSWORD=(\w{20})", self.go("/.env", A, User_Agent="curl/8")[1])[1]
        self.go("/wp-login.php", B, "POST", f"log=site-editor&pwd={pw}", User_Agent="python-requests/2")
        for n in range(12):
            self.go(f"/nothing{n}", "192.0.2.4", User_Agent="curl/8")
        c = self.desk()
        self.assertGreaterEqual(c[B]["level"], 3)
        self.assertTrue(c[B]["bait"])
        self.assertIn(A, c[B]["check"][0]["text"])
        self.assertIn("AML.T0012", {t["technique"] for t in c[B]["techniques"]})
        self.assertIn("Used a password we planted", [s["text"] for s in c[B]["story"]])
        self.assertNotIn(pw, json.dumps(c))

    def test_ordinary_visitors_are_not_flagged(self):
        for p in ("/", "/a.css", "/about", "/api/chat"):
            self.go(p, "192.0.2.9", User_Agent="Mozilla/5.0 Firefox/140", Accept_Language="en")
        self.assertLess(self.desk()["192.0.2.9"]["level"], 3)
        self.assertEqual(self.log.exists() and self.log.read_text(), False)


if __name__ == "__main__":
    unittest.main()
