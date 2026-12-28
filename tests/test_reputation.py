"""Tests for the optional reputation check. The three services are played by a small server on this computer:
the answers follow their documented formats, and nothing here goes out to the internet."""
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "guard"))
import dash  # noqa: E402
import reputation  # noqa: E402

IP = "9.9.9.9"  # any public address will do: it is only ever sent to the stand-in


class Stand(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        s = self.server
        u = urlsplit(self.path)
        s.seen.append((u.path, parse_qs(u.query), self.headers.get("Key")))
        code, body = s.say.get(u.path, (404, ""))
        self.send_response(code)
        if code == 302:
            self.send_header("Location", body)
            body = ""
        self.end_headers()
        self.wfile.write(body.encode())


class Reputation(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), Stand)
        self.srv.seen = []
        self.srv.say = {
            "/v4": (200, '{"cidr":"9.9.8.0/22","sblid":"SBL1","rir":"arin"}\n{"type":"metadata","timestamp":1,"copyright":"(c) The Spamhaus Project"}\n'),
            "/v6": (200, '{"cidr":"2a00:dead::/32","sblid":"SBL2","rir":"ripencc"}\n{"type":"metadata","timestamp":1}\n'),
            "/tor": (200, "9.9.9.9\n1.0.0.1\n"),
            "/abuse": (200, json.dumps({"data": {"ipAddress": IP, "isPublic": True, "isWhitelisted": None, "abuseConfidenceScore": 87, "countryCode": "US", "usageType": "Data Center/Web Hosting/Transit",
                                                 "isp": "<b>Example</b>", "isTor": True, "totalReports": 42, "numDistinctUsers": 12, "lastReportedAt": "2026-12-27T00:00:00+00:00"}}))}
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        at = f"http://127.0.0.1:{self.srv.server_port}"
        for k, v in {"DROP": {4: at + "/v4", 6: at + "/v6"}, "TOR": at + "/tor", "ABUSE": at + "/abuse"}.items():
            p = mock.patch.object(reputation, k, v)
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)
        self.key = self.d / "k.secret"
        self.rep = reputation.Reputation(self.d / "lists", self.key)

    def items(self, ip=IP):
        return {x["name"]: x for x in self.rep.check(ip)["items"]}

    def test_without_a_key_the_address_never_leaves(self):
        r = self.items()
        self.assertEqual(set(r), {"Spamhaus DROP", "Tor"})
        self.assertTrue(r["Spamhaus DROP"]["hit"] and r["Tor"]["hit"])
        self.assertNotIn(IP, json.dumps(self.srv.seen))

    def test_with_a_key_it_asks_about_that_one_address(self):
        self.key.write_text("sekrit\n")
        r = self.items()["AbuseIPDB"]
        self.assertIn("42 times by 12 people", r["text"])
        self.assertIn("87 of 100", r["text"])
        self.assertEqual([s for s in self.srv.seen if s[2]], [("/abuse", {"ipAddress": [IP], "maxAgeInDays": ["90"]}, "sekrit")])

    def test_ordinary_address_and_ipv6(self):
        self.assertFalse(any(x["hit"] for x in self.items("8.8.4.4").values()))
        self.assertTrue(self.items("2a00:dead::1")["Spamhaus DROP"]["hit"])

    def test_lists_are_downloaded_once_a_day_and_an_old_copy_beats_none(self):
        self.items(), self.items()
        self.assertEqual([s[0] for s in self.srv.seen], ["/v4", "/tor"])
        for f in (self.d / "lists").iterdir():
            os.utime(f, (time.time() - 3 * 86400,) * 2)
        self.srv.say = {"/v4": (200, "<html>sorry</html>")}
        r = self.items()
        self.assertTrue(r["Tor"]["hit"] and r["Spamhaus DROP"]["hit"])
        self.assertIn("3 days old", r["Tor"]["text"])

    def test_failures_are_said_plainly_and_do_not_look_clean(self):
        self.key.write_text("k")
        for code, words in ((401, "didn't accept the key"), (429, "used up"), (500, "answered 500")):
            self.srv.say = {"/abuse": (code, "{}")}
            r = self.items()
            self.assertIn(words, r["AbuseIPDB"]["text"])
            self.assertEqual({x["hit"] for x in r.values()}, {None})

    def test_the_key_is_not_carried_to_another_site(self):
        self.key.write_text("sekrit")
        self.srv.say["/abuse"] = (302, f"http://127.0.0.1:{self.srv.server_port}/elsewhere")
        self.assertIsNone(self.items()["AbuseIPDB"]["hit"])
        self.assertNotIn("/elsewhere", [s[0] for s in self.srv.seen])

    def test_private_and_test_addresses_are_refused(self):
        for ip in ("10.1.2.3", "127.0.0.1", "203.0.113.9", "fe80::1", "nonsense"):
            with self.assertRaises(ValueError):
                self.rep.check(ip)
        self.assertEqual(self.srv.seen, [])

    def desk(self, ip, n):
        log = self.d / "a.log"
        log.write_text("".join(json.dumps({"ts": time.time() + k / 9, "status": 404, "size": 9, "request": {"client_ip": ip, "remote_ip": ip, "method": "GET", "uri": f"/p{k}", "headers": {"User-Agent": ["curl/8"]}}}) + "\n" for k in range(n)))
        d = dash.Desk([log], state=self.d / "t.json", rep=self.rep)
        return d, d.queue()["rows"][0]

    def test_only_flagged_public_visits_and_only_when_asked(self):
        d, r = self.desk(IP, 40)
        self.assertGreaterEqual(r["level"], 2)
        self.assertEqual(self.srv.seen, [])  # looking at the desk asks nobody
        before = d.full(r["id"])
        after = d.look_up(r["id"])
        self.assertEqual((before["lookup"], len(after["reputation"]["items"])), ("lists", 2))
        self.assertEqual([before[k] for k in ("level", "likely", "why", "status")], [after[k] for k in ("level", "likely", "why", "status")])
        d.mark(r["id"], {"note": "hm"})
        again = dash.Desk([self.d / "a.log"], state=self.d / "t.json", rep=self.rep)
        again.queue()
        self.assertEqual(again.full(r["id"])["reputation"], after["reputation"])
        for ip, n in ((IP, 2), ("203.0.113.9", 40)):
            d, r = self.desk(ip, n)
            self.assertEqual(d.full(r["id"])["lookup"], "")
            with self.assertRaises(ValueError):
                d.look_up(r["id"])


if __name__ == "__main__":
    unittest.main()
