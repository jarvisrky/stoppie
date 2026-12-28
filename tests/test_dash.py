"""Tests for the triage desk. They use recorded sessions and a live server on this computer."""
import http.client
import json
import re
import sys
import tempfile
import threading
import time
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "guard"))
import dash  # noqa: E402
import guard  # noqa: E402
import story  # noqa: E402

FULL, WATCH = ROOT / "captures/round6/full", ROOT / "captures/round6/watch"
TRAPS = ["/staff-archive/"]


def line(ts, uri="/", status=200, ip="203.0.113.9", method="GET", size=500, **h):
    return json.dumps({"ts": ts, "status": status, "size": size, "request": {"remote_ip": ip, "client_ip": ip, "method": method, "uri": uri,
                       "headers": {k.replace("_", "-"): [v] for k, v in ({"User_Agent": "curl/8"} | h).items()}}}) + "\n"


class Desk(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.log = self.d / "a.log"
        self.log.write_text("")

    def desk(self):
        return dash.Desk([self.log], TRAPS, self.d / "dec.jsonl", self.d / "t.json", self.d / "o.json")

    def test_guard_delays_are_not_blamed_on_the_visitor(self):
        d = dash.Desk(sorted(FULL.glob("sqlmap-*.jsonl")), TRAPS)
        self.assertEqual({r["likely"] for r in d.queue()["rows"]} - {"attack attempts", "scanner"}, set())

    def test_harmless_visits_are_not_queued_and_attacks_are(self):
        for folder in (WATCH, FULL):
            groups = {p["id"]: p["group"] for p in json.loads((folder / "plan.json").read_text())}
            rows = dash.Desk([folder / f"{i}.jsonl" for i in groups], TRAPS).queue()["rows"]
            todo = [groups[r["label"]] for r in rows if r["level"] >= 2]
            self.assertEqual((todo.count("attack"), todo.count("harmless")), (56, 0))

    def test_clues_stay_quiet_on_harmless_visits(self):
        groups = {p["id"]: p["group"] for p in json.loads((WATCH / "plan.json").read_text())}
        rows = dash.Desk([WATCH / f"{i}.jsonl" for i in groups], TRAPS).queue()["rows"]
        self.assertEqual([r["label"] for r in rows if groups[r["label"]] == "harmless" and r["clues"]], [])

    def test_reader_clues(self):
        t = time.time()
        human = [line(t + n, p, ip="203.0.113.1", Referer="https://x/" + r) for n, (p, r) in enumerate([("/a", ""), ("/b", "a"), ("/c", "b"), ("/d", "c")])]
        agent = [line(t + 100 + n * 5, p) for n, p in enumerate(["/", "/a", "/b", "/c", "/d"])]
        self.log.write_text("".join(human + agent))
        d = self.desk()
        c = {r["source"]: d.full(r["id"])["clues"] for r in d.queue()["rows"]}
        self.assertTrue(any("Followed links" in x["name"] for x in c["203.0.113.9"]))
        self.assertEqual(c["203.0.113.1"], [])

    def test_a_different_sign_in_answer_is_urgent(self):
        t = time.time()
        rows = [line(t + n / 5, "/login", 200, method="POST") for n in range(20)]
        self.log.write_text("".join(rows))
        self.assertFalse(self.desk().queue()["rows"][0]["urgent"])
        self.log.write_text("".join(rows + [line(t + 5, "/login", 302, method="POST", size=0)]))
        self.assertTrue(self.desk().queue()["rows"][0]["urgent"])

    def test_growing_split_and_rotated_logs(self):
        d, t = self.desk(), time.time()
        a, b = line(t, "/one"), line(t + 1, "/two")
        self.log.write_text(a + b[:40])
        self.assertEqual(d.queue()["rows"][0]["requests"], 1)
        with open(self.log, "a") as f:
            f.write(b[40:] + "broken\n")
        q = d.queue()
        self.assertEqual((q["rows"][0]["requests"], q["unread"]), (2, 1))
        self.log.unlink()
        self.log.write_text(line(t + 2, "/three"))
        self.assertEqual(d.queue()["rows"][0]["requests"], 3)

    def test_notes_survive_a_restart(self):
        self.log.write_text(line(time.time()))
        d = self.desk()
        i = d.queue()["rows"][0]["id"]
        d.mark(i, {"status": "closed", "verdict": "harmless", "note": "my phone"})
        e = self.desk()
        e.queue()
        self.assertEqual((e.full(i)["status"], e.full(i)["note"]), ("closed", "my phone"))
        self.assertRaises(ValueError, d.mark, i, {"status": "<b>"})

    def test_every_recording_builds_a_case(self):
        for f in sorted(FULL.glob("*.jsonl")) + sorted(WATCH.glob("*.jsonl")):
            d = dash.Desk([f], TRAPS)
            for r in d.queue()["rows"]:
                self.assertTrue(d.full(r["id"])["story"], f.name)


class Web(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        (self.d / "a.log").write_text("".join(line(time.time() + n / 9, f"/p{n}?x=</script><img src=x onerror=alert(1)>", 404) for n in range(30)))
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), dash.Web)
        self.srv.daemon_threads, self.srv.token = True, "good-token"
        self.srv.desk = dash.Desk([self.d / "a.log"], TRAPS, self.d / "dec", self.d / "t.json", self.d / "o.json")
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()

    def ask(self, path, body=None, host=None, token="good-token"):
        c = http.client.HTTPConnection("127.0.0.1", self.srv.server_port, timeout=5)
        c.request("POST" if body is not None else "GET", path, body if body is None else json.dumps(body), {"Host": host or f"127.0.0.1:{self.srv.server_port}", "X-Token": token})
        r = c.getresponse()
        t = r.read().decode()
        c.close()
        return r, t

    def test_other_websites_cannot_use_it(self):
        self.assertEqual(self.ask("/", host="evil.example")[0].status, 403)
        self.assertEqual(self.ask("/", host="127.0.0.1.evil.example")[0].status, 403)
        self.assertEqual(self.ask("/api/queue", token="bad")[0].status, 403)
        self.assertEqual(self.ask("/api/rule", {"do": "allow", "who": "203.0.113.9"}, token="")[0].status, 403)
        self.assertFalse((self.d / "o.json").exists())

    def test_page_is_locked_down(self):
        r, t = self.ask("/")
        csp = r.getheader("Content-Security-Policy")
        self.assertIn("default-src 'none'", csp)
        self.assertNotIn("unsafe", csp)
        self.assertIn(re.search("nonce-([^']+)", csp)[1], t)
        self.assertNotIn("innerHTML", t)

    def test_attacker_text_cannot_break_out_of_a_snapshot(self):
        d = self.srv.desk
        q = d.queue()
        t = dash.page({"live": False, "queue": q, "cases": {r["id"]: d.full(r["id"]) for r in q["rows"]}}, "n").decode()
        self.assertIn("onerror", t)
        self.assertEqual(t.count("</script>"), 1)

    def test_block_button_reaches_the_guard(self):
        g = guard.Guard("watch", overrides=self.d / "o.json")
        self.assertEqual(g.decide("203.0.113.9"), "allow")
        self.assertEqual(self.ask("/api/rule", {"do": "block", "who": "203.0.113.9", "hours": 1})[0].status, 200)
        self.assertEqual(g.decide("203.0.113.9"), "block")
        self.ask("/api/rule", {"do": "clear", "who": "203.0.113.9"})
        self.assertEqual(g.decide("203.0.113.9"), "allow")

    def test_bad_requests(self):
        for b in ({"do": "block", "who": "0.0.0.0/0"}, {"do": "block", "who": "x; rm"}, {"do": "zap", "who": "1.1.1.1"}, {"do": "block", "who": "1.1.1.1", "hours": "nan"}, [], "x", None and {}):
            if b is not None:
                self.assertEqual(self.ask("/api/rule", b)[0].status, 400, b)
        self.assertEqual(self.ask("/api/case/../../etc/passwd")[0].status, 404)
        self.assertEqual(self.ask("/api/case/000000000000", {"status": "closed"})[0].status, 400)


if __name__ == "__main__":
    unittest.main()
