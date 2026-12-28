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
import evidence  # noqa: E402
import guard  # noqa: E402
import story  # noqa: E402
from normal import Site  # noqa: E402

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
                steps = [s["ts"] for s in d.full(r["id"])["story"]]
                self.assertTrue(steps, f.name)
                self.assertEqual(steps, sorted(steps), f.name)


class LikeHome(unittest.TestCase):
    """Recorded through real Caddy and Anubis, with a chat at /api/chat. See captures/like-home."""
    LOG = ROOT / "captures/like-home/access.log"

    def desk(self, normal=None):
        p = Path(tempfile.mkdtemp()) / "site.json"
        if normal:
            p.write_text(json.dumps({"normal": normal}))
        d = dash.Desk([self.LOG], site=Site(p))
        return d, {r["source"]: d.full(r["id"]) for r in d.queue()["rows"]}

    def test_the_list_carries_each_suspected_mitre_technique_once(self):
        d = dash.Desk([FULL / "hydra-03.jsonl", FULL / "nikto-02.jsonl"], TRAPS)
        for r in d.queue()["rows"]:
            ids = [(m["tactic"], m["id"]) for m in r["mitre"]]
            self.assertTrue(ids)
            self.assertEqual(len(ids), len(set(ids)))
            self.assertEqual({i for _, i in ids}, {t["technique"] or t["attack"] for t in d.full(r["id"])["techniques"]})
            self.assertTrue(all(m["url"].startswith("https://") and m["name"] for m in r["mitre"]))

    def test_a_real_probe_is_never_called_a_false_alarm(self):
        """A challenge page answers 200 to everything, so a browser-like probe can look well behaved."""
        t, asset = time.time(), "/assets/a.css"
        people = [line(t + n * 9 + k, p, ip=f"198.51.100.{n + 1}", Accept_Language="en") for n in range(5) for k, p in enumerate(["/", asset, "/api/chat"])]
        probe = [line(t + 60 + k, p, Accept_Language="en") for k, p in enumerate(["/", asset, "/api/chat", "/.env", "/.git/config"])]
        log = Path(tempfile.mkdtemp()) / "a.log"
        log.write_text("".join(people + probe))
        d = dash.Desk([log])
        rows = {r["source"]: r for r in d.queue()["rows"]}
        self.assertGreaterEqual(rows["203.0.113.9"]["level"], 2)
        self.assertFalse(rows["203.0.113.9"]["doubt"])
        self.assertTrue(rows["198.51.100.1"]["doubt"])

    def test_chat_visitors_are_marked_as_doubtful(self):
        c = self.desk()[1]
        for n in range(1, 6):
            v = c[f"198.51.100.{n}"]
            self.assertTrue(any(x["path"] == "/api/chat" for x in v["doubts"]))
            self.assertFalse(v["urgent"])

    def test_marking_the_chat_normal_clears_them_and_only_them(self):
        c = self.desk(["/api/chat"])[1]
        self.assertEqual({s for s, v in c.items() if v["level"] >= 2}, {"203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.4"})
        self.assertFalse(any(v["doubts"] for s, v in c.items() if s.startswith("203.0.113.")))

    def test_the_button_clears_visits_already_on_screen(self):
        d, before = self.desk()
        self.assertEqual(sum(v["level"] >= 2 for v in before.values()), 9)
        d.site.add("/api/chat")
        self.assertEqual(sum(r["level"] >= 2 for r in d.queue()["rows"]), 4)

    def test_same_steps_are_linked_and_others_are_not(self):
        c = self.desk()[1]
        self.assertEqual({x["source"] for x in c["203.0.113.1"]["linked"]}, {"203.0.113.2", "203.0.113.3"})
        self.assertEqual([s for s, v in c.items() if v["linked"] and not s.startswith("203.0.113.")], [])

    def test_challenge_page_is_not_called_a_leak(self):
        v = self.desk()[1]["203.0.113.1"]
        self.assertFalse(v["urgent"])
        self.assertIn("challenge", v["check"][0]["text"])

    def test_a_real_leak_is_still_urgent(self):
        t, d = time.time(), Path(tempfile.mkdtemp())
        (d / "a.log").write_text(self.LOG.read_text() + line(t, "/.env", 200, ip="1.1.1.1", size=311))
        k = dash.Desk([d / "a.log"])
        self.assertEqual([r["source"] for r in k.queue()["rows"] if r["urgent"]], ["1.1.1.1"])

    def test_attacks_on_a_normal_address_still_count(self):
        t, d = time.time(), Path(tempfile.mkdtemp())
        (d / "a.log").write_text("".join(line(t + n, "/api/chat?q=1%27%20or%201%3D1", 200) for n in range(4)))
        (d / "s.json").write_text('{"normal": ["/api/chat"]}')
        self.assertGreaterEqual(dash.Desk([d / "a.log"], site=Site(d / "s.json")).queue()["rows"][0]["level"], 3)

    def test_what_cannot_be_marked_normal(self):
        s = Site(Path(tempfile.mkdtemp()) / "s.json")
        for bad in ("/", "", "x", "/.env", "/a/.git/config", "/a?b", None, "/" + "a" * 300):
            self.assertRaises(ValueError, s.add, bad)


class Evidence(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.out = self.d / "e"
        self.new = evidence.save([LikeHome.LOG], self.out)

    def test_lines_are_exact_and_complete(self):
        want = [x for x in LikeHome.LOG.read_bytes().splitlines(True) if b'"client_ip":"203.0.113.4"' in x]
        f = next(r["file"] for r in self.new if r["source"] == "203.0.113.4")
        self.assertEqual((self.out / f).read_bytes(), b"".join(want))
        self.assertEqual(evidence.verify(self.out), [])
        self.assertEqual((self.out / f).stat().st_mode & 0o077, 0)

    def test_saving_twice_adds_nothing(self):
        self.assertEqual(evidence.save([LikeHome.LOG], self.out), [])

    def test_changes_are_noticed(self):
        m, f = self.out / "manifest.jsonl", self.out / self.new[1]["file"]
        good = f.read_bytes()
        f.write_bytes(good.replace(b"GET", b"PUT", 1))
        self.assertIn("was changed", evidence.verify(self.out)[0])
        f.write_bytes(good)
        rows = m.read_text().splitlines(True)
        m.write_text("".join(rows[:1] + rows[2:]))
        self.assertTrue(evidence.verify(self.out))
        m.write_text("".join(rows))
        (self.out / "2026-01-01").mkdir()
        (self.out / "2026-01-01/extra.log").write_text("x")
        self.assertIn("not in the manifest", evidence.verify(self.out)[0])

    def test_forgetting_on_purpose_is_recorded(self):
        self.assertEqual(evidence.forget(self.out, 0.0000001), len(self.new))
        self.assertEqual(evidence.verify(self.out), [])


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

    def test_normal_and_evidence_buttons(self):
        d = self.srv.desk
        d.site, d.evidence_dir = Site(self.d / "site.json"), self.d / "ev"
        i = json.loads(self.ask("/api/queue")[1])["rows"][0]["id"]
        self.assertEqual(json.loads(self.ask(f"/api/evidence/{i}", {})[1])["lines"], 30)
        self.assertEqual(evidence.verify(self.d / "ev"), [])
        self.assertEqual(self.ask("/api/normal", {"path": "/api/chat"})[0].status, 200)
        self.assertEqual(self.ask("/api/normal", {"path": "/.env"})[0].status, 400)
        self.assertEqual(json.loads((self.d / "site.json").read_text()), {"normal": ["/api/chat"]})

    def test_bad_requests(self):
        for b in ({"do": "block", "who": "0.0.0.0/0"}, {"do": "block", "who": "x; rm"}, {"do": "zap", "who": "1.1.1.1"}, {"do": "block", "who": "1.1.1.1", "hours": "nan"}, [], "x", None and {}):
            if b is not None:
                self.assertEqual(self.ask("/api/rule", b)[0].status, 400, b)
        self.assertEqual(self.ask("/api/case/../../etc/passwd")[0].status, 404)
        self.assertEqual(self.ask("/api/case/000000000000", {"status": "closed"})[0].status, 400)


if __name__ == "__main__":
    unittest.main()
