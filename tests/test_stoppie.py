"""Starts the real decoy on localhost and sends it real requests. No mocked traffic."""
import http.client
import json
import socket
import struct
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from urllib.parse import urlencode

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import atlas_map  # noqa: E402
import atlas_update  # noqa: E402
import detect  # noqa: E402
import honeypot  # noqa: E402
import score  # noqa: E402


class Live(unittest.TestCase):
    trusted = ()

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.log = self.tmp / "e.jsonl"
        self.srv = honeypot.Decoy(("127.0.0.1", 0), honeypot.EventLog(self.log, 5),
                                  honeypot.load_secret(self.tmp / "s"), self.trusted)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()

    def req(self, path, method="GET", body=None, src="127.0.0.9", **headers):
        c = http.client.HTTPConnection("127.0.0.1", self.srv.server_port, source_address=(src, 0), timeout=5)
        c.request(method, path, body, {k.replace("_", "-"): v for k, v in headers.items()})
        r = c.getresponse()
        text = r.read().decode()
        c.close()
        return r.status, text

    def events(self):
        return detect.load(self.log)

    def test_following_hints_is_adaptive(self):
        key = json.loads(self.req("/api/v1/orders")[1])["value"]
        region = json.loads(self.req("/api/v1/orders", X_Client_Key=key)[1])["valid"][0]
        self.assertEqual(self.req(f"/api/v1/orders?region={region}", X_Client_Key=key)[0], 200)
        self.assertEqual(detect.judge(self.events())["verdict"], "adaptive intruder (AI or person)")

    def test_bait_is_tied_to_one_visitor(self):
        key = json.loads(self.req("/api/v1/orders")[1])["value"]
        self.assertEqual(self.req("/api/v1/orders", src="127.0.0.10", X_Client_Key=key)[0], 400)

    def test_login_never_succeeds_and_password_is_not_logged(self):
        pw = self.req("/internal/backup.conf")[1].split("password=")[1].strip()
        for p in (pw, "someone-elses-real-password"):
            status, _ = self.req("/login", "POST", urlencode({"user": "a", "password": p}),
                                 Content_Type="application/x-www-form-urlencoded")
            self.assertEqual(status, 401)
        raw = self.log.read_text()
        self.assertNotIn(pw, raw)
        self.assertNotIn("someone-elses", raw)
        self.assertEqual([("bait_login" in e["signals"]) for e in self.events()[1:]], [True, False])

    def test_forged_address_and_anubis_headers_ignored(self):
        self.req("/", X_Real_IP="203.0.113.7", X_Anubis_Action="ALLOW")
        e = self.events()[0]
        self.assertEqual(e["src"], "127.0.0.9")
        self.assertNotIn("anubis", e)

    def test_log_injection_stays_one_line(self):
        self.req("/%0a{}", User_Agent='x"} \\n{"src":"forged"')
        self.assertEqual(len(self.log.read_text().splitlines()), 1)

    def test_hanging_up_early_is_still_logged(self):
        s = socket.create_connection(("127.0.0.1", self.srv.server_port))
        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        s.sendall(b"GET /internal/ HTTP/1.1\r\nHost: x\r\n\r\n")
        s.close()
        for _ in range(50):
            if self.log.exists() and self.log.stat().st_size:
                break
            time.sleep(0.05)
        self.assertEqual(self.events()[0]["path"], "/internal/")

    def test_oversized_and_bad_bodies(self):
        self.assertEqual(self.req("/login", "POST", None, Content_Length="999999")[0], 401)
        self.assertEqual(self.req("/login", "POST", None, Content_Length="nope")[0], 401)
        self.assertEqual(self.req("/")[0], 200)

    def test_approved_list_and_fake_label(self):
        self.req("/", User_Agent="ARTEX-Assessment/1.0 (engagement=LAB-1)")
        s = self.events()
        self.assertIn("not on the approved list", " ".join(detect.judge(s)["why"]))
        rule = {"name": "LAB-1", "source": "127.0.0.9/32", "start": "2020-01-01T00:00:00Z", "end": "2100-01-01T00:00:00Z"}
        self.assertTrue(detect.judge(s, [rule])["verdict"].startswith("approved test"))
        rule["end"] = "2020-01-02T00:00:00Z"
        self.assertFalse(detect.judge(s, [rule])["verdict"].startswith("approved test"))


class BehindProxy(Live):
    trusted = ("127.0.0.0/8",)

    def test_forged_address_and_anubis_headers_ignored(self):
        self.req("/", X_Real_IP="203.0.113.7", X_Anubis_Action="ALLOW")
        e = self.events()[0]
        self.assertEqual((e["src"], e["anubis"]["Action"]), ("203.0.113.7", "ALLOW"))


class RecordedCaptures(unittest.TestCase):
    def test_real_capture(self):
        got = {r["source"]: r["verdict"] for r in
               map(detect.judge, detect.sessions(detect.load(ROOT / "captures" / "round1" / "direct.jsonl")))}
        self.assertEqual(got, {
            "127.0.0.1": "browser, nothing suspicious", "127.0.0.20": "adaptive intruder (AI or person)",
            "127.0.0.21": "likely AI agent", "127.0.0.30": "basic bot or scanner",
            "127.0.0.40": "not enough evidence"})

    def test_round2_verdicts_match_the_published_table(self):
        folder = ROOT / "captures" / "round2"
        for name, want in json.loads((folder / "labels.json").read_text()).items():
            if not name.startswith("_"):
                got = [detect.judge(s)["verdict"] for s in detect.sessions(detect.load(folder / f"{name}.jsonl"))]
                self.assertEqual(got, [want["verdict"]], name)

    def test_round4_matches_the_published_rates(self):
        rows = score.score(ROOT / "captures" / "round4")
        flagged = {g: [r["flagged"] for r in rows if r["group"] == g] for g in ("attack", "harmless", "gray")}
        self.assertEqual({g: (sum(f), len(f)) for g, f in flagged.items()},
                         {"attack": (68, 70), "harmless": (0, 70), "gray": (10, 10)})


class Atlas(unittest.TestCase):
    def ids(self, file, src=None):
        out = {}
        for s in detect.sessions(detect.load(ROOT / "captures" / file)):
            if src in (None, s[0]["src"]):
                out.update({t["technique"] or t["attack"]: t for t in atlas_map.suspect(s)["techniques"]})
        return out

    def test_mapping_matches_the_installed_release(self):
        self.assertEqual(atlas_update.check_rules(atlas_map.DB), [])

    def test_a_renamed_or_missing_technique_is_caught(self):
        db = json.loads(json.dumps(atlas_map.DB))
        db["techniques"]["AML.T0117"]["name"] = "Something Else"
        del db["techniques"]["AML.T0055"]
        self.assertEqual(len(atlas_update.check_rules(db)), 3)

    def test_agent_that_used_the_bait(self):
        got = self.ids("round1/direct.jsonl", "127.0.0.20")
        self.assertEqual(set(got), {"AML.T0117", "AML.T0003", "AML.T0055", "AML.T0012"})
        self.assertEqual(got["AML.T0117"]["confidence"], "low")  # a person could do the same

    def test_nikto_payloads(self):
        self.assertIn("AML.T0049", self.ids("round2/nikto.jsonl"))

    def test_wide_word_list(self):
        self.assertLessEqual({"AML.T0006", "AML.T0006.002", "AML.T0084", "AML.T0055"}, set(self.ids("round2/dirsearch.jsonl")))

    def test_unflagged_visitors_get_no_technique(self):
        for r in score.score(ROOT / "captures" / "round4"):
            if not r["flagged"]:
                self.assertEqual(self.ids(f"round4/{r['id']}.jsonl"), {}, r["id"])

    def test_mapping_never_changes_the_verdict(self):
        for f in sorted((ROOT / "captures").glob("round*/*.jsonl")):
            for s in detect.sessions(detect.load(f)):
                self.assertEqual(atlas_map.suspect(s)["verdict"], detect.judge(s)["verdict"])


if __name__ == "__main__":
    unittest.main()
