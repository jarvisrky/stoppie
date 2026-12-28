"""Optional: what do others say about this address? Runs only when you ask, for one flagged visit at a time.

  Spamhaus DROP and the Tor exit list are downloaded and compared here, so the visitor's address isn't sent anywhere.
  AbuseIPDB is asked about that one address, but only if you add a free key:
      printf %s 'YOUR_KEY' > abuseipdb.secret && chmod 600 abuseipdb.secret

A record elsewhere isn't proof, because addresses are shared and change hands. No record isn't a clean bill of health.
Nothing here changes what Stoppie flags. DROP data (c) The Spamhaus Project, https://www.spamhaus.org/drop/
"""
import ipaddress
import json
import os
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

DROP = {4: "https://www.spamhaus.org/drop/drop_v4.json", 6: "https://www.spamhaus.org/drop/drop_v6.json"}
TOR = "https://check.torproject.org/torbulkexitlist"
ABUSE = "https://api.abuseipdb.com/api/v2/check"
DAY, MOST = 86400, 20_000_000


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a):  # never carry the key or the address to another site
        return None


def fetch(url, headers=None) -> bytes:
    r = urllib.request.Request(url, headers={"User-Agent": "stoppie (+https://github.com/jarvisrky/stoppie)"} | (headers or {}))
    with urllib.request.build_opener(NoRedirect).open(r, timeout=10) as h:
        data = h.read(MOST + 1)
    if len(data) > MOST:
        raise ValueError("the answer was too big")
    return data


def public(source) -> bool:
    try:
        return ipaddress.ip_address(source).is_global
    except ValueError:
        return False


class Reputation:
    def __init__(self, folder="reputation", key_file="abuseipdb.secret"):
        self.folder, self.key_file, self.busy = Path(folder), Path(key_file), threading.Lock()

    def key(self) -> str:
        try:
            return self.key_file.read_text().strip()
        except (OSError, UnicodeDecodeError):
            return ""

    def offer(self) -> str:
        return "abuseipdb" if self.key() else "lists"

    def listed(self, name, url, good) -> tuple[str, str]:
        """A public list, downloaded at most once a day. If a download fails, an older copy still counts, with its date."""
        f = self.folder / name
        age = time.time() - f.stat().st_mtime if f.exists() else None
        if age is None or age > DAY:
            try:
                data = fetch(url)
                if not good(data.decode()):
                    raise ValueError("not a list")
                self.folder.mkdir(mode=0o700, parents=True, exist_ok=True)
                tmp = f.with_suffix(".tmp")
                tmp.write_bytes(data)
                os.replace(tmp, f)
                age = 0
            except (OSError, ValueError):
                if age is None:
                    raise
        return f.read_text(), "" if age <= DAY else f" This copy of the list is {age / DAY:.0f} days old."

    def drop(self, ip) -> dict:
        text, old = self.listed(f"drop_v{ip.version}.json", DROP[ip.version], lambda t: '"cidr"' in t)
        for line in text.splitlines():
            if line.strip():
                e = json.loads(line)
                if e.get("cidr") and ip in ipaddress.ip_network(e["cidr"]):
                    return {"hit": True, "text": f"In {e['cidr']}, a network Spamhaus lists as run or hijacked by criminals.{old}", "url": "https://www.spamhaus.org/drop/"}
        return {"hit": False, "text": f"Not in a listed criminal network.{old}", "url": ""}

    def tor(self, ip) -> dict:
        def lines(t):
            return {x.strip() for x in t.splitlines() if x.strip() and not x.startswith("#")}
        text, old = self.listed("tor_exits.txt", TOR, lambda t: any(public(x) for x in lines(t)))
        hit = str(ip) in lines(text)
        return {"hit": hit, "text": ("A Tor exit. Many people share this address, so blocking it blocks all of them." if hit else "Not on the Tor exit list.") + old, "url": ""}

    def abuse(self, ip, key) -> dict:
        try:
            d = json.loads(fetch(ABUSE + "?" + urllib.parse.urlencode({"ipAddress": str(ip), "maxAgeInDays": 90}), {"Key": key, "Accept": "application/json"}))["data"]
        except urllib.error.HTTPError as e:
            raise ValueError({401: "AbuseIPDB didn't accept the key", 429: "today's free lookups are used up"}.get(e.code, f"AbuseIPDB answered {e.code}")) from None
        n, who, score = int(d["totalReports"]), int(d.get("numDistinctUsers") or 0), int(d["abuseConfidenceScore"])
        net = ", ".join(str(x)[:80] for x in (d.get("isp"), d.get("usageType"), d.get("countryCode")) if x)
        text = f"Reported {n:,} time{'s' * (n != 1)} by {who:,} {'people' if who != 1 else 'person'} in 90 days. Abuse score {score} of 100." if n else "No reports in 90 days."
        return {"hit": n > 0, "text": text + (f" Network: {net}." if net else ""), "url": f"https://www.abuseipdb.com/check/{ip}"}

    def check(self, source) -> dict:
        if not public(source):
            raise ValueError("this is a private or test address, so there is nothing to look up")
        ip, key = ipaddress.ip_address(source), self.key()
        jobs = [("Spamhaus DROP", lambda: self.drop(ip)), ("Tor", lambda: self.tor(ip))]
        if key:
            jobs.insert(0, ("AbuseIPDB", lambda: self.abuse(ip, key)))
        out = []
        with self.busy:
            for name, job in jobs:
                try:
                    out.append({"name": name} | job())
                except (OSError, ValueError, KeyError, TypeError) as e:
                    why = str(e) if type(e) is ValueError and name == "AbuseIPDB" else "it couldn't be reached or its answer made no sense"
                    out.append({"name": name, "hit": None, "text": f"No answer: {why}.", "url": ""})
        return {"at": time.time(), "items": out}
