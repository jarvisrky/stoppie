"""What is normal on THIS website. Read by guard.py and dash.py from site.json:

  {"normal": ["/api/chat", "/.within.website/"]}

A normal address never counts against a visitor, unless the request was refused or carried attack text.
An entry ending in / covers everything below it.
"""
import json
import os
from pathlib import Path

import behavior


class Site:
    def __init__(self, path=None):
        self.path, self.seen, self.paths = path and Path(path), None, ()

    def load(self):
        try:
            m = os.stat(self.path).st_mtime_ns if self.path else None
            if m != self.seen:
                self.paths = tuple(p for p in json.loads(self.path.read_text())["normal"] if ok(p))
                self.seen = m
        except FileNotFoundError:
            self.paths, self.seen = (), None
        except (OSError, ValueError, KeyError, TypeError):
            pass  # keep the last good copy
        return self.paths

    def covers(self, path: str) -> bool:
        return any(path == p or (p.endswith("/") and path.startswith(p)) for p in self.paths)

    def normal(self, e: dict) -> bool:
        text = behavior.unquote_plus(f"{e['path']}?{e.get('query', '')} {e.get('ua', '')}")
        return e["status"] < 400 and self.covers(e["path"]) and not behavior.atlas_map.PAYLOAD.search(text)

    def add(self, p: str):
        if not self.path or not ok(p):
            raise ValueError("that address can't be marked as normal")
        now = list(self.load())
        if p not in now:
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps({"normal": now + [p]}, indent=1) + "\n")
            os.replace(tmp, self.path)
        self.load()


def ok(p) -> bool:
    """A real address on the site, not everything, and never one that usually holds secrets."""
    return isinstance(p, str) and p.startswith("/") and 1 < len(p) <= 200 and "?" not in p and not behavior.atlas_map.SECRET_FILE.search(p) \
        and not behavior.atlas_map.AGENT_FILE.search(p)
