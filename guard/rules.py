"""A person's own allow and block rules. Shared by guardctl.py and dash.py; guard.py reads the file."""
import ipaddress
import json
import os
import time
from pathlib import Path


def load(path: Path) -> dict:
    rules = json.loads(path.read_text()) if path.exists() else {}
    return {k: r for k, r in rules.items() if r["until"] > time.time()}


def change(path: Path, do: str, who: str, hours: float = 1) -> str:
    net = ipaddress.ip_network(who, strict=False)
    if do not in ("allow", "block", "clear"):
        raise ValueError("unknown action")
    if do == "block" and net.num_addresses > 256:
        raise ValueError("that range is too wide to block from here")
    if not 0 < hours <= 24 * 366:
        raise ValueError("hours must be between 0 and one year")
    rules = load(path)
    rules.pop(str(net), None)
    if do != "clear":
        rules[str(net)] = {"do": do, "until": time.time() + hours * 3600}
    rules = dict(sorted(rules.items(), key=lambda kv: kv[1]["do"] != "allow"))  # allow always wins
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(rules, indent=1))
    os.replace(tmp, path)
    return str(net)
