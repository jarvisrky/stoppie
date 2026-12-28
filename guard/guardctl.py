#!/usr/bin/env python3
"""Overrule Stoppie Guard.

  python3 guard/guardctl.py list
  python3 guard/guardctl.py allow 203.0.113.7 --hours 24     # address or range; beats every other rule
  python3 guard/guardctl.py block 203.0.113.7 --hours 1
  python3 guard/guardctl.py clear 203.0.113.7
"""
import argparse
import time
from pathlib import Path

import rules

p = argparse.ArgumentParser(description="Overrule Stoppie Guard.")
p.add_argument("do", choices=("list", "allow", "block", "clear"))
p.add_argument("who", nargs="?")
p.add_argument("--hours", type=float, default=1)
p.add_argument("--overrides", type=Path, default=Path("overrides.json"))
a = p.parse_args()
if a.do == "list":
    for k, r in rules.load(a.overrides).items():
        print(f"{r['do']:6} {k:20} until {time.strftime('%Y-%m-%d %H:%M', time.localtime(r['until']))}")
elif not a.who:
    p.error("give an address or range")
else:
    try:
        print(f"{a.do}: {rules.change(a.overrides, a.do, a.who, a.hours)}")
    except ValueError as e:
        p.error(str(e))
