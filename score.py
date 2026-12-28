#!/usr/bin/env python3
"""Score a folder of labeled captures: how many attackers were flagged, how many harmless visitors were.

The folder needs plan.json, a list of {"id", "kind", "group": "attack"|"harmless"|"gray"}, and one <id>.jsonl per visitor.
Run:  python3 score.py captures/round3
"""
import json
import math
import sys
from collections import Counter, defaultdict
from pathlib import Path

import detect

FLAGGED = ("basic bot or scanner", "suspicious, needs review", "adaptive intruder (AI or person)", "likely AI agent")


def interval(k, n, z=1.96):
    """95% Wilson range for a rate."""
    p, d = k / n, 1 + z * z / n
    mid, half = (p + z * z / (2 * n)) / d, z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0, mid - half), min(1, mid + half)


def score(folder: Path):
    rows = []
    for p in json.loads((folder / "plan.json").read_text()):
        log = folder / f"{p['id']}.jsonl"
        if not log.exists():
            continue
        got = [detect.judge(s)["verdict"] for s in detect.sessions(detect.load(log))]
        rows.append({**p, "verdict": got[0] if len(got) == 1 else " / ".join(got), "flagged": any(g in FLAGGED for g in got)})
    return rows


if __name__ == "__main__":
    rows = score(Path(sys.argv[1]))
    kinds = defaultdict(list)
    for r in rows:
        kinds[(r["group"], r["kind"])].append(r)
    for (group, kind), rs in sorted(kinds.items()):
        c = Counter(r["verdict"] for r in rs)
        print(f"{group:9}{kind:17}{sum(r['flagged'] for r in rs):3} of {len(rs):3} flagged   " + "; ".join(f"{v} x{k}" for v, k in c.most_common()))
    for group in ("attack", "harmless"):
        g = [r for r in rows if r["group"] == group]
        if g:
            k = sum(r["flagged"] for r in g)
            lo, hi = interval(k, len(g))
            print(f"\n{group}: {k} of {len(g)} flagged = {k / len(g):.0%} (95% range {lo:.0%} to {hi:.0%})", end="")
    print()
