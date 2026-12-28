"""Score a guard round.  python3 guard/score_guard.py captures/round6/watch   (or .../full)"""
import json, sys
from collections import Counter, defaultdict
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "guard"), str(ROOT)]
import behavior, score
RIGHT = {"nikto": {"scanner"}, "dirsearch": {"scanner"}, "guess-disguised": {"scanner"}, "sqlmap": {"scanner", "attack attempts"}, "hydra": {"password guessing"}, "harvester": {"data harvesting"}}
O = Path(sys.argv[1]); c = defaultdict(Counter); g = Counter(); bad = []; sent = Counter(); got = Counter()
for x in json.loads((O / "plan.json").read_text()):
    d = O / f"{x['id']}.done"
    if not d.exists(): continue
    m = json.loads(d.read_text()); evs = [e for l in open(O / f"{x['id']}.jsonl") if (e := behavior.from_caddy(l, ("/staff-archive/",)))]
    if not evs: bad.append((x["id"], "NO TRAFFIC", m)); continue
    ds = [json.loads(l) for l in open(O / f"{x['id']}.decisions")] if (O / f"{x['id']}.decisions").exists() else []
    lv = max((behavior.LEVELS.index(r["level"]) for r in ds), default=0); last = ds[-1]["likely"] if ds else behavior.profile(evs)["likely"]
    f = lv >= 2; c[x["kind"]][(last, lv)] += 1; g[x["group"], "n"] += 1; g[x["group"], "flag"] += f; sent[x["kind"]] += m["sent"]; got[x["kind"]] += m["reached_site"]
    if x["group"] == "attack": g["right", "n"] += 1; g["right", "flag"] += last in RIGHT[x["kind"]] and f
    if (x["group"] == "attack") != f and x["group"] != "gray" or m["error"]: bad.append((x["id"], x["set"], last, lv, m))
for k, v in c.items(): print(f"{k:16} sent {sent[k]:6} reached {got[k]:6}  ", dict(v))
for a in ("attack", "harmless", "gray", "right"):
    n, f = g[a, "n"], g[a, "flag"]
    if n: lo, hi = score.interval(f, n); print(f"{a}: {f}/{n} = {f/n:.0%} ({lo:.0%}-{hi:.0%})")
for b in bad: print("  !", b)
