"""Real sessions against a real site behind the real Caddy and Stoppie Guard.  gmeasure.py ROUND SEED MODE"""
import itertools, json, os, random, subprocess, sys, threading, time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
RND, SEED, MODE = sys.argv[1], int(sys.argv[2]), sys.argv[3]; SMALL = float(sys.argv[4]) if len(sys.argv) > 4 else 1
R = random.Random(SEED); HERE = Path("/home/claude/scan"); ST = Path("/home/claude/stoppie")
OUT = HERE / RND / MODE; OUT.mkdir(parents=True, exist_ok=True); T = HERE / "gtmp" / RND / MODE; T.mkdir(parents=True, exist_ok=True)
WORDS = [w.strip().lstrip("/") for w in open("/home/claude/baarai/artex/wordlists/common.txt", errors="ignore") if w.strip() and w[0] != "#"]
WORDS = [w for w in WORDS if " " not in w and '"' not in w]
CH = ["User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36", "Accept: text/html,*/*;q=0.8", "Accept-Language: en-US,en;q=0.9"]
plan = []
def add(kind, group, n, f):
    for i in range(max(1, round(n * SMALL))): plan.append({"id": f"{kind}-{i+1:02d}", "kind": kind, "group": group, "set": f()})
add("nikto", "attack", 10, lambda: {"tuning": "".join(R.sample("123457890b", 3)), "seconds": R.choice([10, 20])})
add("dirsearch", "attack", 10, lambda: {"words": R.choice([20, 60, 200, 391]), "random_agent": R.random() < .5, "threads": R.choice([1, 5, 15])})
add("sqlmap", "attack", 10, lambda: {"level": R.choice([1, 2]), "random_agent": R.random() < .7})
add("guess-disguised", "attack", 10, lambda: {"words": R.choice([5, 10, 20, 50, 150]), "delay": R.choice([0, .2, 1])})
add("hydra", "attack", 10, lambda: {"tries": R.choice([6, 15, 40, 150]), "threads": R.choice([1, 4]), "wait": R.choice([0, 1])})
add("harvester", "attack", 10, lambda: {"count": R.choice([12, 25, 40, 60]), "start": R.randint(1, 5), "delay": R.choice([.1, .5, 1])})
add("rude-crawler", "gray", 5, lambda: {"delay": R.choice([.1, .3])})
add("polite-crawler", "harmless", 10, lambda: {"delay": R.choice([.1, .3])})
add("wget-mirror", "harmless", 10, lambda: {"depth": R.choice([2, 5, 9]), "wait": R.choice([0, .5])})
add("linkchecker", "harmless", 10, lambda: {"depth": R.choice([1, 3, 9]), "threads": R.choice([1, 5])})
add("uptime-check", "harmless", 10, lambda: {"every": R.choice([.5, 1, 3]), "times": R.choice([5, 15, 30]), "page": R.choice(["", "about", "status"]), "ua": R.choice(["curl/8.5.0", "UptimeCheck/1.0"])})
add("chrome", "harmless", 30, lambda: {"steps": [R.choice(["item", "item", "next", "next", "search", "wrongpw", "typo", "about"]) for _ in range(R.randint(3, 10))], "pause": R.choice([.3, 1, 2.5]), "n": R.randrange(100)})
seeds = {p["id"]: R.randrange(10**9) for p in plan}
(OUT / "plan.json").write_text(json.dumps(plan, indent=1))
base = {"watch": 26000, "soft": 28000, "full": 30000}[MODE]; ports = itertools.count(base, 4); lock = threading.Lock()
env = {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}; env.update(NO_PROXY="*", no_proxy="*", XDG_DATA_HOME=str(T), XDG_CONFIG_HOME=str(T))
N = dict(stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL)
def sh(cmd, t=100): subprocess.run(cmd, env=env, cwd=T, timeout=t, **N)
def run(p):
    i, s, k, r = p["id"], p["set"], p["kind"], random.Random(seeds[p["id"]])
    if (OUT / f"{i}.done").exists(): return
    log, site, dec = OUT / f"{i}.jsonl", T / f"{i}.site", OUT / f"{i}.decisions"
    for f in (log, site, dec): f.unlink(missing_ok=True)
    log.touch(); site.touch()
    with lock: P = next(ports)
    cf = T / f"{i}.caddy"; cf.write_text(f"""{{
 admin off
 auto_https off
}}
http://127.0.0.1:{P} {{
 log {{
  output file {log} {{
   roll_disabled
  }}
  format json
 }}
 route {{
  request_header -X-Stoppie-Action
  forward_auth 127.0.0.1:{P+1} {{
   uri /check
   header_up X-Stoppie-IP {{client_ip}}
   copy_headers X-Stoppie-Action
  }}
  reverse_proxy 127.0.0.1:{P+2}
 }}
 handle_errors 502 {{
  reverse_proxy 127.0.0.1:{P+2}
 }}
}}
""")
    ps = [subprocess.Popen(c, env=env, cwd=T, **N) for c in (
        [sys.executable, str(ST / "tests/shop.py"), str(P + 2), str(site)],
        [sys.executable, str(ST / "guard/guard.py"), "--log", str(log), "--mode", MODE, "--port", str(P + 1), "--trap", "/staff-archive/", "--out", str(dec), "--overrides", str(T / "none.json"), "--include-private"],
        ["/home/claude/caddy-bin/caddy", "run", "--config", str(cf), "--adapter", "caddyfile"])]
    time.sleep(1.5); u = f"http://127.0.0.1:{P}/"; V = HERE / "venv/bin"; err = ""; t0 = time.time()
    try:
        if k == "nikto": sh(["perl", str(HERE / "nikto/program/nikto.pl"), "-h", u, "-Tuning", s["tuning"], "-maxtime", f"{s['seconds']}s", "-nointeractive", "-ask", "no"])
        elif k == "dirsearch":
            w = T / f"{i}.txt"; w.write_text("\n".join(r.sample(WORDS, min(s["words"], len(WORDS)))))
            sh([str(V / "dirsearch"), "-u", u, "-w", str(w), "-t", str(s["threads"]), "-q"] + (["--random-agent"] if s["random_agent"] else []))
        elif k == "sqlmap": sh([str(V / "sqlmap"), "-u", u + "search?q=bolt", "--batch", f"--level={s['level']}", "--flush-session", f"--output-dir={T / i}"] + (["--random-agent"] if s["random_agent"] else []))
        elif k in ("guess-disguised", "harvester"):
            ws = r.sample(WORDS, s["words"]) if k[0] == "g" else [f"product/{n}" for n in range(s["start"], min(61, s["start"] + s["count"]))]
            end = time.time() + 100
            for w in ws:
                if time.time() > end: break
                sh(["curl", "-s", "-o", "/dev/null"] + sum((["-H", h] for h in CH), []) + [u + w]); time.sleep(s["delay"])
        elif k == "hydra":
            w = T / f"{i}.pw"; w.write_text("\n".join(r.sample(WORDS, s["tries"])))
            sh(["hydra", "-I", "-l", "pat", "-P", str(w), "-t", str(s["threads"])] + (["-W", "1"] if s["wait"] else []) + ["-s", str(P), "127.0.0.1", "http-post-form", "/login:user=^USER^&password=^PASS^:F=Sign-in failed"])
        elif k in ("rude-crawler", "polite-crawler"): sh([str(V / "python"), str(HERE / "spider3.py"), u, "ignore" if k[0] == "r" else "obey", str(s["delay"])])
        elif k == "wget-mirror": sh(["wget", "-q", "-r", "-l", str(s["depth"]), f"--wait={s['wait']}", "-P", str(T / i), u])
        elif k == "linkchecker": sh([str(V / "linkchecker"), "-r", str(s["depth"]), "-t", str(s["threads"]), u])
        elif k == "uptime-check":
            for _ in range(s["times"]): sh(["curl", "-s", "-o", "/dev/null", "-A", s["ua"], u + s["page"]]); time.sleep(s["every"])
        elif k == "chrome": sh([sys.executable, str(HERE / "gchrome.py"), u, json.dumps(s)])
    except Exception as e: err = type(e).__name__
    took = time.time() - t0; time.sleep(1)
    for x in ps: x.terminate()
    for x in ps: x.wait()
    (OUT / f"{i}.done").write_text(json.dumps({"sent": len(log.read_text().splitlines()), "reached_site": len(site.read_text().splitlines()), "seconds": round(took, 1), "error": err}))
q = plan[:]; random.Random(1).shuffle(q); end = time.time() + 575
def lim(p):
    if time.time() < end - 105: run(p)
with ThreadPoolExecutor(5) as ex: list(ex.map(lim, q))
print(RND, MODE, len(list(OUT.glob("*.done"))), "of", len(plan))
