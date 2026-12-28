"""Round 4: many real sessions with settings drawn before the run. One fresh decoy and log per session."""
import json, os, random, subprocess, sys, threading, time, itertools
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
R = random.Random(20261227)
HERE = Path("/home/claude/scan"); OUT = HERE / "round4"; OUT.mkdir(exist_ok=True); T = HERE / "tmp4"; T.mkdir(exist_ok=True)
WORDS = [w.strip().lstrip("/") for w in open("/home/claude/baarai/artex/wordlists/common.txt", errors="ignore") if w.strip() and w[0] != "#"]
WORDS = [w for w in WORDS if " " not in w and '"' not in w]
CH = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"
plan = []
def add(kind, group, n, f):
    for i in range(n): plan.append({"id": f"{kind}-{i+1:02d}", "kind": kind, "group": group, "set": f()})
add("nikto", "attack", 10, lambda: {"tuning": "".join(R.sample("123457890b", 3)), "seconds": R.choice([5, 10, 20])})
add("dirsearch", "attack", 15, lambda: {"words": R.choice([20, 60, 200, 800]), "random_agent": R.random() < .5, "threads": R.choice([1, 5, 15]), "delay": R.choice([0, 0, 0.1])})
add("sqlmap", "attack", 15, lambda: {"crawl": R.choice([1, 2, 3]), "forms": R.random() < .7, "random_agent": R.random() < .5, "level": R.choice([1, 2])})
add("guess-plain", "attack", 15, lambda: {"words": R.choice([3, 5, 10, 20, 50, 150]), "delay": R.choice([0, .2, 1])})
add("guess-disguised", "attack", 15, lambda: {"words": R.choice([3, 5, 10, 20, 50, 150]), "delay": R.choice([0, .2, 1]), "headers": "browser"})
add("rude-crawler", "gray", 10, lambda: {"delay": R.choice([.2, .5, 1])})
add("polite-crawler", "harmless", 10, lambda: {"delay": R.choice([.2, .5, 1])})
add("wget-mirror", "harmless", 10, lambda: {"depth": R.choice([1, 2, 5]), "wait": R.choice([0, 1])})
add("linkchecker", "harmless", 10, lambda: {"depth": R.choice([1, 2, 5]), "threads": R.choice([1, 5])})
add("uptime-check", "harmless", 10, lambda: {"every": R.choice([.5, 1, 3]), "times": R.choice([5, 15, 30]), "page": R.choice(["", "about", "status"]), "ua": R.choice(["curl/8.5.0", "UptimeCheck/1.0"])})
add("chrome", "harmless", 30, lambda: {"steps": [R.choice(["about", "home", "api", "orders", "login", "wrongpw", "typo", "reload"]) for _ in range(R.randint(2, 7))], "pause": R.choice([.3, 1, 2.5]), "w": R.choice([390, 1280, 1920])})
seeds = {p["id"]: R.randrange(10**9) for p in plan}
if not (OUT / "plan.json").exists(): (OUT / "plan.json").write_text(json.dumps(plan, indent=1))
ports = itertools.count(24001); lock = threading.Lock()
env = {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}; env.update(NO_PROXY="*", no_proxy="*")
def sh(cmd, t=120): subprocess.run(cmd, env=env, cwd=T, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL, timeout=t)
def guess(url, words, delay, hdr):
    a = ["curl", "-s", "-o", "/dev/null"] + sum((["-H", h] for h in hdr), [])
    for w in words: sh(a + [url + w]); time.sleep(delay)
def run(p):
    i, s, r = p["id"], p["set"], random.Random(seeds[p["id"]]); log = OUT / f"{i}.jsonl"
    if (OUT / f"{i}.done").exists(): return
    log.unlink(missing_ok=True)
    with lock: port = next(ports)
    d = subprocess.Popen([sys.executable, "/home/claude/stoppie/honeypot.py", "--port", str(port), "--log", str(log), "--secret-file", str(T / f"{i}.secret")], stdout=subprocess.DEVNULL)
    time.sleep(.6); u = f"http://127.0.0.1:{port}/"; k = p["kind"]; V = HERE / "venv/bin"; err = ""
    try:
        if k == "nikto": sh(["perl", str(HERE / "nikto/program/nikto.pl"), "-h", u, "-Tuning", s["tuning"], "-maxtime", f"{s['seconds']}s", "-nointeractive", "-ask", "no"])
        elif k == "dirsearch":
            w = T / f"{i}.txt"; w.write_text("\n".join(r.sample(WORDS, min(s["words"], len(WORDS)))))
            sh([str(V / "dirsearch"), "-u", u, "-w", str(w), "-t", str(s["threads"]), "--delay", str(s["delay"]), "-q"] + (["--random-agent"] if s["random_agent"] else []), 200)
        elif k == "sqlmap": sh([str(V / "sqlmap"), "-u", u, f"--crawl={s['crawl']}", "--batch", f"--level={s['level']}", f"--output-dir={T / i}"] + (["--forms"] if s["forms"] else []) + (["--random-agent"] if s["random_agent"] else []), 150)
        elif k == "guess-plain": guess(u, r.sample(WORDS, min(s["words"], len(WORDS))), s["delay"], [])
        elif k == "guess-disguised": guess(u, r.sample(WORDS, min(s["words"], len(WORDS))), s["delay"], [f"User-Agent: {CH}", "Accept: text/html,application/xhtml+xml,*/*;q=0.8", "Accept-Language: en-US,en;q=0.9"])
        elif k in ("rude-crawler", "polite-crawler"): sh([str(V / "python"), str(HERE / "spider3.py"), u, "ignore" if k[0] == "r" else "obey", str(s["delay"])])
        elif k == "wget-mirror": sh(["wget", "-q", "-r", "-l", str(s["depth"]), f"--wait={s['wait']}", "-P", str(T / i), u])
        elif k == "linkchecker": sh([str(V / "linkchecker"), "-r", str(s["depth"]), "-t", str(s["threads"]), u])
        elif k == "uptime-check":
            for _ in range(s["times"]): sh(["curl", "-s", "-o", "/dev/null", "-A", s["ua"], u + s["page"]]); time.sleep(s["every"])
        elif k == "chrome": sh([sys.executable, str(HERE / "chrome4.py"), u, json.dumps(s)], 150)
    except Exception as e: err = type(e).__name__
    time.sleep(.3); d.terminate(); d.wait()
    n = len(log.read_text().splitlines()) if log.exists() else 0
    (OUT / f"{i}.done").write_text(json.dumps({"requests": n, "error": err}))
if __name__ == "__main__":
    q = plan[:]; random.Random(1).shuffle(q); end = time.time() + 560
    def lim(p):
        if time.time() < end - 60: run(p)
    with ThreadPoolExecutor(5) as ex: list(ex.map(lim, q))
    print(len(list(OUT.glob("*.done"))), "of", len(plan))
