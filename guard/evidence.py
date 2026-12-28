#!/usr/bin/env python3
"""Keep the original log lines of flagged visits, with checksums, before the log rotates away.

  Save:    python3 guard/evidence.py --log access.log --site site.json
  Check:   python3 guard/evidence.py --verify
  Tidy:    python3 guard/evidence.py --forget-days 180

Lines are copied exactly as Caddy wrote them, and all times are UTC. manifest.jsonl holds a SHA-256 for
every file, and each entry includes the one before it, so a changed, missing or reordered file shows up.
Someone who can edit this folder could rebuild the whole list, so keep the last checksum elsewhere too.
"""
import argparse
import hashlib
import json
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import behavior  # noqa: E402
from normal import Site  # noqa: E402


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def utc(t) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))


def visit_id(src, start, label="") -> str:
    return sha(f"{label}|{src}|{start:.3f}".encode())[:12]


def rows(out: Path) -> list[dict]:
    m = out / "manifest.jsonl"
    return [json.loads(x) for x in m.read_text(encoding="utf-8").splitlines()] if m.exists() else []


def private(p: Path, data: bytes):
    with open(os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())


def add_row(out: Path, row: dict, old: list) -> dict:
    row = {"n": len(old) + 1, "saved": utc(time.time()), **row, "before": old[-1]["checksum"] if old else ""}
    row["checksum"] = sha(json.dumps(row, sort_keys=True).encode())
    with open(os.open(out / "manifest.jsonl", os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600), "a", encoding="utf-8") as f:
        f.write(json.dumps(row) + "\n")
    old.append(row)
    return row


def save(files, out: Path, traps=(), site=None, level=2, only=None) -> list[dict]:
    site = site or Site()
    site.load()
    evs = []
    for f in files:
        with open(f, "rb") as h:
            for raw in h:
                e = behavior.from_caddy(raw.decode("utf-8", "replace"), traps)
                if e:
                    e["raw"] = raw if raw.endswith(b"\n") else raw + b"\n"
                    evs.append(e)
    out.mkdir(mode=0o700, parents=True, exist_ok=True)
    old, new = rows(out), []
    had = {}
    for r in old:
        if r.get("id"):
            had[r["id"]] = max(had.get(r["id"], 0), r["lines"])
    for s in behavior.detect.sessions(evs):
        i = visit_id(s[0]["src"], s[0]["ts"])
        if (only and i != only) or len(s) <= had.get(i, 0):
            continue
        judged = [e for e in s if not site.normal(e)]
        if not judged:
            continue
        p = behavior.profile(judged)
        if p["level"] < level and i != only:
            continue
        day = out / utc(s[0]["ts"])[:10]
        day.mkdir(mode=0o700, exist_ok=True)
        n = 1
        while (day / f"{i}-{n}.log").exists():
            n += 1
        lines = b"".join(e["raw"] for e in s)
        report = json.dumps({"id": i, "source": p["source"], "first": utc(s[0]["ts"]), "last": utc(s[-1]["ts"]), "likely": p["likely"],
                             "level": behavior.LEVELS[p["level"]], "why": p["why"], "techniques": p["techniques"], "requests": len(s),
                             "note": "Describes behavior, not identity or intent."}, indent=1).encode()
        private(day / f"{i}-{n}.log", lines)
        private(day / f"{i}-{n}.json", report)
        new.append(add_row(out, {"id": i, "file": f"{day.name}/{i}-{n}.log", "sha256": sha(lines), "report_sha256": sha(report), "lines": len(s),
                                 "source": p["source"], "likely": p["likely"], "first": utc(s[0]["ts"]), "last": utc(s[-1]["ts"])}, old))
    return new


def verify(out: Path) -> list[str]:
    bad, before, rs = [], "", rows(out)
    gone = {f for r in rs for f in r.get("forgot", [])}
    known = set()
    for n, r in enumerate(rs, 1):
        body = {k: v for k, v in r.items() if k != "checksum"}
        if r.get("n") != n or r.get("before") != before or sha(json.dumps(body, sort_keys=True).encode()) != r.get("checksum"):
            bad.append(f"entry {n} in the manifest was changed, removed or moved")
        before = r.get("checksum", "")
        for name, want in ((r.get("file"), r.get("sha256")), ((r.get("file") or "")[:-4] + ".json", r.get("report_sha256"))):
            if want:
                known.add(name)
                p = out / name
                if not p.exists():
                    if name not in gone:
                        bad.append(f"{name} is missing")
                elif sha(p.read_bytes()) != want:
                    bad.append(f"{name} was changed")
    bad += [f"{p.relative_to(out).as_posix()} is not in the manifest" for p in sorted(out.glob("*/*")) if p.relative_to(out).as_posix() not in known]
    return bad


def forget(out: Path, days: float) -> int:
    old, names = rows(out), []
    for r in list(old):
        if r.get("file") and time.time() - behavior.detect.iso(r["last"]) > days * 86400:
            for name in (r["file"], r["file"][:-4] + ".json"):
                if (out / name).exists():
                    (out / name).unlink()
                    names.append(name)
    if names:
        add_row(out, {"forgot": names}, old)
    return len(names) // 2


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--log", nargs="+", type=Path)
    p.add_argument("--out", type=Path, default=Path("evidence"))
    p.add_argument("--site", type=Path, default=Path("site.json"))
    p.add_argument("--trap", action="append", default=[], metavar="/PATH")
    p.add_argument("--level", type=int, default=2, choices=range(5), help="2 keeps everything flagged; 3 only the stronger cases")
    p.add_argument("--verify", action="store_true")
    p.add_argument("--forget-days", type=float)
    a = p.parse_args()
    if a.log:
        new = save(a.log, a.out, a.trap, Site(a.site), a.level)
        print(f"saved {len(new)} visits to {a.out}")
    if a.forget_days:
        print(f"forgot {forget(a.out, a.forget_days)} visits older than {a.forget_days:g} days")
    if a.verify:
        bad = verify(a.out)
        print("\n".join(bad) or f"all {len(rows(a.out))} entries match")
        sys.exit(bool(bad))
    if a.log and rows(a.out):
        print("last checksum, worth keeping somewhere else:", rows(a.out)[-1]["checksum"])
    if not (a.log or a.verify or a.forget_days):
        p.error("give --log, --verify or --forget-days")


if __name__ == "__main__":
    main()
