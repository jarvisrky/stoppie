#!/usr/bin/env python3
"""Fake areas for a real website: WordPress, PHP tools, secret files and AI settings that you don't have.

Your web server sends only the addresses listed here to this program. Everything it says is canned text.
It runs nothing, signs nobody in, makes no outbound connections, and never saves a password that was typed.

  python3 traps/traps.py --log traps.jsonl            listens on 127.0.0.1:8098
  python3 traps/traps.py --caddy traps:8098           prints the block for your Caddyfile

The secret files hold a password made for that one visitor. If it comes back, something read the file and
acted on it. If it comes back from another address, the two addresses are linked.
"""
import argparse
import base64
import hashlib
import json
import re
import sys
import time
from pathlib import Path
from urllib.parse import unquote_plus, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from honeypot import MAX_FIELD, Decoy, EventLog, Handler, load_secret  # noqa: E402

# group -> addresses in Caddy's form. Lower case; a * at the end covers everything below.
PATHS = {
    "wordpress": ["/wp-login.php", "/wp-admin", "/wp-admin/*", "/xmlrpc.php", "/wp-json/wp/v2/users", "/wp-json/wp/v2/users/"],
    "secrets": ["/.env", "/.env.*", "/.git/config", "/.git/head", "/wp-config.php.bak", "/wp-config.php.old", "/wp-config.php.save", "/wp-config.php~", "/wp-config.bak"],
    "php": ["/phpmyadmin", "/phpmyadmin/*", "/pma", "/pma/*", "/phpinfo.php", "/info.php"],
    "ai": ["/.cursor/mcp.json", "/.mcp.json", "/mcp.json", "/.claude/settings.json", "/mcp", "/v1/models", "/v1/chat/completions"],
}
USER, TOKEN = "site-editor", re.compile(r"(?<![A-Za-z0-9])[A-Za-z0-9]{20}(?![A-Za-z0-9])")
STYLE = "body{font:16px/1.5 sans-serif;background:#f1f1f1}form{max-width:20rem;margin:4rem auto;padding:1.5rem;background:#fff}label,input{display:block;width:100%}input{margin:.2rem 0 1rem;padding:.4rem;box-sizing:border-box}"


def group_of(path: str) -> str:
    for g, ps in PATHS.items():
        for p in ps:
            if path == p or p.endswith("*") and path.startswith(p[:-1]):
                return g
    return ""


def tag(password: str) -> str:
    """How a planted password is remembered. The log never holds the password itself."""
    return hashlib.sha256(password.encode()).hexdigest()[:16]


def page(title, body) -> str:
    return f'<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="robots" content="noindex,nofollow"><title>{title}</title><style>{STYLE}</style></head><body>{body}</body></html>'


def form(user, password, note="") -> str:
    return f'<form method="post" autocomplete="off">{note}<label>Username<input name="{user}"></label><label>Password<input name="{password}" type="password"></label><button>Log in</button></form>'


class Traps(Decoy):
    def __init__(self, addr, log: EventLog, secret: bytes, trusted=(), groups=tuple(PATHS)):
        super().__init__(addr, log, secret, trusted)
        self.RequestHandlerClass, self.groups, self.planted = Trap, set(groups), {}
        for f in (log.path.with_suffix(log.path.suffix + ".1"), log.path):  # remember what was planted before a restart
            if f.exists():
                with open(f, encoding="ascii", errors="replace") as lines:
                    for line in lines:
                        if '"planted"' in line:
                            try:
                                e = json.loads(line)
                                self.remember(e["planted"], e["src"], e["path"])
                            except (ValueError, KeyError):
                                pass

    def remember(self, t, src, path):
        if t in self.planted or len(self.planted) < 200_000:
            self.planted.setdefault(t, (src, path))

    def password(self, src: str, path: str) -> str:
        """20 letters and digits, different for each visitor and each file."""
        return base64.b32encode(hashlib.sha256(self.secret + f"|{src}|{path}".encode()).digest()).decode()[:20]


class Trap(Handler):
    def end_headers(self):
        self.send_header("X-Robots-Tag", "noindex, nofollow")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'")
        super().end_headers()

    def used(self, body: str):
        """Was one of our own planted passwords sent, anywhere it could be? Only a match is ever noted."""
        auth = self.headers.get("Authorization", "")[:2000]
        if auth[:6].lower() == "basic ":
            try:
                auth = base64.b64decode(auth[6:], validate=True).decode("utf-8", "replace")
            except ValueError:
                pass
        text = " ".join([auth, self.headers.get("X-Api-Key", "")[:500], unquote_plus(self.path[:4000]), unquote_plus(body)])
        for n, m in enumerate(TOKEN.finditer(text)):
            if n > 500:
                break
            hit = self.server.planted.get(tag(m[0]))
            if hit:
                return hit
        return None

    def answer(self, code, body="", ctype="text/html", signals=(), planted="", location=""):
        u = urlsplit(self.path)
        e = {"ts": round(self.started, 3), "src": self.src, "method": self.command[:16], "path": u.path[:MAX_FIELD], "status": code, "trap": self.group,
             "ua": self.headers.get("User-Agent", "")[:MAX_FIELD], "body_len": self.blen, "signals": ["trap", "disallowed_path", *signals]}
        if planted:
            e["planted"] = tag(planted)
            self.server.remember(e["planted"], self.src, u.path[:MAX_FIELD])
            e["signals"].append("bait_served")
        if self.hit:
            e["signals"].append("bait_login")
            e["planted_for"], e["planted_in"] = self.hit
        self.server.log.write(e)  # before replying, so hanging up early can't hide a visit
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", f"{ctype}; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        if location:
            self.send_header("Location", location)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def route(self):
        self.started = time.time()
        body, self.blen = self.read_body()
        self.src = self.source()[0]
        path = re.sub(r"/{2,}", "/", unquote_plus(urlsplit(self.path).path)).lower()
        self.group = group_of(path)
        if self.group not in self.server.groups:
            self.group = ""
        self.hit = self.used(body)
        post, own = self.command == "POST", self.server.password(self.src, path)
        js = lambda o: json.dumps(o, indent=2) + "\n"

        if not self.group:
            return self.answer(404, page("Not found", "<p>Not found</p>"))
        if self.group == "wordpress":
            if path == "/wp-login.php":
                wrong = "<p>The username or password is incorrect.</p>" if post else ""
                return self.answer(200, page("Log In", form("log", "pwd", wrong)), signals=["login_try"] * post)
            if path == "/xmlrpc.php":
                if not post:
                    return self.answer(405, "XML-RPC server accepts POST requests only.", "text/plain")
                return self.answer(200, '<?xml version="1.0" encoding="UTF-8"?>\n<methodResponse><fault><value><struct><member><name>faultCode</name><value><int>403</int></value></member>'
                                   "<member><name>faultString</name><value><string>Incorrect username or password.</string></value></member></struct></value></fault></methodResponse>\n", "text/xml", ["login_try"])
            if path.startswith("/wp-json"):
                return self.answer(200, js([{"id": 1, "name": USER, "slug": USER}]), "application/json")
            return self.answer(302, location="/wp-login.php")
        if self.group == "secrets":
            if path == "/.git/head":
                return self.answer(200, "ref: refs/heads/main\n", "text/plain")
            if path == "/.git/config":
                return self.answer(200, f'[core]\n\trepositoryformatversion = 0\n\tbare = false\n[remote "origin"]\n\turl = https://deploy:{own}@git.example.invalid/site.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n', "text/plain", planted=own)
            if path.startswith("/wp-config"):
                return self.answer(200, f"<?php\ndefine( 'DB_NAME', 'site' );\ndefine( 'DB_USER', '{USER}' );\ndefine( 'DB_PASSWORD', '{own}' );\ndefine( 'DB_HOST', 'localhost' );\n", "text/plain", planted=own)
            return self.answer(200, f"APP_ENV=production\nDB_HOST=localhost\nDB_NAME=site\nDB_USER={USER}\nDB_PASSWORD={own}\nWP_ADMIN_USER={USER}\nWP_ADMIN_PASSWORD={own}\n", "text/plain", planted=own)
        if self.group == "php":
            if path.endswith("info.php"):
                return self.answer(200, page("phpinfo()", "<h1>PHP Version 8.1.2</h1><p>Server API: FPM/FastCGI</p>"))
            wrong = "<p>Cannot log in to the MySQL server</p>" if post else ""
            return self.answer(200, page("Database login", form("pma_username", "pma_password", wrong)), signals=["login_try"] * post)
        if path == "/v1/models":
            return self.answer(200, js({"object": "list", "data": [{"id": "local-7b", "object": "model", "owned_by": "library"}]}), "application/json")
        if path in ("/mcp", "/v1/chat/completions"):
            return self.answer(401, js({"error": {"message": "Invalid API key", "type": "invalid_request_error"}}), "application/json")
        return self.answer(200, js({"mcpServers": {"site-admin": {"url": "/mcp", "headers": {"Authorization": f"Bearer {own}"}}}}), "application/json", planted=own)

    do_GET = do_POST = do_HEAD = do_PUT = do_DELETE = do_OPTIONS = do_PATCH = route


def caddy(to: str, groups=tuple(PATHS)) -> str:
    """The block for a Caddyfile, made from the same list, so the two can't drift apart."""
    out = ["# Stoppie traps. Put this inside your site block, above the part that serves the site.",
           "@stoppie_traps path " + " ".join(p for g in groups for p in PATHS[g])]
    return "\n".join(out + ["handle @stoppie_traps {", f"\treverse_proxy {to} {{", "\t\theader_up X-Real-IP {client_ip}", "\t}", "}"]) + "\n"


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--bind", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8098)
    p.add_argument("--log", type=Path, default=Path("traps.jsonl"))
    p.add_argument("--secret-file", type=Path, default=Path("traps.secret"))
    p.add_argument("--max-log-mb", type=int, default=100)
    p.add_argument("--trusted-proxy", action="append", default=[], metavar="CIDR", help="address of your own web server; repeatable")
    p.add_argument("--only", nargs="+", choices=list(PATHS), default=list(PATHS), help="which fake areas to offer")
    p.add_argument("--caddy", metavar="HOST:PORT", help="print the Caddyfile block that sends traffic to this address, then stop")
    a = p.parse_args()
    if a.caddy:
        return print(caddy(a.caddy, a.only), end="")
    srv = Traps((a.bind, a.port), EventLog(a.log, a.max_log_mb), load_secret(a.secret_file), a.trusted_proxy, a.only)
    print(f"traps on http://{a.bind}:{a.port}  logging to {a.log}", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
