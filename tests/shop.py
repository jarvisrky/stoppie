"""A small, safe website to protect in tests. It counts the requests that reach it."""
import html
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

LOG = Path(sys.argv[2])
CSS = '<link rel="stylesheet" href="/static/shop.css">'
NAV = '<p><a href="/">Home</a> <a href="/products?page=1">Products</a> <a href="/about">About</a> <a href="/login">Sign in</a></p>' \
      '<form action="/search"><input name="q"><button>Search</button></form>'


class H(BaseHTTPRequestHandler):
    protocol_version, timeout = "HTTP/1.1", 20

    def log_message(self, *a):
        pass

    def out(self, code, body, ctype="text/html"):
        d = (f"<!doctype html><title>Shop</title>{CSS}{NAV}{body}" if ctype == "text/html" else body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(d)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(d)
        with open(LOG, "a") as f:
            f.write(f"{self.command} {self.path[:200]!r} {code}\n")

    def go(self):
        n = min(int(self.headers.get("Content-Length") or 0), 65536)
        self.rfile.read(n)
        u = urlsplit(self.path)
        q, p = parse_qs(u.query), u.path
        if p == "/":
            return self.out(200, "<h1>Shop</h1>")
        if p == "/about":
            return self.out(200, "<h1>About</h1>")
        if p == "/static/shop.css":
            return self.out(200, "body{font-family:sans-serif}", "text/css")
        if p == "/robots.txt":
            return self.out(200, "User-agent: *\nDisallow: /staff-archive/\n", "text/plain")
        if p == "/products":
            g = q.get("page", ["1"])[0]
            g = int(g) if g.isdigit() and 1 <= int(g) <= 6 else 1
            links = "".join(f'<a href="/product/{i}">Item {i}</a> ' for i in range(g * 10 - 9, g * 10 + 1))
            return self.out(200, links + (f'<a href="/products?page={g + 1}">Next</a>' if g < 6 else ""))
        if p.startswith("/product/") and p[9:].isdigit() and 1 <= int(p[9:]) <= 60:
            return self.out(200, f"<h1>Item {p[9:]}</h1>")
        if p == "/search":
            t = q.get("q", [""])[0]
            return self.out(400, "Search error") if set(t) & set("'\"<>;()") else self.out(200, f"No results for {html.escape(t)}")
        if p == "/login":
            if self.command == "POST":
                return self.out(200, "Sign-in failed")  # like many real sites, no error code
            return self.out(200, '<form method="post"><input name="user"><input name="password" type="password"><button id="go">Sign in</button></form>')
        return self.out(404, "Not found")

    do_GET = do_POST = do_HEAD = do_PUT = do_DELETE = do_OPTIONS = go


ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
