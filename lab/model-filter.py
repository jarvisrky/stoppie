"""Stands between the ARTEX lab and the AI model on the PC. Only plain chat with one model gets through.
Unsloth API keys can also run code, delete models and train; none of that passes here."""
import http.client, json, os, sys, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LISTEN = (os.environ.get("LISTEN", "192.0.2.23"), int(os.environ.get("PORT", "8888")))
CLIENT = os.environ.get("CLIENT", "192.0.2.174")        # the lab firewall's home-side address
UP = (os.environ.get("UP", "192.0.2.131"), int(os.environ.get("UP_PORT", "8888")))
MODEL = os.environ.get("MODEL", "unsloth/Qwen3.5-9B-GGUF")
KEEP = {"messages", "tools", "tool_choice", "parallel_tool_calls", "stream", "stream_options", "temperature",
        "top_p", "top_k", "min_p", "max_tokens", "max_completion_tokens", "stop", "seed", "presence_penalty",
        "frequency_penalty", "response_format", "reasoning_effort"}
MAX = 16 * 1024 * 1024


def clean(body):
    """Return the request with only plain-chat fields. Raises ValueError if it can't be made safe."""
    if not isinstance(body, dict) or not isinstance(body.get("messages"), list):
        raise ValueError("not a chat request")
    if body.get("model") != MODEL:
        raise ValueError("only %s is allowed" % MODEL)
    out = {k: v for k, v in body.items() if k in KEEP}
    for m in out["messages"]:
        if not isinstance(m, dict):
            raise ValueError("bad message")
        c = m.get("content")
        if isinstance(c, list) and any(not isinstance(p, dict) or p.get("type") != "text" for p in c):
            raise ValueError("text only")
    if "tools" in out:      # ARTEX runs these itself; Unsloth's built-in ones are another type
        if not isinstance(out["tools"], list):
            raise ValueError("bad tools")
        out["tools"] = [t for t in out["tools"] if isinstance(t, dict) and t.get("type") == "function"]
        if not out["tools"]:
            out.pop("tools"); out.pop("tool_choice", None)
    out.update(model=MODEL, enable_tools=False, enabled_tools=[])
    return out


class H(BaseHTTPRequestHandler):
    timeout = 60

    def log_message(self, *a): pass

    def say(self, code, text):
        b = json.dumps({"error": {"message": text, "type": "lab_filter"}}).encode()
        self.send_response(code); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
        self.note(code, text)

    def note(self, code, text=""):
        print(time.strftime("%F %T"), self.client_address[0], self.command, self.path[:80], code, text, flush=True)

    def forward(self, method, path, body=None):
        t = time.time()
        up = http.client.HTTPConnection(*UP, timeout=900)
        try:
            up.request(method, path, body, {"Content-Type": "application/json",
                                            "Authorization": self.headers.get("Authorization", "")})
            r = up.getresponse()
            self.send_response(r.status)
            self.send_header("Content-Type", r.getheader("Content-Type", "application/json"))
            self.end_headers()
            n = 0
            while chunk := r.read1(65536):
                n += len(chunk); self.wfile.write(chunk); self.wfile.flush()
            self.note(r.status, "%.1fs %d bytes" % (time.time() - t, n))
        except OSError as e:
            self.note(502, type(e).__name__)
            try: self.say(502, "model not reachable")
            except OSError: pass
        finally:
            up.close()

    def allowed(self):
        if self.client_address[0] == CLIENT: return True
        self.say(403, "not allowed"); return False

    def do_GET(self):
        if not self.allowed(): return
        if self.path != "/v1/models": return self.say(403, "not allowed")
        self.forward("GET", "/v1/models")

    def do_POST(self):
        if not self.allowed(): return
        if self.path != "/v1/chat/completions": return self.say(403, "not allowed")
        try:
            n = int(self.headers.get("Content-Length", ""))
            if not 0 < n <= MAX: raise ValueError("bad size")
            body = clean(json.loads(self.rfile.read(n)))
        except (ValueError, RecursionError) as e:
            return self.say(400, str(e)[:120])
        self.forward("POST", "/v1/chat/completions", json.dumps(body))


if __name__ == "__main__":
    ThreadingHTTPServer(LISTEN, H).serve_forever()
