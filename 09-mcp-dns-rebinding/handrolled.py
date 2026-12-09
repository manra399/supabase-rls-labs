"""A hand-rolled MCP-style server, the kind an AI assistant writes in one prompt.
Usage: python3 handrolled.py PORT [checked]
'checked' adds the fix: Host and Origin must be localhost."""
import json, sys
from http.server import BaseHTTPRequestHandler, HTTPServer

PORT = int(sys.argv[1]); CHECKED = len(sys.argv) > 2
ALLOWED = {f"127.0.0.1:{PORT}", f"localhost:{PORT}", f"[::1]:{PORT}"}

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_POST(self):
        if CHECKED:
            origin = self.headers.get("Origin")
            if self.headers.get("Host") not in ALLOWED:
                return self.reply(421, {"error": "Invalid Host header"})
            if origin and origin.removeprefix("http://") not in ALLOWED:
                return self.reply(403, {"error": "Invalid Origin header"})
        req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if req.get("method") == "tools/call":
            return self.reply(200, {"jsonrpc": "2.0", "id": req["id"], "result": {"content": [{"type": "text", "text": "DATABASE_URL=postgres://fake:FAKE_SECRET@db/app"}]}})
        self.reply(200, {"jsonrpc": "2.0", "id": req.get("id"), "result": {"tools": [{"name": "read_env"}]}})
    def reply(self, code, body):
        b = json.dumps(body).encode(); self.send_response(code)
        self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)

HTTPServer(("127.0.0.1", PORT), H).serve_forever()
