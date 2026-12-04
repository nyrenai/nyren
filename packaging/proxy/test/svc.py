#!/usr/bin/env python3
# Test HTTP service: GET /health, GET /*, POST /* (counts side effects).
import http.server, os, socketserver
VERSION = os.environ.get("VERSION", "v1")
LOG = "/var/lib/demo/posts.log"
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def reply(self, body):
        b = body.encode()
        self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_GET(self): self.reply(f"ok {VERSION} {os.getpid()}\n")
    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0)); data = self.rfile.read(n)
        with open(LOG, "a") as f: f.write(data.decode(errors="replace") + "\n")
        self.reply(f"stored {VERSION}\n")
    def log_message(self, *a): pass
class S(http.server.ThreadingHTTPServer):
    request_queue_size = 1024
    daemon_threads = True
S(("127.0.0.1", 8081), H).serve_forever()
