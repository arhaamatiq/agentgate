"""A policy backend that misbehaves on purpose, for the failure runs.

    python fake_backend.py <port> hang               accept, never answer
    python fake_backend.py <port> garbage            answer 200 with a body that is no verdict
    python fake_backend.py <port> proxy <target>     forward to the real backend (the control)
"""

import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx

port, mode = int(sys.argv[1]), sys.argv[2]
target = sys.argv[3].rstrip("/") if len(sys.argv) > 3 else None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("content-length", 0)))
        if mode == "hang":
            time.sleep(600)
            return
        if mode == "garbage":
            status, out = 200, b"<html>maintenance</html>"
        else:
            r = httpx.post(target + self.path, content=body, headers={"content-type": "application/json"}, timeout=30)
            status, out = r.status_code, r.content
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    do_GET = do_POST


ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
