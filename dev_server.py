"""Local dev server: serves public/ and routes /api/* to the same handler Vercel runs.

Usage:  DATABASE_URL=postgresql://... python dev_server.py [port]
Cookies are marked Secure; browsers accept Secure cookies on http://localhost.
"""
import os
import sys
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(ROOT, "api"))
import index  # noqa: E402


class Dev(index.handler, SimpleHTTPRequestHandler):
    def __init__(self, *a, **kw):
        SimpleHTTPRequestHandler.__init__(self, *a, directory=os.path.join(ROOT, "public"), **kw)

    def do_GET(self):
        if self.path.startswith("/api/"):
            return index.handler.do_GET(self)
        return SimpleHTTPRequestHandler.do_GET(self)

    def do_POST(self):
        return index.handler.do_POST(self)


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 3000
    print(f"ThreatPulse dev server on http://localhost:{port}", flush=True)
    ThreadingHTTPServer(("127.0.0.1", port), Dev).serve_forever()
