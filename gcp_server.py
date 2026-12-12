"""Google Cloud Run entrypoint for ThreatPulse API (used behind Firebase Hosting /api/** rewrite)."""
import os
import sys
from http.server import ThreadingHTTPServer

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(ROOT, "api"))
import index  # noqa: E402

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8080"))
    print(f"ThreatPulse Cloud Run API listening on 0.0.0.0:{port}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", port), index.handler).serve_forever()
