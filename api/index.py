"""GET /api — health check only. Route listing requires auth."""
from http.server import BaseHTTPRequestHandler
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from api._security import apply_cors, has_operator_token
from agent.job_store import backend_name


_ROUTES = [
    "GET  /api",
    "GET  /api/capabilities",
    "POST /api/verify_target  (native target ownership)",
    "POST /api/scan",
    "POST /api/stream  (SSE live events)",
    "GET  /api/job?id=",
    "GET  /api/jobs?include=findings",
    "GET  /api/events?id=  (SSE job events)",
    "GET  /api/report?id=&format=json|sarif",
    "GET  /api/auth  POST /api/auth  (sign-in)",
    "GET  /api/builder  POST /api/builder  (owner console)",
]


class handler(BaseHTTPRequestHandler):
    def do_GET(self):
        authed = has_operator_token(self)

        body_data = {
            "ok": True,
            "service": "VibeAgent",
            # "vercel_kv" when durable; "filesystem" means reports won't survive.
            "job_store": backend_name(),
        }
        if authed:
            body_data["routes"] = _ROUTES

        body = json.dumps(body_data).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        apply_cors(self)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        self.send_response(204)
        apply_cors(self)
        self.end_headers()

    def log_message(self, format, *args):
        return
