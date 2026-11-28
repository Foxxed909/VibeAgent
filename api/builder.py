"""/api/builder — unlock, inspect and lock the owner's builder console.

GET                       -> {unlocked, configured, label?, setup?}
POST {action:"unlock", code, label?} -> sets the HttpOnly builder cookie
POST {action:"lock"}      -> clears it
"""
from __future__ import annotations

import json
import os
import sys
from http.server import BaseHTTPRequestHandler

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from agent import builder
from api._security import apply_cors, check_rate_limit, read_json_body, require_allowed_origin

_UNLOCK_RATE_LIMIT = int(os.environ.get("VIBE_AGENT_BUILDER_UNLOCK_LIMIT") or "10")
_UNLOCK_RATE_WINDOW = int(os.environ.get("VIBE_AGENT_BUILDER_UNLOCK_WINDOW") or "3600")


class handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if not require_allowed_origin(self):
            return
        session = builder.session_from_headers(self.headers)
        body = {"ok": True, "configured": builder.is_configured(), "unlocked": bool(session)}
        if session:
            body["label"] = session.get("label") or ""
            body["expires_at"] = session.get("exp")
            body["setup"] = builder.setup_status()
        return self._json(200, body)

    def do_POST(self):
        if not require_allowed_origin(self):
            return
        raw, error, code = read_json_body(self)
        if error:
            return self._json(code, {"ok": False, "error": error})
        try:
            data = json.loads((raw or b"{}").decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return self._json(400, {"ok": False, "error": "invalid JSON"})
        if not isinstance(data, dict):
            return self._json(400, {"ok": False, "error": "JSON body must be an object"})
        action = str(data.get("action") or "unlock").strip().lower()

        if action == "lock":
            return self._json(200, {"ok": True, "unlocked": False}, cookie=builder.clear_cookie())
        if action != "unlock":
            return self._json(400, {"ok": False, "error": "unsupported action"})

        if not check_rate_limit(self, "builder-unlock", _UNLOCK_RATE_LIMIT, _UNLOCK_RATE_WINDOW):
            return
        if not builder.is_configured():
            return self._json(503, {
                "ok": False,
                "error": "builder mode is not configured: set VIBE_AGENT_BUILDER_CODE in Vercel",
            })
        code_value = data.get("code")
        if not isinstance(code_value, str) or not builder.check_code(code_value):
            return self._json(401, {"ok": False, "error": "invalid builder code"})
        label = data.get("label") if isinstance(data.get("label"), str) else ""
        token = builder.issue_session(label.strip())
        return self._json(
            200,
            {"ok": True, "unlocked": True, "setup": builder.setup_status()},
            cookie=builder.session_cookie(token),
        )

    def do_OPTIONS(self):
        if not require_allowed_origin(self):
            return
        self.send_response(204)
        apply_cors(self)
        self.end_headers()

    def _json(self, code, body, cookie=None):
        payload = json.dumps(body).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        if cookie:
            self.send_header("Set-Cookie", cookie)
        apply_cors(self)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, format, *args):
        return
