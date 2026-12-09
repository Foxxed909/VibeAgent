"""Internal edition: the whole API is behind the builder code.

These tests force ``edition.INTERNAL`` on, so they pass whatever
VIBE_AGENT_INTERNAL the suite runs with. The rest of the suite tests the
public product and runs with VIBE_AGENT_INTERNAL=0 (see .github/workflows/ci.yml).
"""
from __future__ import annotations

import io
import json
import os
import unittest
from unittest.mock import patch

from agent import builder, edition
from api import builder as builder_api
from api import job as job_api
from api import jobs as jobs_api
from api import stream as stream_api

CODE = "owner-secret-code-123"
ENV = {"VIBE_AGENT_BUILDER_CODE": CODE, "VIBE_AGENT_RATE_LIMIT_ENABLED": "0",
       "VIBE_AGENT_VERIFICATION_SECRET": "s" * 40}


def _make(handler_cls, *, method="GET", body=None, headers=None, path="/"):
    raw = json.dumps(body).encode() if body is not None else b""
    h = handler_cls.__new__(handler_cls)
    h.command = method
    h.headers = {"Content-Length": str(len(raw)), **(headers or {})}
    h.rfile = io.BytesIO(raw)
    h.wfile = io.BytesIO()
    h.path = path
    h.client_address = ("198.51.100.1", 1)
    h.status = None
    h.sent = []
    h.send_response = lambda code: setattr(h, "status", code)
    h.send_header = lambda k, v: h.sent.append((k, v))
    h.end_headers = lambda: None
    return h


def _cookie():
    return {"Cookie": "; ".join(c.split(";", 1)[0] for c in builder.session_cookies(CODE, "me"))}


class InternalGateTests(unittest.TestCase):
    def setUp(self):
        self._p = patch.object(edition, "INTERNAL", True)
        self._p.start()
        self._e = patch.dict(os.environ, ENV, clear=True)
        self._e.start()

    def tearDown(self):
        self._e.stop()
        self._p.stop()

    def test_locked_requests_are_refused_everywhere(self):
        for mod, path in ((jobs_api, "/api/jobs"), (job_api, "/api/job?id=abcdefgh")):
            h = _make(mod.handler, path=path)
            h.do_GET()
            self.assertEqual(h.status, 401, path)
            self.assertIn("builder code", json.loads(h.wfile.getvalue())["error"])
        h = _make(stream_api.handler, method="POST", path="/api/stream",
                  body={"targets": ["https://a.example"], "dry_run": True})
        h.do_POST()
        self.assertEqual(h.status, 401)

    def test_unlock_and_status_stay_open(self):
        h = _make(builder_api.handler, path="/api/builder")
        h.do_GET()
        self.assertEqual(h.status, 200)
        self.assertEqual(json.loads(h.wfile.getvalue())["edition"], "internal")
        h = _make(builder_api.handler, method="POST", path="/api/builder",
                  body={"action": "unlock", "code": CODE})
        h.do_POST()
        self.assertEqual(h.status, 200)

    def test_builder_session_passes_the_gate(self):
        with patch.object(jobs_api, "list_jobs", return_value=[]):
            h = _make(jobs_api.handler, path="/api/jobs", headers=_cookie())
            h.do_GET()
        self.assertEqual(h.status, 200)
        self.assertEqual(json.loads(h.wfile.getvalue())["scope"], "all")

    def test_builder_sees_the_real_error(self):
        h = _make(stream_api.handler, method="POST", path="/api/stream", headers=_cookie(),
                  body={"targets": ["https://vibe-agent-six.vercel.app"]})
        with patch.object(stream_api, "run_job", side_effect=RuntimeError("provider exploded")), \
                patch.object(stream_api, "durable_store_available", return_value=False), \
                patch("sys.stderr", io.StringIO()):
            h.do_POST()
        lines = [l for l in h.wfile.getvalue().decode().splitlines() if l.startswith("data: ")]
        final = json.loads(lines[-1][6:])
        self.assertIn("provider exploded", final["error"])

    def test_open_path_matching(self):
        self.assertTrue(edition.path_is_open("POST", "/api/builder"))
        self.assertTrue(edition.path_is_open("GET", "/api/auth?x=1"))
        self.assertFalse(edition.path_is_open("POST", "/api/auth"))
        self.assertFalse(edition.path_is_open("GET", "/api/jobs"))


class InternalStorageTests(unittest.TestCase):
    def test_internal_reports_use_their_own_prefix(self):
        # Prefix is fixed at import from VIBE_AGENT_INTERNAL; check the mapping.
        self.assertEqual(edition.STORE_PREFIX, "vibeagent-internal" if edition.INTERNAL else "vibeagent")


if __name__ == "__main__":
    unittest.main()
