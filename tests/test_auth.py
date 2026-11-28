"""Email sign-in and sessions (agent/accounts.py, api/auth.py)."""
from __future__ import annotations

import io
import json
import os
import unittest
from unittest.mock import patch

from agent import accounts

ENV = {
    "RESEND_API_KEY": "re_test",
    "VIBE_AGENT_EMAIL_FROM": "VibeAgent <signin@example.com>",
    "VIBE_AGENT_PUBLIC_URL": "https://va.example",
    "VIBE_AGENT_RATE_LIMIT_ENABLED": "0",
}


class FakeRedis:
    def __init__(self):
        self.data = {}

    def __call__(self, *args):
        cmd, key = args[0], args[1]
        if cmd == "SET":
            if "NX" in args[3:] and key in self.data:
                return None
            self.data[key] = args[2]
            return "OK"
        if cmd == "GET":
            return self.data.get(key)
        if cmd == "GETDEL":
            return self.data.pop(key, None)
        if cmd == "DEL":
            return int(self.data.pop(key, None) is not None)
        raise AssertionError(args)


class _Req:
    """Minimal stand-in for the BaseHTTPRequestHandler plumbing."""

    def __init__(self, handler_cls, headers=None, body=None):
        raw = json.dumps(body).encode() if body is not None else b""
        h = handler_cls.__new__(handler_cls)
        h.headers = {"Content-Length": str(len(raw)), "Host": "va.example", **(headers or {})}
        h.rfile = io.BytesIO(raw)
        h.wfile = io.BytesIO()
        self.sent = []
        h.send_response = lambda code: self.sent.append(("status", code))
        h.send_header = lambda k, v: self.sent.append((k, v))
        h.end_headers = lambda: None
        self.h = h

    @property
    def status(self):
        return next(v for k, v in self.sent if k == "status")

    @property
    def cookies(self):
        return [v for k, v in self.sent if k == "Set-Cookie"]

    def json(self):
        return json.loads(self.h.wfile.getvalue())


class EmailSignInTests(unittest.TestCase):
    def setUp(self):
        self.redis = FakeRedis()
        self.sent = []
        patches = [
            patch.dict(os.environ, ENV),
            patch.object(accounts, "_kv", side_effect=self.redis),
            patch.object(accounts, "_redis_ready", return_value=True),
            patch.object(accounts, "send_signin_email", side_effect=lambda e, link: self.sent.append((e, link))),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def _post(self, body, headers=None):
        from api import auth

        req = _Req(auth.handler, headers, body)
        req.h.do_POST()
        return req

    def _start(self, email="Person@Example.com"):
        res = self._post({"action": "email_start", "email": email})
        self.assertEqual(res.status, 200, res.json())
        return self.sent[-1][1].split("token=", 1)[1]

    def test_full_flow_sets_session_and_get_reports_it(self):
        token = self._start()
        self.assertEqual(self.sent[-1][0], "person@example.com")
        self.assertTrue(self.sent[-1][1].startswith("https://va.example/signin?token="))
        # Only the token's hash is stored.
        self.assertFalse(any(token in k or token in str(v) for k, v in self.redis.data.items()))

        res = self._post({"action": "email_verify", "token": token})
        self.assertEqual(res.status, 200)
        cookie = res.cookies[0]
        self.assertIn("HttpOnly", cookie)
        self.assertIn("Secure", cookie)
        sid = cookie.split(";", 1)[0].split("=", 1)[1]

        from api import auth
        get = _Req(auth.handler, {"Cookie": f"va_session={sid}"})
        get.h.do_GET()
        body = get.json()
        self.assertTrue(body["signed_in"])
        self.assertEqual(body["email"], "person@example.com")

    def test_link_works_only_once(self):
        token = self._start()
        self.assertEqual(self._post({"action": "email_verify", "token": token}).status, 200)
        again = self._post({"action": "email_verify", "token": token})
        self.assertEqual(again.status, 400)
        self.assertIn("expired or was already used", again.json()["error"])

    def test_bad_token_and_bad_email_rejected(self):
        self.assertEqual(self._post({"action": "email_verify", "token": "x" * 43}).status, 400)
        self.assertEqual(self._post({"action": "email_verify", "token": "../etc"}).status, 400)
        self.assertEqual(self._post({"action": "email_start", "email": "not-an-email"}).status, 400)
        self.assertEqual(self.sent, [])

    def test_signout_deletes_session(self):
        token = self._start()
        sid = self._post({"action": "email_verify", "token": token}).cookies[0].split(";")[0].split("=", 1)[1]
        out = self._post({"action": "signout"}, {"Cookie": f"va_session={sid}"})
        self.assertIn("Max-Age=0", out.cookies[0])
        self.assertIsNone(accounts.session_from_headers({"Cookie": f"va_session={sid}"}))

    def test_not_configured_returns_503(self):
        with patch.dict(os.environ, {"RESEND_API_KEY": ""}):
            res = self._post({"action": "email_start", "email": "a@example.com"})
        self.assertEqual(res.status, 503)

    def test_link_ignores_spoofed_host_when_public_url_set(self):
        self._post({"action": "email_start", "email": "a@example.com"}, {"Host": "evil.example"})
        self.assertTrue(self.sent[-1][1].startswith("https://va.example/"))


class PageTests(unittest.TestCase):
    def test_signin_page_offers_email_and_builder(self):
        from pathlib import Path

        html = (Path(__file__).resolve().parents[1] / "signin.html").read_text(encoding="utf-8")
        self.assertIn('"email_start"', html)
        self.assertIn('"email_verify"', html)
        self.assertIn('action: "unlock"', html)
        self.assertIn("history.replaceState", html)


if __name__ == "__main__":
    unittest.main()
