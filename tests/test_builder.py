from __future__ import annotations

import hashlib
import io
import json
import os
import unittest
from unittest.mock import patch

from agent import builder
from agent.depth import get_depth
from agent.models import OpenRouterError, validate_requested_model
from agent.product import resolve_builder_depth, resolve_builder_stress, resolve_depth
from api import builder as builder_api
from api import stream as stream_api
from api import verify_target as verify_api

CODE = "owner-secret-code-123"
ENV = {"VIBE_AGENT_BUILDER_CODE": CODE, "VIBE_AGENT_RATE_LIMIT_ENABLED": "0"}


def _make(handler_cls, *, body=None, headers=None, path="/"):
    raw = json.dumps(body).encode() if body is not None else b""
    h = handler_cls.__new__(handler_cls)
    h.headers = {"Content-Length": str(len(raw)), **(headers or {})}
    h.rfile = io.BytesIO(raw)
    h.wfile = io.BytesIO()
    h.path = path
    h.status = None
    h.sent = []
    h.send_response = lambda code: setattr(h, "status", code)
    h.send_header = lambda k, v: h.sent.append((k, v))
    h.end_headers = lambda: None
    return h


def _json(h):
    return json.loads(h.wfile.getvalue().decode())


def _cookie_header(token):
    return {"Cookie": f"{builder.COOKIE_NAME}={token}"}


class BuilderCodeTests(unittest.TestCase):
    def test_plain_and_hashed_codes(self):
        with patch.dict(os.environ, {"VIBE_AGENT_BUILDER_CODE": CODE}, clear=True):
            self.assertTrue(builder.check_code(CODE))
            self.assertFalse(builder.check_code("wrong-code-xxxxxx"))
        digest = hashlib.sha256(CODE.encode()).hexdigest()
        with patch.dict(os.environ, {"VIBE_AGENT_BUILDER_CODE_SHA256": digest}, clear=True):
            self.assertTrue(builder.check_code(CODE))

    def test_unconfigured_or_short_code_never_unlocks(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertFalse(builder.is_configured())
            self.assertFalse(builder.check_code(CODE))
        with patch.dict(os.environ, {"VIBE_AGENT_BUILDER_CODE": "short"}, clear=True):
            self.assertFalse(builder.is_configured())

    def test_full_secret_url_is_accepted(self):
        with patch.dict(os.environ, {"VIBE_AGENT_BUILDER_CODE": CODE}, clear=True):
            self.assertTrue(builder.check_code(f"/code:{CODE}%Foxxed909%Unlocked%anmol"))
            self.assertTrue(builder.check_code(f"code:{CODE}%Foxxed909%Unlocked%"))

    def test_session_is_signed_and_rotates_with_code(self):
        with patch.dict(os.environ, {"VIBE_AGENT_BUILDER_CODE": CODE}, clear=True):
            token = builder.issue_session("me")
            self.assertEqual(builder.read_session(token)["label"], "me")
            body, sig = token.rsplit(".", 1)
            self.assertIsNone(builder.read_session(body + "." + sig[::-1]))
        with patch.dict(os.environ, {"VIBE_AGENT_BUILDER_CODE": "a-different-code-456"}, clear=True):
            self.assertIsNone(builder.read_session(token))

    def test_expired_session_is_rejected(self):
        with patch.dict(os.environ, {"VIBE_AGENT_BUILDER_CODE": CODE}, clear=True):
            with patch.object(builder, "SESSION_TTL", -10):
                token = builder.issue_session()
            self.assertIsNone(builder.read_session(token))


class BuilderPrivilegeTests(unittest.TestCase):
    def test_max_depth_only_for_builder(self):
        self.assertEqual(resolve_depth("enterprise", "max", None), "standard")
        self.assertEqual(resolve_builder_depth("max"), "max")
        self.assertEqual(get_depth("max").max_rounds, 24)

    def test_builder_stress_snaps_to_supported_multipliers(self):
        self.assertEqual(resolve_builder_stress(50, None), (50, "org"))
        self.assertEqual(resolve_builder_stress(12, "capped"), (10, "capped"))
        self.assertEqual(resolve_builder_stress(None, None), (None, "capped"))

    def test_custom_models_only_inside_builder_context(self):
        with self.assertRaises(OpenRouterError):
            validate_requested_model("anthropic/claude-sonnet-5-5")
        token = builder.activate()
        try:
            self.assertEqual(validate_requested_model("anthropic/claude-sonnet-5-5"), "anthropic/claude-sonnet-5-5")
            with self.assertRaises(OpenRouterError):
                validate_requested_model("bad model; rm -rf")
        finally:
            builder.deactivate(token)


class BuilderApiTests(unittest.TestCase):
    def test_unlock_sets_httponly_cookie_and_status(self):
        with patch.dict(os.environ, ENV, clear=True):
            h = _make(builder_api.handler, body={"action": "unlock", "code": CODE, "label": "me"})
            h.do_POST()
            self.assertEqual(h.status, 200)
            cookie = dict(h.sent)["Set-Cookie"]
            self.assertIn("HttpOnly", cookie)
            self.assertIn("SameSite=Strict", cookie)
            token = cookie.split(";", 1)[0].split("=", 1)[1]

            g = _make(builder_api.handler, headers=_cookie_header(token))
            g.do_GET()
            body = _json(g)
            self.assertTrue(body["unlocked"])
            self.assertIn("redis", body["setup"])

    def test_wrong_code_is_rejected_and_status_hides_setup(self):
        with patch.dict(os.environ, ENV, clear=True):
            h = _make(builder_api.handler, body={"action": "unlock", "code": "nope-nope-nope"})
            h.do_POST()
            self.assertEqual(h.status, 401)
            g = _make(builder_api.handler)
            g.do_GET()
            self.assertNotIn("setup", _json(g))

    def test_setup_status_never_returns_secret_values(self):
        env = {**ENV, "OPENROUTER_API_KEY": "sk-or-secret", "KV_REST_API_TOKEN": "kv-secret"}
        with patch.dict(os.environ, env, clear=True):
            dumped = json.dumps(builder.setup_status())
            self.assertNotIn("sk-or-secret", dumped)
            self.assertNotIn("kv-secret", dumped)


class BuilderStreamTests(unittest.TestCase):
    def _stream(self, body, headers):
        h = _make(stream_api.handler, body=body, headers=headers)
        h.do_POST()
        events = [
            json.loads(chunk[6:]) for chunk in h.wfile.getvalue().decode().split("\n\n")
            if chunk.startswith("data: ")
        ]
        return h, events

    def test_builder_dry_run_needs_no_invite_keys_or_redis(self):
        env = {**ENV, "VERCEL": "1", "VIBE_AGENT_REQUIRE_CUSTOMER_KEYS": "1"}
        with patch.dict(os.environ, env, clear=True):
            token = builder.issue_session()
            h, events = self._stream(
                {"targets": ["https://demo.vercel.app"], "tier": "enterprise", "depth": "max",
                 "model": "anthropic/claude-sonnet-5-5", "dry_run": True},
                _cookie_header(token),
            )
        final = events[-1]
        self.assertTrue(final["ok"], final)
        self.assertEqual(final["report"]["depth"], "max")
        self.assertFalse(final["report"]["stored"])

    def test_non_builder_still_needs_access(self):
        env = {**ENV, "VIBE_AGENT_INVITE_CODE_SHA256": "0" * 64}
        with patch.dict(os.environ, env, clear=True):
            h = _make(stream_api.handler, body={"targets": ["https://demo.vercel.app"], "app_name": "x"})
            h.do_POST()
        self.assertEqual(h.status, 401)

    def test_builder_live_scan_still_requires_ownership(self):
        env = {**ENV, "VIBE_AGENT_REQUIRE_OWNERSHIP": "1"}
        with patch.dict(os.environ, env, clear=True):
            token = builder.issue_session()
            h = _make(stream_api.handler, body={"targets": ["https://demo.vercel.app"]},
                      headers=_cookie_header(token))
            h.do_POST()
        self.assertEqual(h.status, 403)
        self.assertIn("ownership", _json(h)["error"].lower())


class BuilderVerifyTests(unittest.TestCase):
    def test_builder_can_approve_only_owner_listed_hosts(self):
        env = {**ENV, "VIBE_AGENT_VERIFICATION_SECRET": "v" * 40,
               "VIBE_AGENT_OWNER_APPROVED_HOSTS": "vibe-agent-six.vercel.app"}
        with patch.dict(os.environ, env, clear=True):
            token = builder.issue_session()
            ok = _make(verify_api.handler, body={"action": "approve", "target": "https://vibe-agent-six.vercel.app"},
                       headers=_cookie_header(token))
            ok.do_POST()
            self.assertEqual(ok.status, 200, _json(ok))
            no = _make(verify_api.handler, body={"action": "approve", "target": "https://someone-else.com"},
                       headers=_cookie_header(token))
            no.do_POST()
            self.assertEqual(no.status, 400)
            anon = _make(verify_api.handler, body={"action": "approve", "target": "https://vibe-agent-six.vercel.app"})
            anon.do_POST()
            self.assertIn(anon.status, (401, 503))


if __name__ == "__main__":
    unittest.main()
