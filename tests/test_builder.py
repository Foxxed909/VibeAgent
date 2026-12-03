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

CODE = "owner-secret-code-123-long-enough"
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


def _cookie_header(code=CODE):
    # What the browser sends back after /api/builder sets the cookies.
    pairs = [c.split(";", 1)[0] for c in builder.session_cookies(code, "me")]
    return {"Cookie": "; ".join(pairs)}


class BuilderCodeTests(unittest.TestCase):
    def test_plain_and_hashed_codes(self):
        with patch.dict(os.environ, {"VIBE_AGENT_BUILDER_CODE": CODE}, clear=True):
            self.assertTrue(builder.check_code(CODE))
            self.assertFalse(builder.check_code("wrong-code-xxxxxx"))
        digest = hashlib.sha256(CODE.encode()).hexdigest()
        with patch.dict(os.environ, {"VIBE_AGENT_BUILDER_CODE_SHA256": digest}, clear=True):
            self.assertTrue(builder.check_code(CODE))

    def test_committed_hash_only_applies_on_the_owner_project(self):
        owner = {"VERCEL_PROJECT_PRODUCTION_URL": "vibe-agent-six.vercel.app"}
        with patch.dict(os.environ, owner, clear=True):
            self.assertTrue(builder.is_configured())
            self.assertFalse(builder.check_code(CODE))
            self.assertFalse(builder.check_code("short"))
        with patch.dict(os.environ, {**owner, "VIBE_AGENT_BUILDER_DISABLED": "1"}, clear=True):
            self.assertFalse(builder.is_configured())

    def test_forks_and_self_hosts_do_not_accept_the_owner_code(self):
        # A "Deploy to Vercel" clone gets its own production domain.
        for env in ({}, {"VERCEL_PROJECT_PRODUCTION_URL": "someone-else.vercel.app"}):
            with patch.dict(os.environ, env, clear=True):
                self.assertFalse(builder.is_configured())

    def test_short_env_code_is_ignored(self):
        with patch.dict(os.environ, {"VIBE_AGENT_BUILDER_CODE": "only-twenty-chars-xx"}, clear=True):
            self.assertFalse(builder.is_configured())

    def test_committed_hash_is_a_real_sha256(self):
        self.assertRegex(builder.DEFAULT_CODE_SHA256, r"^[0-9a-f]{64}$")

    def test_full_secret_url_is_accepted(self):
        with patch.dict(os.environ, {"VIBE_AGENT_BUILDER_CODE": CODE}, clear=True):
            self.assertTrue(builder.check_code(f"/code:{CODE}%Foxxed909%Unlocked%anmol"))
            self.assertTrue(builder.check_code(f"code:{CODE}%Foxxed909%Unlocked%"))

    def test_cookie_session_is_rechecked_every_request(self):
        with patch.dict(os.environ, {"VIBE_AGENT_BUILDER_CODE": CODE}, clear=True):
            session = builder.session_from_headers(_cookie_header())
            self.assertEqual(session["code"], CODE)
            self.assertEqual(session["label"], "me")
            self.assertIsNone(builder.session_from_headers(_cookie_header("wrong-code-but-long")))
            self.assertIsNone(builder.session_from_headers({"Cookie": "va_builder=%%%"}))
        with patch.dict(os.environ, {"VIBE_AGENT_BUILDER_CODE": "a-different-code-456-also-long-enough"}, clear=True):
            self.assertIsNone(builder.session_from_headers(_cookie_header()))

    def test_expired_or_tampered_cookie_is_refused(self):
        with patch.dict(os.environ, {"VIBE_AGENT_BUILDER_CODE": CODE}, clear=True):
            past = builder._session_value(CODE, now=0)
            self.assertIsNone(builder.session_from_headers({"Cookie": f"va_builder={past}"}))
            prefix, code_b64, exp, mac = builder._session_value(CODE).split(".")
            later = ".".join([prefix, code_b64, str(int(exp) + 10**8), mac])
            self.assertIsNone(builder.session_from_headers({"Cookie": f"va_builder={later}"}))

    def test_secret_signed_cookie_never_contains_the_code(self):
        env = {"VIBE_AGENT_BUILDER_CODE": CODE, "VIBE_AGENT_BUILDER_SESSION_SECRET": "s" * 40}
        with patch.dict(os.environ, env, clear=True):
            header = _cookie_header()
            self.assertNotIn(builder._b64(CODE.encode()), header["Cookie"])
            session = builder.session_from_headers(header)
            self.assertTrue(session["code"].startswith("derived:"))
            proof = builder.issue_proof(session["code"], "other.example")
            self.assertTrue(builder.proof_valid(session["code"], "https://other.example", proof))
        with patch.dict(os.environ, {**env, "VIBE_AGENT_BUILDER_SESSION_SECRET": "t" * 40}, clear=True):
            self.assertIsNone(builder.session_from_headers(header))  # secret rotated
        with patch.dict(os.environ, {**env, "VIBE_AGENT_BUILDER_CODE": "z" * 30}, clear=True):
            self.assertIsNone(builder.session_from_headers(header))  # code rotated

    def test_non_ascii_proof_does_not_crash(self):
        self.assertFalse(builder.proof_valid(CODE, "https://other.example", "vab.\u00ff.\u00ff"))

    def test_cookies_are_httponly_secure_strict(self):
        for cookie in builder.session_cookies(CODE, "me"):
            self.assertIn("HttpOnly", cookie)
            self.assertIn("Secure", cookie)
            self.assertIn("SameSite=Strict", cookie)


class BuilderProofTests(unittest.TestCase):
    def test_owner_hosts_need_no_proof_others_need_a_signed_one(self):
        self.assertTrue(builder.proof_valid(CODE, "https://vibe-agent-six.vercel.app", None))
        self.assertFalse(builder.proof_valid(CODE, "https://other.example", None))
        proof = builder.issue_proof(CODE, "other.example")
        self.assertTrue(builder.proof_valid(CODE, "https://other.example", proof))
        self.assertFalse(builder.proof_valid(CODE, "https://third.example", proof))
        self.assertFalse(builder.proof_valid("another-long-code-xyz", "https://other.example", proof))

    def test_confirm_requires_the_challenge_file(self):
        from types import SimpleNamespace
        token = builder.challenge_token(CODE, "other.example")
        good = SimpleNamespace(status=200, body=token.encode())
        bad = SimpleNamespace(status=200, body=b"nope")
        with patch("agent.net_safety.request_url", return_value=good):
            result = builder.verify_action(CODE, "https://other.example", "confirm")
        self.assertTrue(builder.proof_valid(CODE, "https://other.example", result["proof"]))
        with patch("agent.net_safety.request_url", return_value=bad):
            with self.assertRaises(builder.BuilderVerificationError):
                builder.verify_action(CODE, "https://other.example", "confirm")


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
        token = builder.activate(CODE)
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
            cookies = [v.split(";", 1)[0] for k, v in h.sent if k == "Set-Cookie"]
            self.assertEqual(len(cookies), 2)

            g = _make(builder_api.handler, headers={"Cookie": "; ".join(cookies)})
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
            h, events = self._stream(
                {"targets": ["https://demo.vercel.app"], "tier": "enterprise", "depth": "max",
                 "model": "anthropic/claude-sonnet-5-5", "dry_run": True},
                _cookie_header(),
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
            h = _make(stream_api.handler, body={"targets": ["https://demo.vercel.app"]},
                      headers=_cookie_header())
            h.do_POST()
        self.assertEqual(h.status, 403)
        self.assertIn("ownership", _json(h)["error"].lower())


class BuilderVerifyTests(unittest.TestCase):
    def test_builder_approves_own_hosts_without_any_vercel_env(self):
        with patch.dict(os.environ, ENV, clear=True):
            ok = _make(verify_api.handler, body={"action": "approve", "target": "https://vibe-agent-six.vercel.app"},
                       headers=_cookie_header())
            ok.do_POST()
            self.assertEqual(ok.status, 200, _json(ok))
            no = _make(verify_api.handler, body={"action": "approve", "target": "https://someone-else.com"},
                       headers=_cookie_header())
            no.do_POST()
            self.assertEqual(no.status, 400)
            anon = _make(verify_api.handler, body={"action": "approve", "target": "https://vibe-agent-six.vercel.app"})
            anon.do_POST()
            self.assertIn(anon.status, (401, 503))

    def test_builder_proof_passes_the_live_ownership_gate(self):
        proof = builder.issue_proof(CODE, "other.example")
        fake_report = {"job_id": "job_abcdef", "status": "completed", "findings": []}
        with patch.dict(os.environ, {**ENV, "VIBE_AGENT_REQUIRE_OWNERSHIP": "1"}, clear=True):
            with patch.object(stream_api, "run_job", return_value=fake_report) as run, \
                 patch.object(stream_api, "durable_store_available", return_value=False):
                h = _make(stream_api.handler, body={
                    "targets": ["https://other.example"],
                    "ownership_proofs": {"https://other.example": proof},
                }, headers=_cookie_header())
                h.do_POST()
        self.assertEqual(h.status, 200)
        run.assert_called_once()


if __name__ == "__main__":
    unittest.main()
