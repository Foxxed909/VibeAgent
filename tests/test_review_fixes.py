"""Regression tests for the bugs listed in REVIEW.md (H1–H5, M1–M3, M6)."""
from __future__ import annotations

import importlib
import io
import os
import pkgutil
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import api
from agent import builder, http_tools, job_store, orchestrator, rate_limit
from agent.findings import finding_from_line
from agent.product import resolve_stress
from api._security import rate_limit_key

SPA_SHELL = "<!doctype html><html><head><title>App</title></head><body><div id=root></div></body></html>"


class HandlerImportTests(unittest.TestCase):
    def test_every_api_handler_imports(self):
        for info in pkgutil.iter_modules(api.__path__ if hasattr(api, "__path__") else [os.path.dirname(api.__file__)]):
            with self.subTest(module=info.name):
                importlib.import_module(f"api.{info.name}")

    def test_api_index_health_returns_200(self):
        from api import index

        h = index.handler.__new__(index.handler)
        h.headers = {}
        h.wfile = io.BytesIO()
        sent = {}
        h.send_response = lambda code: sent.setdefault("code", code)
        h.send_header = lambda *a: None
        h.end_headers = lambda: None
        h.do_GET()
        self.assertEqual(sent["code"], 200)
        self.assertIn(b'"ok": true', h.wfile.getvalue())


class VercelLimitTests(unittest.TestCase):
    def test_function_count_fits_vercel_hobby(self):
        # Vercel Hobby deploys at most 12 serverless functions; a 13th fails
        # the whole deployment. Files starting with "_" are not functions.
        api_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__))) + "/api"
        functions = [f for f in os.listdir(api_dir) if f.endswith(".py") and not f.startswith("_")]
        self.assertLessEqual(len(functions), 12, sorted(functions))


class RateLimitKeyTests(unittest.TestCase):
    def _h(self, token):
        return SimpleNamespace(
            headers={"X-VibeAgent-Token": token, "X-Forwarded-For": "203.0.113.9"},
            client_address=("198.51.100.7", 4242),
        )

    def test_forwarded_ip_only_trusted_behind_a_known_proxy(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertIn(":ip:198.51.100.7", rate_limit_key(self._h(""), "scan"))
        with patch.dict(os.environ, {"VIBE_AGENT_TRUST_PROXY_HEADERS": "1"}, clear=True):
            self.assertIn(":ip:203.0.113.9", rate_limit_key(self._h(""), "scan"))

    def test_random_tokens_share_the_ip_bucket(self):
        with patch.dict(os.environ, {"VIBE_AGENT_API_TOKEN": "x" * 40, "VERCEL": "1"}):
            a = rate_limit_key(self._h("aaa"), "scan")
            b = rate_limit_key(self._h("bbb"), "scan")
        self.assertEqual(a, b)
        self.assertIn(":ip:203.0.113.9", a)

    def test_valid_token_gets_own_bucket(self):
        with patch.dict(os.environ, {"VIBE_AGENT_API_TOKEN": "x" * 40}):
            key = rate_limit_key(self._h("x" * 40), "scan")
        self.assertIn(":tok:", key)

    def test_missing_ttl_is_repaired(self):
        calls = []

        def fake_kv(timeout, *args):
            calls.append(args[0])
            return {"INCR": 7, "TTL": -1, "EXPIRE": 1}[args[0]]

        with patch.object(rate_limit, "_kv_enabled", return_value=True), patch.object(rate_limit, "_kv", side_effect=fake_kv):
            rate_limit.check("k", 5, 60)
        self.assertIn("EXPIRE", calls)


class StreamRateLimitTests(unittest.TestCase):
    def test_stream_applies_scan_rate_limit(self):
        import inspect
        from api import stream

        self.assertIn('check_rate_limit(self, "scan"', inspect.getsource(stream))


class FalsePositiveTests(unittest.TestCase):
    def test_senoria_ignores_css_masks(self):
        body = ".x{-webkit-mask-image:url(a.svg)} .task-list{} const api_key_label='Key';"
        with patch.object(http_tools, "_fetch", return_value=(200, body, {"content-type": "text/html"})):
            out = http_tools.tool_senoria("https://example.com/")
        self.assertNotIn("CRITICAL", out)

    def test_senoria_flags_real_key_shape(self):
        body = "const k = 'sk-proj-" + "A" * 32 + "';"
        with patch.object(http_tools, "_fetch", return_value=(200, body, {})):
            out = http_tools.tool_senoria("https://example.com/")
        self.assertIn("CRITICAL:", out)

    def test_leep_and_cache_audit_skip_spa_shell(self):
        with patch.object(http_tools, "_fetch", return_value=(200, SPA_SHELL, {"content-type": "text/html"})):
            leep = http_tools.tool_leep("https://example.com")
            cache = http_tools.tool_cache_audit("https://example.com")
        self.assertNotIn("OBSERVED:", leep)
        self.assertNotIn("OBSERVED:", cache)

    def test_harvest_ignores_prose_mentioning_critical(self):
        report = {"findings": [], "errors": []}
        orchestrator._harvest_findings("senoria", "No CRITICAL issues found", report, lambda *a, **k: None)
        self.assertEqual(report["findings"], [])

    def test_cors_wildcard_classified(self):
        f = finding_from_line("corscan", "OBSERVED: cross-origin reads allowed for https://evil.example (ACAO='*')")
        self.assertEqual(f["title"], "CORS wildcard allows any origin")


class CookieTests(unittest.TestCase):
    def test_every_set_cookie_is_audited(self):
        headers = {"set-cookie": "a=1; Secure; HttpOnly; SameSite=Lax\nsession=abc; Path=/"}
        with patch.object(http_tools, "_fetch", return_value=(200, "", headers)):
            out = http_tools.tool_phantom("https://example.com/")
        self.assertIn("Cookie a:", out)
        self.assertIn("OBSERVED: cookie session missing", out)


class JobListTests(unittest.TestCase):
    def test_list_jobs_uses_one_mget(self):
        calls = []

        def fake(*args):
            calls.append(args[0])
            if args[0] == "LRANGE":
                return ["job_a", "job_b"]
            if args[0] == "MGET":
                return ['{"job_id":"job_a","status":"completed"}', None]
            raise AssertionError(args)

        with patch.object(job_store, "_kv_enabled", return_value=True), patch.object(
            job_store, "_kv_command", side_effect=fake
        ), patch.object(job_store, "_valid_job_id", return_value=True):
            jobs = job_store.list_jobs(10)
        self.assertEqual(calls.count("MGET"), 1)
        self.assertNotIn("GET", calls)
        self.assertTrue(any(j.get("job_id") == "job_a" for j in jobs))


class MiscTests(unittest.TestCase):
    def test_builder_disabled_wins_over_env_digest(self):
        env = {"VIBE_AGENT_BUILDER_DISABLED": "1", "VIBE_AGENT_BUILDER_CODE_SHA256": "a" * 64}
        with patch.dict(os.environ, env):
            self.assertFalse(builder.is_configured())

    def test_stress_rounds_down_to_allowed_step(self):
        self.assertEqual(resolve_stress("enterprise", None, 15, "capped"), (10, "capped"))
        self.assertEqual(resolve_stress("enterprise", None, 99, "org"), (50, "org"))
        self.assertEqual(resolve_stress("enterprise", None, 2, "capped"), (5, "capped"))

    def test_tool_timeout_is_scoped_to_call(self):
        seen = []
        with patch.object(http_tools, "request_url", side_effect=lambda *a, **k: seen.append(k.get("timeout")) or (_ for _ in ()).throw(RuntimeError("x"))):
            http_tools.run_builtin("api_check", {"url": "https://example.com"}, timeout_s=3)
        self.assertEqual(http_tools._tool_timeout.get(), http_tools.DEFAULT_TOOL_TIMEOUT_S)
        self.assertIn(3, seen)


if __name__ == "__main__":
    unittest.main()
