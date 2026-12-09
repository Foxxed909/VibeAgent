"""Regression tests for the production-readiness pass.

Covers: server-side authorization statement, per-account report ownership,
structured error logging with error IDs, and the serverless time-budget notice.
"""
from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest.mock import patch

from agent import job_store, log
from agent.scope import CONFIRM_PHRASE
from api import _security
from api import job as job_api
from api import jobs as jobs_api
from api import report as report_api
from api import stream as stream_api

ALICE = {"email": "alice@example.com", "method": "email"}
BOB = {"email": "bob@example.com", "method": "email"}


def _make(handler_cls, *, body=None, headers=None, path="/"):
    raw = json.dumps(body).encode() if body is not None else b""
    h = handler_cls.__new__(handler_cls)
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


def _body(h):
    return json.loads(h.wfile.getvalue().decode())


def _owned(email, job_id="job_owned_123"):
    return {"job_id": job_id, "status": "completed", "findings": [],
            "owner": {"account": _security.account_id(email), "email": email}}


class ConfirmationTests(unittest.TestCase):
    def test_phrase_is_required_and_normalised(self):
        self.assertIsNotNone(_security.confirmation_error({}))
        self.assertIsNotNone(_security.confirmation_error({"confirmation": "yes"}))
        self.assertIsNone(_security.confirmation_error({"confirmation": CONFIRM_PHRASE}))
        self.assertIsNone(_security.confirmation_error({"confirmation": "  i own or am authorized   to test these targets "}))

    def test_live_stream_scan_without_phrase_is_refused(self):
        env = {"VIBE_AGENT_ALLOW_UNAUTHENTICATED_SCANS": "1", "VIBE_AGENT_RATE_LIMIT_ENABLED": "0"}
        h = _make(stream_api.handler, body={"targets": ["https://app.example"], "dry_run": False})
        with patch.dict(os.environ, env, clear=True), patch.object(stream_api, "ensure_durable_store"), \
                patch.object(stream_api, "run_job") as run:
            h.do_POST()
        self.assertEqual(h.status, 400)
        self.assertIn(CONFIRM_PHRASE, _body(h)["error"])
        run.assert_not_called()


class ReportOwnershipTests(unittest.TestCase):
    def _as(self, session):
        return patch("agent.accounts.session_from_headers", return_value=session)

    def test_unowned_reports_stay_link_readable(self):
        with self._as(None):
            self.assertTrue(_security.can_read_report(_make(job_api.handler), {"job_id": "x"}))

    def test_owned_reports_are_private_to_their_account(self):
        report = _owned(ALICE["email"])
        with self._as(ALICE):
            self.assertTrue(_security.can_read_report(_make(job_api.handler), report))
        with self._as(BOB):
            self.assertFalse(_security.can_read_report(_make(job_api.handler), report))
        with self._as(None):
            self.assertFalse(_security.can_read_report(_make(job_api.handler), report))

    def test_workspace_token_reads_everything(self):
        h = _make(job_api.handler, headers={"X-VibeAgent-Workspace-Token": "w" * 40})
        with self._as(None), patch.dict(os.environ, {"VIBE_AGENT_WORKSPACE_TOKEN": "w" * 40}):
            self.assertTrue(_security.can_read_report(h, _owned(ALICE["email"])))

    def test_job_and_report_endpoints_hide_other_accounts_reports(self):
        report = _owned(ALICE["email"])
        for mod, path in ((job_api, "/api/job?id=job_owned_123"),
                          (report_api, "/api/report?id=job_owned_123&format=json")):
            with self._as(BOB), patch.object(mod, "load_job", return_value=report):
                h = _make(mod.handler, path=path)
                h.do_GET()
            self.assertEqual(h.status, 404, mod.__name__)
            with self._as(ALICE), patch.object(mod, "load_job", return_value=report):
                h = _make(mod.handler, path=path)
                h.do_GET()
            self.assertEqual(h.status, 200, mod.__name__)

    def test_jobs_list_is_scoped_to_the_signed_in_account(self):
        with self._as(ALICE), patch.object(jobs_api, "list_jobs", return_value=[]) as lj, \
                patch.dict(os.environ, {}, clear=True):
            h = _make(jobs_api.handler, path="/api/jobs")
            h.do_GET()
        self.assertEqual(h.status, 200)
        self.assertEqual(lj.call_args.kwargs["account"], _security.account_id(ALICE["email"]))
        self.assertEqual(_body(h)["scope"], "account")

    def test_jobs_list_still_locked_without_sign_in_or_token(self):
        with self._as(None), patch.dict(os.environ, {"VIBE_AGENT_WORKSPACE_TOKEN": "w" * 40}, clear=True):
            h = _make(jobs_api.handler, path="/api/jobs")
            h.do_GET()
        self.assertEqual(h.status, 401)

    def test_list_jobs_filters_by_account_on_disk(self):
        with tempfile.TemporaryDirectory() as d, patch.object(job_store, "JOBS_DIR", Path(d)), \
                patch.object(job_store, "_kv_enabled", return_value=False):
            job_store.save_job(_owned(ALICE["email"], "job_alice_1"))
            job_store.save_job(_owned(BOB["email"], "job_bob_11"))
            job_store.save_job({"job_id": "job_anon_1", "status": "completed"})
            mine = job_store.list_jobs(account=_security.account_id(ALICE["email"]))
            everything = job_store.list_jobs()
        self.assertEqual([j["job_id"] for j in mine], ["job_alice_1"])
        self.assertEqual(len(everything), 3)


class LoggingTests(unittest.TestCase):
    def test_log_exception_writes_json_with_error_id(self):
        buf = io.StringIO()
        with redirect_stderr(buf):
            try:
                raise RuntimeError("boom")
            except RuntimeError as exc:
                error_id = log.log_exception("unit.test", exc, job_id="j1")
        record = json.loads(buf.getvalue().strip())
        self.assertRegex(error_id, r"^[0-9a-f]{8}$")
        self.assertEqual(record["error_id"], error_id)
        self.assertEqual(record["event"], "unit.test")
        self.assertIn("RuntimeError", record["traceback"])

    def test_failed_stream_scan_returns_an_error_id(self):
        env = {"VIBE_AGENT_ALLOW_UNAUTHENTICATED_SCANS": "1", "VIBE_AGENT_RATE_LIMIT_ENABLED": "0",
               "VIBE_AGENT_REQUIRE_OWNERSHIP": "0"}
        body = {"targets": ["https://app.example"], "confirmation": CONFIRM_PHRASE}
        h = _make(stream_api.handler, body=body)
        buf = io.StringIO()
        with patch.dict(os.environ, env, clear=True), patch.object(stream_api, "ensure_durable_store"), \
                patch.object(stream_api, "run_job", side_effect=RuntimeError("provider exploded")), \
                patch("agent.accounts.session_from_headers", return_value=None), redirect_stderr(buf):
            h.do_POST()
        events = [json.loads(line[6:]) for line in h.wfile.getvalue().decode().splitlines() if line.startswith("data: ")]
        final = events[-1]
        self.assertFalse(final["ok"])
        self.assertIn(final["error_id"], final["error"])
        self.assertNotIn("provider exploded", final["error"])  # details stay in the logs
        self.assertIn(final["error_id"], buf.getvalue())


class TimeBudgetTests(unittest.TestCase):
    def test_budget_defaults_to_180s_on_vercel_and_none_elsewhere(self):
        from agent import orchestrator

        with patch.dict(os.environ, {"VERCEL": "1"}, clear=True):
            self.assertEqual(orchestrator._investigation_budget_s(), 180.0)
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(orchestrator._investigation_budget_s(), 0.0)
        with patch.dict(os.environ, {"VIBE_AGENT_INVESTIGATE_BUDGET_S": "600"}, clear=True):
            self.assertEqual(orchestrator._investigation_budget_s(), 600.0)


if __name__ == "__main__":
    unittest.main()
