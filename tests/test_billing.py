"""Paid plans: Stripe webhook verification, plan records and scan entitlements."""
from __future__ import annotations

import hashlib
import hmac
import io
import json
import os
import time
import unittest
from unittest.mock import patch

from agent import billing, job_store
from agent.product import resolve_depth, resolve_stress
from api import _security
from api import auth as auth_api

ALICE = {"email": "alice@example.com", "method": "email"}
ACCT = _security.account_id(ALICE["email"])
SECRET = "whsec_test_secret"
STRIPE_ENV = {
    "STRIPE_SECRET_KEY": "sk_test_x",
    "STRIPE_WEBHOOK_SECRET": SECRET,
    "STRIPE_PRICE_PRO": "price_pro",
    "STRIPE_PRICE_TEAM": "price_team",
}


class FakeKV:
    def __init__(self):
        self.data = {}

    def __call__(self, *args):
        cmd = args[0]
        if cmd == "GET":
            return self.data.get(args[1])
        if cmd == "SET":
            key, value = args[1], args[2]
            if "NX" in args and key in self.data:
                return None
            self.data[key] = value
            return "OK"
        raise AssertionError(cmd)


def _make(handler_cls, *, raw=b"", headers=None, path="/"):
    h = handler_cls.__new__(handler_cls)
    h.headers = {"Content-Length": str(len(raw)), **(headers or {})}
    h.rfile = io.BytesIO(raw)
    h.wfile = io.BytesIO()
    h.path = path
    h.client_address = ("198.51.100.1", 1)
    h.status = None
    h.send_response = lambda code: setattr(h, "status", code)
    h.send_header = lambda k, v: None
    h.end_headers = lambda: None
    return h


def _sign(payload: bytes, ts=None) -> str:
    ts = str(int(ts if ts is not None else time.time()))
    sig = hmac.new(SECRET.encode(), ts.encode() + b"." + payload, hashlib.sha256).hexdigest()
    return f"t={ts},v1={sig}"


class BillingTestCase(unittest.TestCase):
    def setUp(self):
        self.kv = FakeKV()
        patches = [
            patch.dict(os.environ, STRIPE_ENV, clear=False),
            patch.object(job_store, "_kv_enabled", return_value=True),
            patch.object(job_store, "_kv_command", side_effect=self.kv),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)


class SignatureTests(BillingTestCase):
    def test_valid_signature(self):
        self.assertTrue(billing.verify_signature(b"{}", _sign(b"{}")))

    def test_tampered_or_stale_or_missing(self):
        self.assertFalse(billing.verify_signature(b'{"x":1}', _sign(b"{}")))
        self.assertFalse(billing.verify_signature(b"{}", _sign(b"{}", ts=time.time() - 3600)))
        self.assertFalse(billing.verify_signature(b"{}", None))
        self.assertFalse(billing.verify_signature(b"{}", "t=abc,v1=00"))


class PlanRecordTests(BillingTestCase):
    def _event(self, kind, obj, event_id="evt_1"):
        return {"id": event_id, "type": kind, "data": {"object": obj}}

    def test_checkout_then_cancel(self):
        self.assertEqual(billing.plan_for(ACCT), "free")
        billing.handle_event(self._event("checkout.session.completed", {
            "client_reference_id": ACCT, "customer": "cus_1", "subscription": "sub_1",
            "metadata": {"account": ACCT, "plan": "pro"},
        }))
        self.assertEqual(billing.plan_for(ACCT), "pro")
        billing.handle_event(self._event("customer.subscription.deleted", {
            "id": "sub_1", "customer": "cus_1", "status": "canceled", "metadata": {},
        }, event_id="evt_2"))
        self.assertEqual(billing.plan_for(ACCT), "free")

    def test_past_due_is_not_entitled_and_duplicates_are_ignored(self):
        billing.handle_event(self._event("customer.subscription.updated", {
            "id": "sub_1", "customer": "cus_1", "status": "past_due",
            "metadata": {"account": ACCT, "plan": "team"},
        }))
        self.assertEqual(billing.plan_for(ACCT), "free")
        again = billing.handle_event(self._event("customer.subscription.updated", {}, event_id="evt_1"))
        self.assertEqual(again, "duplicate")

    def test_unknown_plan_is_ignored(self):
        out = billing.handle_event(self._event("checkout.session.completed", {
            "client_reference_id": ACCT, "metadata": {"account": ACCT, "plan": "platinum"},
        }))
        self.assertEqual(out, "ignored")
        self.assertEqual(billing.plan_for(ACCT), "free")


class WebhookEndpointTests(BillingTestCase):
    def test_signed_event_activates_plan(self):
        payload = json.dumps({"id": "evt_9", "type": "checkout.session.completed", "data": {"object": {
            "client_reference_id": ACCT, "customer": "cus_9", "metadata": {"account": ACCT, "plan": "team"},
        }}}).encode()
        h = _make(auth_api.handler, raw=payload, headers={"Stripe-Signature": _sign(payload)},
                  path="/api/auth?stripe=webhook")
        h.do_POST()
        self.assertEqual(h.status, 200)
        self.assertEqual(billing.plan_for(ACCT), "team")

    def test_unsigned_event_is_refused(self):
        payload = b'{"type":"checkout.session.completed"}'
        h = _make(auth_api.handler, raw=payload, path="/api/auth?stripe=webhook")
        h.do_POST()
        self.assertEqual(h.status, 400)


class CheckoutTests(BillingTestCase):
    def test_checkout_requires_sign_in(self):
        raw = json.dumps({"action": "checkout", "plan": "pro"}).encode()
        with patch("agent.accounts.session_from_headers", return_value=None), \
                patch.dict(os.environ, {"VIBE_AGENT_RATE_LIMIT_ENABLED": "0"}):
            h = _make(auth_api.handler, raw=raw, path="/api/auth")
            h.do_POST()
        self.assertEqual(h.status, 401)

    def test_checkout_sends_account_and_plan_to_stripe(self):
        raw = json.dumps({"action": "checkout", "plan": "pro"}).encode()
        with patch("agent.accounts.session_from_headers", return_value=ALICE), \
                patch.dict(os.environ, {"VIBE_AGENT_RATE_LIMIT_ENABLED": "0"}), \
                patch.object(billing, "_stripe", return_value={"url": "https://checkout.stripe.com/c/x"}) as stripe:
            h = _make(auth_api.handler, raw=raw, path="/api/auth", headers={"Host": "app.example"})
            h.do_POST()
        self.assertEqual(h.status, 200)
        params = stripe.call_args.args[1]
        self.assertEqual(params["line_items"][0]["price"], "price_pro")
        self.assertEqual(params["metadata"], {"account": ACCT, "plan": "pro"})
        self.assertEqual(params["customer_email"], ALICE["email"])

    def test_billing_off_without_keys(self):
        with patch.dict(os.environ, {"STRIPE_SECRET_KEY": ""}):
            self.assertFalse(billing.is_configured())
            self.assertEqual(billing.available_plans(), [])


class EntitlementTests(BillingTestCase):
    def _set_plan(self, plan):
        self.kv.data["vibeagent:billing:plan:" + ACCT] = json.dumps({"plan": plan, "status": "active"})

    def test_depth_and_stress_by_plan(self):
        self.assertEqual(resolve_depth("hobby", "deep", None, "free"), "standard")
        self.assertEqual(resolve_depth("hobby", "deep", None, "pro"), "deep")
        self.assertEqual(resolve_stress("enterprise", None, 10, "capped", "pro")[0], 10)  # enterprise tier itself allows
        self.assertIsNone(resolve_stress("hobby", None, 10, "capped", "pro")[0])
        self.assertEqual(resolve_stress("hobby", None, 10, "capped", "team")[0], 10)

    def test_scan_access_from_plan(self):
        with patch("agent.accounts.session_from_headers", return_value=ALICE), \
                patch.dict(os.environ, {"VIBE_AGENT_INVITE_CODE_SHA256": "0" * 64}):
            h = _make(auth_api.handler)
            self.assertFalse(_security.require_scan_access(h, None, "hobby"))
            self.assertEqual(h.status, 401)
            self._set_plan("pro")
            self.assertTrue(_security.require_scan_access(_make(auth_api.handler), None, "hobby"))
            h = _make(auth_api.handler)
            self.assertFalse(_security.require_scan_access(h, None, "enterprise"))
            self.assertEqual(h.status, 402)
            self._set_plan("team")
            self.assertTrue(_security.require_scan_access(_make(auth_api.handler), None, "enterprise"))

    def test_paid_reports_are_kept_longer(self):
        self.assertEqual(job_store.report_ttl({"plan": "pro"}), job_store.PAID_TTL_SECONDS)
        self.assertEqual(job_store.report_ttl({}), job_store.TTL_SECONDS)


if __name__ == "__main__":
    unittest.main()
