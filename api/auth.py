"""/api/auth — user sign-in.

GET                                   -> {signed_in, email?, methods}
POST {action:"email_start", email}    -> emails a single-use sign-in link
POST {action:"email_verify", token}   -> uses the link, sets the session cookie
POST {action:"signout"}               -> ends the session
POST {action:"checkout", plan}        -> Stripe Checkout URL for Pro or Team (signed in)
POST {action:"portal"}                -> Stripe billing page URL (signed in, subscribed)
POST /api/billing/webhook             -> Stripe events (rewritten here with ?stripe=webhook)

Builder-code sign-in stays on /api/builder; ``methods.builder`` reports it here
so the sign-in page can show both.
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
from http.server import BaseHTTPRequestHandler

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from agent import accounts, billing, builder, log, rate_limit
from api._security import account_id, apply_cors, check_rate_limit, read_json_body, require_allowed_origin

_EMAIL_IP_LIMIT = int(os.environ.get("VIBE_AGENT_SIGNIN_IP_LIMIT") or "10")
_EMAIL_ADDR_LIMIT = 3
_WINDOW = 3600
_VERIFY_LIMIT = 30
_BILLING_LIMIT = 20
_WEBHOOK_MAX_BYTES = 256 * 1024


class handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if not require_allowed_origin(self):
            return
        session = accounts.session_from_headers(self.headers)
        body = {
            "ok": True,
            "signed_in": bool(session),
            "methods": {
                "email": accounts.email_configured(),
                "builder": builder.is_configured(),
                "google": False,
                "enterprise_sso": False,
            },
            "builder_unlocked": builder.is_builder_request(self),
        }
        body["billing"] = {"enabled": billing.is_configured(), "plans": billing.available_plans()}
        body["plan"] = "free"
        if session:
            body["email"] = session.get("email")
            account = account_id(session.get("email") or "")
            body["plan"] = billing.plan_for(account)
            body["has_subscription"] = bool(billing.plan_record(account).get("customer"))
        return self._json(200, body)

    def do_POST(self):
        if "stripe=webhook" in (getattr(self, "path", "") or ""):
            return self._stripe_webhook()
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
        action = str(data.get("action") or "").strip().lower()

        if action == "signout":
            accounts.end_session(self.headers)
            return self._json(200, {"ok": True, "signed_in": False}, cookies=[accounts.clear_session_cookie()])

        if action == "email_start":
            if not check_rate_limit(self, "signin-email", _EMAIL_IP_LIMIT, _WINDOW):
                return
            try:
                email = accounts.normalize_email(data.get("email"))
                # Per-address cap too, so one inbox can't be flooded from many IPs.
                addr_key = "rl:signin-addr:" + hashlib.sha256(email.encode()).hexdigest()[:24]
                if not rate_limit.check(addr_key, _EMAIL_ADDR_LIMIT, _WINDOW).allowed:
                    return self._json(429, {"ok": False, "error": "Too many sign-in emails for this address. Try again later."})
                accounts.start_email_signin(email, accounts.public_base_url(self.headers.get("Host")))
            except accounts.SignInError as exc:
                return self._json(400, {"ok": False, "error": str(exc)})
            except accounts.NotConfigured:
                return self._json(503, {"ok": False, "error": "Email sign-in isn't set up on this deployment yet."})
            except Exception as exc:
                error_id = log.log_exception("auth.email_start_failed", exc)
                return self._json(502, {"ok": False, "error": f"Couldn't send the email. Try again shortly. (error {error_id})"})
            # Same answer whether or not the address has signed in before.
            return self._json(200, {"ok": True, "sent": True})

        if action == "email_verify":
            if not check_rate_limit(self, "signin-verify", _VERIFY_LIMIT, _WINDOW):
                return
            try:
                result = accounts.finish_email_signin(data.get("token"))
            except accounts.SignInError as exc:
                return self._json(400, {"ok": False, "error": str(exc)})
            except accounts.NotConfigured:
                return self._json(503, {"ok": False, "error": "Email sign-in isn't set up on this deployment yet."})
            except Exception as exc:
                error_id = log.log_exception("auth.email_verify_failed", exc)
                return self._json(502, {"ok": False, "error": f"Sign-in failed. Try again. (error {error_id})"})
            return self._json(
                200,
                {"ok": True, "signed_in": True, "email": result["email"]},
                cookies=[accounts.session_cookie(result["sid"])],
            )

        if action in {"checkout", "portal"}:
            if not check_rate_limit(self, "billing", _BILLING_LIMIT, _WINDOW):
                return
            session = accounts.session_from_headers(self.headers)
            if not session or not session.get("email"):
                return self._json(401, {"ok": False, "error": "Sign in first.", "signin": True})
            email = session["email"]
            account = account_id(email)
            base_url = accounts.public_base_url(self.headers.get("Host"))
            try:
                if action == "checkout":
                    url = billing.start_checkout(account, email, str(data.get("plan") or ""), base_url)
                else:
                    url = billing.portal_url(account, base_url)
            except billing.BillingError as exc:
                return self._json(400, {"ok": False, "error": str(exc)})
            except billing.NotConfigured:
                return self._json(503, {"ok": False, "error": "Paid plans aren't open on this deployment yet."})
            except Exception as exc:
                error_id = log.log_exception("billing." + action + "_failed", exc)
                return self._json(502, {"ok": False, "error": f"Couldn't reach the payment provider. Try again shortly. (error {error_id})"})
            return self._json(200, {"ok": True, "url": url})

        return self._json(400, {"ok": False, "error": "unsupported action"})

    def _stripe_webhook(self):
        """Stripe events. Authenticated by signature, not by origin or cookie."""
        try:
            length = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            length = -1
        if length < 0 or length > _WEBHOOK_MAX_BYTES:
            return self._json(400, {"ok": False, "error": "invalid body"})
        payload = self.rfile.read(length) if length else b""
        if not billing.verify_signature(payload, self.headers.get("Stripe-Signature")):
            log.warning("billing.webhook_bad_signature")
            return self._json(400, {"ok": False, "error": "invalid signature"})
        try:
            event = json.loads(payload.decode("utf-8"))
            outcome = billing.handle_event(event if isinstance(event, dict) else {})
        except Exception as exc:
            error_id = log.log_exception("billing.webhook_failed", exc)
            # 500 makes Stripe retry later.
            return self._json(500, {"ok": False, "error": f"error {error_id}"})
        log.info("billing.webhook", type=str(event.get("type") or ""), outcome=outcome)
        return self._json(200, {"ok": True, "outcome": outcome})

    def do_OPTIONS(self):
        if not require_allowed_origin(self):
            return
        self.send_response(204)
        apply_cors(self)
        self.end_headers()

    def _json(self, code, body, cookies=None):
        payload = json.dumps(body).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        for cookie in cookies or ():
            self.send_header("Set-Cookie", cookie)
        apply_cors(self)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, format, *args):
        return
