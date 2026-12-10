"""Paid plans: Free, Pro and Team, sold through Stripe Checkout.

Off until the deployment sets ``STRIPE_SECRET_KEY``, ``STRIPE_WEBHOOK_SECRET``
and a price ID per plan (``STRIPE_PRICE_PRO``, ``STRIPE_PRICE_TEAM``). Until
then every account is on Free and nothing here makes a network call.

What a plan grants (enforced on the server, see ``api/_security.py`` and
``agent/product.py``):

* Free: the browser demo, dry runs, and live scans only with a private invite.
* Pro: live scans of verified hosts on the Hobby scope, Quick/Standard/Deep
  depth, and reports kept 30 days.
* Team: everything in Pro, plus the Enterprise scope (IP ranges, company
  contacts) and capped or org-managed stress checks.

Plans belong to a signed-in account (email sign-in). Stripe tells us about
purchases, renewals and cancellations through a signed webhook; the record is
kept in Redis under the account's ID. Card details never touch this server.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Optional

from . import job_store

PLANS = ("free", "pro", "team")
PAID_PLANS = ("pro", "team")
PLAN_LABELS = {"free": "Free", "pro": "Pro", "team": "Team"}
ACTIVE_STATUSES = {"active", "trialing"}
STRIPE_API = "https://api.stripe.com/v1"
WEBHOOK_TOLERANCE = 300  # seconds

_PLAN_PREFIX = "vibeagent:billing:plan:"
_CUSTOMER_PREFIX = "vibeagent:billing:customer:"
_EVENT_PREFIX = "vibeagent:billing:event:"


class BillingError(ValueError):
    """A problem the caller can act on (unknown plan, no subscription)."""


class NotConfigured(RuntimeError):
    """Stripe keys or Redis are missing."""


def _env(name: str) -> str:
    return (os.environ.get(name) or "").strip()


def price_id(plan: str) -> str:
    return _env("STRIPE_PRICE_" + plan.upper()) if plan in PAID_PLANS else ""


def is_configured() -> bool:
    return bool(
        _env("STRIPE_SECRET_KEY")
        and _env("STRIPE_WEBHOOK_SECRET")
        and any(price_id(p) for p in PAID_PLANS)
        and job_store._kv_enabled()
    )


def available_plans() -> list[str]:
    return [p for p in PAID_PLANS if price_id(p)] if is_configured() else []


# ---------------------------------------------------------------------------
# Plan records
# ---------------------------------------------------------------------------

def _decode(raw: Any) -> Optional[dict]:
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8")
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except ValueError:
            return None
    return raw if isinstance(raw, dict) else None


def plan_record(account: Optional[str]) -> dict:
    """The stored subscription for an account, or a Free record."""
    if not account or not job_store._kv_enabled():
        return {"plan": "free"}
    try:
        record = _decode(job_store._kv_command("GET", _PLAN_PREFIX + account))
    except Exception:
        record = None
    return record or {"plan": "free"}


def plan_for(account: Optional[str]) -> str:
    """The plan an account may use right now: a paid plan only while active."""
    record = plan_record(account)
    plan = record.get("plan")
    if plan in PAID_PLANS and record.get("status") in ACTIVE_STATUSES:
        return plan
    return "free"


def _save_record(account: str, record: dict) -> None:
    job_store._kv_command("SET", _PLAN_PREFIX + account, json.dumps(record))
    customer = record.get("customer")
    if customer:
        job_store._kv_command("SET", _CUSTOMER_PREFIX + customer, account)


# ---------------------------------------------------------------------------
# Stripe API
# ---------------------------------------------------------------------------

def _flatten(data: dict, prefix: str = "") -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for key, value in data.items():
        name = f"{prefix}[{key}]" if prefix else key
        if isinstance(value, dict):
            out.extend(_flatten(value, name))
        elif isinstance(value, list):
            for i, item in enumerate(value):
                if isinstance(item, dict):
                    out.extend(_flatten(item, f"{name}[{i}]"))
                else:
                    out.append((f"{name}[{i}]", str(item)))
        elif isinstance(value, bool):
            out.append((name, "true" if value else "false"))
        elif value is not None:
            out.append((name, str(value)))
    return out


def _stripe(path: str, data: dict) -> dict:
    key = _env("STRIPE_SECRET_KEY")
    if not key:
        raise NotConfigured("STRIPE_SECRET_KEY is not set")
    body = urllib.parse.urlencode(_flatten(data)).encode("ascii")
    request = urllib.request.Request(
        STRIPE_API + path,
        data=body,
        method="POST",
        headers={
            "Authorization": "Bearer " + key,
            "Content-Type": "application/x-www-form-urlencoded",
            "Stripe-Version": "2024-06-20",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        try:
            message = json.loads(exc.read().decode("utf-8")).get("error", {}).get("message")
        except Exception:
            message = None
        raise RuntimeError(f"Stripe request failed ({exc.code}): {message or 'no detail'}") from exc


def start_checkout(account: str, email: str, plan: str, base_url: str) -> str:
    """Create a Stripe Checkout session and return its URL."""
    if not is_configured():
        raise NotConfigured("billing is not configured")
    plan = (plan or "").strip().lower()
    price = price_id(plan)
    if plan not in PAID_PLANS or not price:
        raise BillingError("That plan isn't available.")
    if plan_for(account) == plan:
        raise BillingError(f"You're already on {PLAN_LABELS[plan]}. Use Manage billing to change it.")
    record = plan_record(account)
    params: dict[str, Any] = {
        "mode": "subscription",
        "line_items": [{"price": price, "quantity": 1}],
        "success_url": f"{base_url}/app?billing=success",
        "cancel_url": f"{base_url}/#pricing",
        "client_reference_id": account,
        "allow_promotion_codes": True,
        "metadata": {"account": account, "plan": plan},
        "subscription_data": {"metadata": {"account": account, "plan": plan}},
    }
    if record.get("customer"):
        params["customer"] = record["customer"]
    else:
        params["customer_email"] = email
    session = _stripe("/checkout/sessions", params)
    url = session.get("url")
    if not isinstance(url, str) or not url.startswith("https://"):
        raise RuntimeError("Stripe returned no checkout URL")
    return url


def portal_url(account: str, base_url: str) -> str:
    """Stripe's hosted billing page: change plan, update card, cancel."""
    if not is_configured():
        raise NotConfigured("billing is not configured")
    customer = plan_record(account).get("customer")
    if not customer:
        raise BillingError("There's no subscription on this account yet.")
    session = _stripe("/billing_portal/sessions", {"customer": customer, "return_url": f"{base_url}/app"})
    url = session.get("url")
    if not isinstance(url, str) or not url.startswith("https://"):
        raise RuntimeError("Stripe returned no portal URL")
    return url


# ---------------------------------------------------------------------------
# Webhook
# ---------------------------------------------------------------------------

def verify_signature(payload: bytes, header: Optional[str], now: Optional[float] = None) -> bool:
    """Check Stripe's ``Stripe-Signature`` header (HMAC-SHA256, 5-minute window)."""
    secret = _env("STRIPE_WEBHOOK_SECRET")
    if not secret or not header:
        return False
    timestamp = None
    signatures = []
    for part in header.split(","):
        key, _, value = part.strip().partition("=")
        if key == "t":
            timestamp = value
        elif key == "v1":
            signatures.append(value)
    if not timestamp or not timestamp.isdigit() or not signatures:
        return False
    if abs((now if now is not None else time.time()) - int(timestamp)) > WEBHOOK_TOLERANCE:
        return False
    signed = timestamp.encode("ascii") + b"." + payload
    expected = hmac.new(secret.encode("utf-8"), signed, hashlib.sha256).hexdigest()
    return any(hmac.compare_digest(expected, s) for s in signatures)


def _account_for(obj: dict) -> str:
    meta = obj.get("metadata") if isinstance(obj.get("metadata"), dict) else {}
    account = meta.get("account") or obj.get("client_reference_id") or ""
    if not account and obj.get("customer"):
        try:
            raw = job_store._kv_command("GET", _CUSTOMER_PREFIX + str(obj["customer"]))
            account = raw.decode("utf-8") if isinstance(raw, bytes) else (raw or "")
        except Exception:
            account = ""
    return str(account)


def handle_event(event: dict) -> str:
    """Apply one verified Stripe event. Returns what happened, for logs."""
    event_id = str(event.get("id") or "")
    kind = str(event.get("type") or "")
    obj = ((event.get("data") or {}).get("object")) or {}
    if not isinstance(obj, dict):
        return "ignored"
    # Stripe retries deliveries; apply each event once.
    if event_id:
        try:
            if not job_store._kv_command("SET", _EVENT_PREFIX + event_id, "1", "NX", "EX", 7 * 24 * 3600):
                return "duplicate"
        except Exception:
            pass

    if kind == "checkout.session.completed":
        account = _account_for(obj)
        meta = obj.get("metadata") or {}
        plan = meta.get("plan")
        if not account or plan not in PAID_PLANS:
            return "ignored"
        record = plan_record(account)
        record.update({
            "plan": plan,
            "status": "active",
            "customer": obj.get("customer") or record.get("customer"),
            "subscription": obj.get("subscription") or record.get("subscription"),
            "updated": int(time.time()),
        })
        _save_record(account, record)
        return "activated"

    if kind in {"customer.subscription.created", "customer.subscription.updated", "customer.subscription.deleted"}:
        account = _account_for(obj)
        if not account:
            return "ignored"
        meta = obj.get("metadata") or {}
        record = plan_record(account)
        plan = meta.get("plan") if meta.get("plan") in PAID_PLANS else record.get("plan", "free")
        status = "canceled" if kind.endswith("deleted") else str(obj.get("status") or "")
        record.update({
            "plan": plan,
            "status": status,
            "customer": obj.get("customer") or record.get("customer"),
            "subscription": obj.get("id") or record.get("subscription"),
            "current_period_end": obj.get("current_period_end"),
            "updated": int(time.time()),
        })
        _save_record(account, record)
        return "updated"

    return "ignored"
