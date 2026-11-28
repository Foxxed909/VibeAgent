"""Builder mode: the deployment owner's unlocked console.

Unlocked by a private code that only the deployment owner knows. The code is
configured server-side (never shipped to the browser) as either:

* ``VIBE_AGENT_BUILDER_CODE_SHA256`` — hex SHA-256 of the code (preferred), or
* ``VIBE_AGENT_BUILDER_CODE`` — the code itself (at least 12 characters).

A correct code is exchanged for a signed, expiring, HttpOnly session cookie.
Changing the code invalidates every existing builder session.

What builder mode unlocks:
* no invite code and no per-user provider keys (deployment keys are used);
* the ``max`` depth profile, enterprise tier and org-managed stress;
* any well-formed model ID, not only the public allowlist;
* hosts in ``VIBE_AGENT_OWNER_APPROVED_HOSTS`` can be approved from the
  console without the operator API token;
* scans still run (reports stay in the browser) when Redis is missing.

What it deliberately keeps: exact-target scope, ownership verification of
every target, and the network-safety (SSRF) guards. A leaked code must not
turn this deployment into a tool for testing other people's sites.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import time
from contextvars import ContextVar
from http.cookies import SimpleCookie
from typing import Optional

COOKIE_NAME = "va_builder"
SESSION_TTL = int(os.environ.get("VIBE_AGENT_BUILDER_SESSION_TTL") or str(7 * 24 * 3600))
MIN_CODE_LENGTH = 12
CUSTOM_MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,159}$")
URL_MARKER = "%Foxxed909%Unlocked%"

_ACTIVE: ContextVar[bool] = ContextVar("vibeagent_builder_active", default=False)


def _expected_digest() -> str:
    digest = (os.environ.get("VIBE_AGENT_BUILDER_CODE_SHA256") or "").strip().lower()
    if re.fullmatch(r"[0-9a-f]{64}", digest):
        return digest
    plain = (os.environ.get("VIBE_AGENT_BUILDER_CODE") or "").strip()
    if len(plain) >= MIN_CODE_LENGTH:
        return hashlib.sha256(plain.encode("utf-8")).hexdigest()
    return ""


def is_configured() -> bool:
    return bool(_expected_digest())


def extract_code(raw: str) -> str:
    """Accept the bare code or the full ``code:<code>%Foxxed909%Unlocked%…`` path."""
    value = (raw or "").strip()
    if value.startswith("/"):
        value = value[1:]
    if value.lower().startswith("code:"):
        value = value[5:]
    if URL_MARKER in value:
        value = value.split(URL_MARKER, 1)[0]
    return value.strip()


def check_code(raw: Optional[str]) -> bool:
    expected = _expected_digest()
    code = extract_code(raw or "")
    if not expected or len(code) < MIN_CODE_LENGTH or len(code) > 256:
        return False
    supplied = hashlib.sha256(code.encode("utf-8")).hexdigest()
    return hmac.compare_digest(supplied, expected)


def _signing_key() -> bytes:
    expected = _expected_digest()
    return hashlib.sha256(("vibeagent-builder-session|" + expected).encode("utf-8")).digest()


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _unb64(data: str) -> bytes:
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


def issue_session(label: str = "") -> str:
    payload = {"exp": int(time.time()) + SESSION_TTL, "label": (label or "")[:40]}
    body = _b64(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    sig = _b64(hmac.new(_signing_key(), body.encode("ascii"), hashlib.sha256).digest())
    return body + "." + sig


def read_session(token: Optional[str]) -> Optional[dict]:
    if not token or not is_configured() or "." not in token or len(token) > 512:
        return None
    body, sig = token.rsplit(".", 1)
    expected = _b64(hmac.new(_signing_key(), body.encode("ascii"), hashlib.sha256).digest())
    if not hmac.compare_digest(sig, expected):
        return None
    try:
        payload = json.loads(_unb64(body))
    except Exception:
        return None
    if not isinstance(payload, dict) or int(payload.get("exp") or 0) < time.time():
        return None
    return payload


def session_from_headers(headers) -> Optional[dict]:
    raw = headers.get("Cookie") or ""
    if COOKIE_NAME not in raw:
        return None
    try:
        jar = SimpleCookie()
        jar.load(raw)
    except Exception:
        return None
    morsel = jar.get(COOKIE_NAME)
    return read_session(morsel.value if morsel else None)


def is_builder_request(handler) -> bool:
    return session_from_headers(handler.headers) is not None


def session_cookie(token: str) -> str:
    return (
        f"{COOKIE_NAME}={token}; Path=/; Max-Age={SESSION_TTL}; "
        "HttpOnly; Secure; SameSite=Strict"
    )


def clear_cookie() -> str:
    return f"{COOKIE_NAME}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict"


# Per-request flag consulted by the model router.
def activate():
    return _ACTIVE.set(True)


def deactivate(token) -> None:
    _ACTIVE.reset(token)


def is_active() -> bool:
    return _ACTIVE.get()


def custom_model_allowed(model: str) -> bool:
    return is_active() and bool(CUSTOM_MODEL_RE.fullmatch(model or ""))


def setup_status() -> dict:
    """What this deployment has configured. Names only; never values."""
    env = os.environ

    def has(*names: str) -> bool:
        return any((env.get(n) or "").strip() for n in names)

    on_vercel = bool(env.get("VERCEL") or env.get("VERCEL_ENV"))
    redis = has("KV_REST_API_URL", "UPSTASH_REDIS_REST_URL") and has(
        "KV_REST_API_TOKEN", "UPSTASH_REDIS_REST_TOKEN"
    )
    models = {
        "openrouter": has("OPENROUTER_API_KEY"),
        "nvidia": has("NVIDIA_API_KEY"),
        "openai": has("OPENAI_API_KEY"),
        "gateway": has("AI_GATEWAY_API_KEY", "VERCEL_OIDC_TOKEN") or on_vercel,
    }
    return {
        "on_vercel": on_vercel,
        "redis": redis,
        "verification_secret": len((env.get("VIBE_AGENT_VERIFICATION_SECRET") or "").strip()) >= 32,
        "models": models,
        "default_model": (env.get("VIBEAGENT_MODEL") or "").strip() or None,
        "owner_approved_hosts": [
            h.strip().lower() for h in (env.get("VIBE_AGENT_OWNER_APPROVED_HOSTS") or "").split(",")
            if h.strip()
        ],
        "queue_enabled": (env.get("VIBE_AGENT_QUEUE_ENABLED") or "").strip() in {"1", "true", "yes"},
    }
