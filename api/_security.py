"""Shared HTTP security helpers for Vercel API handlers."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
from typing import Optional
from urllib.parse import urlsplit

MAX_JSON_BODY_BYTES = int(os.environ.get("VIBE_AGENT_MAX_JSON_BODY_BYTES", "16384"))
MAX_PROVIDER_KEY_LENGTH = 512


def _configured_origins() -> set[str]:
    raw = os.environ.get("VIBE_AGENT_ALLOWED_ORIGINS", "")
    return {x.strip().rstrip("/") for x in raw.split(",") if x.strip()}


def request_origin(handler) -> str:
    return (handler.headers.get("Origin") or "").strip().rstrip("/")


def request_host(handler) -> str:
    return (handler.headers.get("Host") or "").strip().lower()


def origin_is_allowed(handler) -> bool:
    origin = request_origin(handler)
    if not origin:
        return True
    if origin in _configured_origins():
        return True
    try:
        parsed = urlsplit(origin)
    except Exception:
        return False
    host = request_host(handler)
    return bool(
        parsed.scheme.lower() in {"http", "https"}
        and parsed.hostname
        and parsed.username is None
        and parsed.password is None
        and host
        and parsed.netloc.lower() == host
    )


def _header_token(handler, name: str) -> str:
    direct = (handler.headers.get(name) or "").strip()
    if direct:
        return direct
    auth = (handler.headers.get("Authorization") or "").strip()
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return ""


def _write_json_error(handler, code: int, message: str) -> None:
    payload = json.dumps({"ok": False, "error": message}).encode("utf-8")
    handler.send_response(code)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Cache-Control", "no-store")
    apply_cors(handler)
    handler.send_header("Content-Length", str(len(payload)))
    handler.end_headers()
    handler.wfile.write(payload)


def require_operator_scan_access(handler) -> bool:
    """Require a strong deployment-owner token; invites cannot approve hosts."""
    expected = (os.environ.get("VIBE_AGENT_API_TOKEN") or "").strip()
    supplied = _header_token(handler, "X-VibeAgent-Token")
    if len(expected) >= 32 and supplied and hmac.compare_digest(expected, supplied):
        return True
    _write_json_error(
        handler,
        401 if len(expected) >= 32 else 503,
        "private operator scan token required" if len(expected) >= 32
        else "strong operator scan token is not configured",
    )
    return False


def has_operator_token(handler) -> bool:
    """Silent check: does the request carry the configured operator token?"""
    expected = (os.environ.get("VIBE_AGENT_API_TOKEN") or "").strip()
    supplied = _header_token(handler, "X-VibeAgent-Token")
    return bool(expected and supplied and hmac.compare_digest(supplied.encode(), expected.encode()))


def account_plan(handler) -> str:
    """The signed-in account's active plan: "free", "pro" or "team"."""
    from agent import billing

    owner = request_owner(handler)
    return billing.plan_for(owner["account"]) if owner else "free"


def require_scan_access(handler, access_code: Optional[str], tier: Optional[str] = None) -> bool:
    """Fail closed for paid/model-backed scans unless an operator configured access.

    Access comes from the operator token, a private invite code, or an active
    paid plan on the signed-in account. Through a plan, the Enterprise scope
    needs Team; Pro covers the Hobby scope.
    """
    api_token = (os.environ.get("VIBE_AGENT_API_TOKEN") or "").strip()
    supplied = _header_token(handler, "X-VibeAgent-Token")
    if api_token and supplied and hmac.compare_digest(supplied, api_token):
        return True

    from agent.scope import is_valid_trial_code

    if is_valid_trial_code(access_code):
        return True
    if (os.environ.get("VIBE_AGENT_ALLOW_UNAUTHENTICATED_SCANS") or "").strip().lower() in {"1", "true", "yes"}:
        return True

    plan = account_plan(handler)
    if plan in {"pro", "team"}:
        if str(tier or "hobby").strip().lower() == "enterprise" and plan != "team":
            _write_json_error(handler, 402, "The Enterprise scope is part of the Team plan. Switch to Hobby or upgrade to Team.")
            return False
        return True

    configured = bool(
        api_token
        or os.environ.get("VIBE_AGENT_INVITE_CODE_SHA256")
        or os.environ.get("VIBE_AGENT_TRIAL_CODE_SHA256")
    )
    _write_json_error(
        handler,
        401 if configured else 503,
        "valid scan access is required" if configured else "scan access is not configured",
    )
    return False


def require_workspace_access(handler) -> bool:
    expected = (os.environ.get("VIBE_AGENT_WORKSPACE_TOKEN") or "").strip()
    supplied = _header_token(handler, "X-VibeAgent-Workspace-Token")
    if expected and supplied and hmac.compare_digest(supplied, expected):
        return True
    _write_json_error(
        handler,
        401 if expected else 503,
        "workspace token required" if expected else "workspace access is not configured",
    )
    return False


def confirmation_error(data: dict) -> Optional[str]:
    """Live public scans must carry the explicit authorization statement.

    The scan form has always required it; this makes the server require it
    too, so API callers make the same declaration and it lands in the report.
    """
    from agent.scope import CONFIRM_PHRASE

    supplied = " ".join(str(data.get("confirmation") or "").split()).upper()
    if supplied == CONFIRM_PHRASE:
        return None
    return f'Type the confirmation phrase exactly: "{CONFIRM_PHRASE}".'


def workspace_token_valid(handler) -> bool:
    expected = (os.environ.get("VIBE_AGENT_WORKSPACE_TOKEN") or "").strip()
    supplied = _header_token(handler, "X-VibeAgent-Workspace-Token")
    return bool(expected and supplied and hmac.compare_digest(supplied.encode(), expected.encode()))


def account_id(email: str) -> str:
    return hashlib.sha256(("vibeagent-account|" + email.strip().lower()).encode("utf-8")).hexdigest()[:32]


def request_owner(handler) -> Optional[dict]:
    """The signed-in account making this request, as stored on its reports."""
    from agent import accounts

    session = accounts.session_from_headers(handler.headers)
    email = (session or {}).get("email")
    if not email:
        return None
    return {"account": account_id(email), "email": email}


def report_viewer(handler) -> tuple[bool, Optional[str]]:
    """Who may read reports: (sees_everything, account_or_None)."""
    from agent import builder

    if workspace_token_valid(handler) or builder.is_builder_request(handler):
        return True, None
    owner = request_owner(handler)
    return False, (owner or {}).get("account")


def can_read_report(handler, report: dict) -> bool:
    """Account-owned reports are private to that account (and the operator).

    Reports with no owner were started without sign-in; their unguessable job
    ID is the only key, as before.
    """
    from agent.job_store import report_account

    owner = report_account(report)
    if not owner:
        return True
    admin, account = report_viewer(handler)
    return admin or (account is not None and hmac.compare_digest(account, owner))


def apply_cors(handler) -> None:
    origin = request_origin(handler)
    if origin and origin_is_allowed(handler):
        handler.send_header("Access-Control-Allow-Origin", origin)
        handler.send_header("Vary", "Origin")
    handler.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
    handler.send_header(
        "Access-Control-Allow-Headers",
        "Content-Type, Authorization, X-VibeAgent-Token, X-VibeAgent-Workspace-Token, X-VibeAgent-Verification",
    )


def _internal_gate(handler) -> bool:
    """Internal edition: everything but unlock/health needs a builder session."""
    from agent import builder, edition

    if not edition.INTERNAL:
        return True
    method = getattr(handler, "command", "") or ""
    if edition.path_is_open(method, getattr(handler, "path", "") or ""):
        return True
    if builder.is_builder_request(handler):
        return True
    _write_json_error(handler, 401, "internal deployment: unlock with your builder code at /builder")
    return False


def require_allowed_origin(handler) -> bool:
    if origin_is_allowed(handler):
        return _internal_gate(handler)
    payload = b'{"ok":false,"error":"origin not allowed"}'
    handler.send_response(403)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Cache-Control", "no-store")
    handler.send_header("Content-Length", str(len(payload)))
    handler.end_headers()
    handler.wfile.write(payload)
    return False


def read_json_body(handler) -> tuple[Optional[bytes], Optional[str], int]:
    raw_length = handler.headers.get("Content-Length") or "0"
    try:
        length = int(raw_length)
    except (TypeError, ValueError):
        return None, "invalid Content-Length", 400
    if length < 0:
        return None, "invalid Content-Length", 400
    if length > MAX_JSON_BODY_BYTES:
        return None, f"request too large (max {MAX_JSON_BODY_BYTES} bytes)", 413
    raw = handler.rfile.read(length) if length else b"{}"
    if len(raw) != length:
        return None, "incomplete request body", 400
    return raw, None, 200


def customer_keys_required() -> bool:
    """Shared-service policy; reject silent use of deployment-owner model keys."""
    return (os.environ.get("VIBE_AGENT_REQUIRE_CUSTOMER_KEYS") or "").strip().lower() in {
        "1", "true", "yes"
    }


def personal_key_error(model: Optional[str], provider_keys: Optional[dict]) -> Optional[str]:
    """Customer API keys are per-request. No implicit billing to server owner."""
    keys = provider_keys or {}
    name = (model or "").strip()
    if name == "nvidia/nemotron-3-ultra-550b-a55b:free":
        if keys.get("openrouter") or keys.get("nvidia"):
            return None
        return "Add your own OpenRouter or NVIDIA key in Settings > Keys."
    if name == "nvidia/nemotron-3-ultra-550b-a55b":
        return None if keys.get("nvidia") else "Add your own NVIDIA key in Settings > Keys."
    if name.startswith("google/"):
        return None if keys.get("google") else "Add your own Google API key in Settings > Keys."
    if name.startswith("gpt-") or name.startswith("openai/"):
        if name.startswith("openai/"):
            return "Choose a direct OpenAI model for per-customer billing."
        return None if keys.get("openai") else "Add your own OpenAI key in Settings > Keys."
    return "This model does not have an isolated customer-key route. Choose OpenAI or Nemotron."


def parse_provider_keys(data: dict) -> tuple[Optional[dict[str, str]], Optional[str]]:
    raw = data.get("provider_keys", {})
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        return None, "provider_keys must be an object"
    unknown = set(raw) - {"openai", "google", "openrouter", "gateway", "nvidia"}
    if unknown:
        return None, "provider_keys contains an unsupported provider"
    clean: dict[str, str] = {}
    for provider, value in raw.items():
        if not isinstance(value, str):
            return None, "provider keys must contain strings"
        value = value.strip()
        if len(value) > MAX_PROVIDER_KEY_LENGTH:
            return None, "provider key is too long"
        if value:
            clean[provider] = value
    return clean, None


# ---------------------------------------------------------------------------
# Rate limiting
# ---------------------------------------------------------------------------

def _client_ip(handler) -> str:
    """The client IP used for rate-limit buckets.

    Forwarding headers are only trusted where a proxy we know sets them:
    on Vercel (its edge overwrites ``X-Real-Ip``/``X-Forwarded-For``), or when
    ``VIBE_AGENT_TRUST_PROXY_HEADERS=1`` says this host sits behind one. On a
    bare host a client could set them itself and get a fresh bucket per
    request, so the socket address is used instead.
    """
    trusted = bool(os.environ.get("VERCEL") or os.environ.get("VERCEL_ENV")) or (
        (os.environ.get("VIBE_AGENT_TRUST_PROXY_HEADERS") or "").strip().lower() in {"1", "true", "yes"}
    )
    if trusted:
        for header in ("X-Real-Ip", "X-Forwarded-For", "CF-Connecting-IP"):
            val = (handler.headers.get(header) or "").split(",")[0].strip()
            if val:
                return val
    addr = getattr(handler, "client_address", None)
    if addr:
        try:
            return str(addr[0])
        except Exception:
            pass
    return "unknown"


def rate_limit_key(handler, bucket: str) -> str:
    """Build a per-client rate-limit key for *bucket*.

    Callers presenting the *valid* operator token get their own bucket so
    anonymous traffic can't exhaust it. Any other token is ignored and the
    caller is keyed by IP: otherwise every random token would get a fresh
    bucket and the limiter (and its brute-force protection) would be void.
    """
    token = _header_token(handler, "X-VibeAgent-Token")
    expected = (os.environ.get("VIBE_AGENT_API_TOKEN") or "").strip()
    if token and expected and hmac.compare_digest(token.encode(), expected.encode()):
        digest = hashlib.sha256(token.encode()).hexdigest()[:16]
        return f"rl:{bucket}:tok:{digest}"
    return f"rl:{bucket}:ip:{_client_ip(handler)}"


def check_rate_limit(handler, bucket: str, limit: int, window_s: int) -> bool:
    """Apply a rate limit and return True if the request should proceed.

    Writes a 429 response with Retry-After and X-RateLimit-* headers and
    returns False when the limit is exceeded.  Set VIBE_AGENT_RATE_LIMIT_ENABLED=0
    to disable entirely (useful during local development).
    """
    if (os.environ.get("VIBE_AGENT_RATE_LIMIT_ENABLED") or "1").strip().lower() in {"0", "false", "no"}:
        return True
    from agent.rate_limit import check
    key = rate_limit_key(handler, bucket)
    result = check(key, limit, window_s)
    if result.allowed:
        return True
    payload = json.dumps({
        "ok": False,
        "error": "rate limit exceeded; try again later",
        "retry_after": result.reset_s,
    }).encode("utf-8")
    handler.send_response(429)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Cache-Control", "no-store")
    handler.send_header("Retry-After", str(result.reset_s))
    handler.send_header("X-RateLimit-Limit", str(result.limit))
    handler.send_header("X-RateLimit-Remaining", "0")
    handler.send_header("X-RateLimit-Reset", str(result.reset_s))
    apply_cors(handler)
    handler.send_header("Content-Length", str(len(payload)))
    handler.end_headers()
    handler.wfile.write(payload)
    return False
