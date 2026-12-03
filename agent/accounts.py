"""User sign-in: passwordless email links and server-side sessions.

Flow:
1. ``start_email_signin(email, base_url)`` stores the SHA-256 of a random
   token in Redis for 15 minutes and emails a link to ``/signin?token=…``.
2. The sign-in page POSTs that token back. ``finish_email_signin`` deletes it
   in the same Redis call (single use) and creates a session.
3. The session cookie holds a random ID. Redis stores only its SHA-256, so a
   read of the database never yields a usable cookie.

The link opens a page that POSTs, rather than signing in on GET, because email
security scanners fetch links in messages and would otherwise use them up.

Needs Upstash Redis (``KV_REST_API_URL`` / ``KV_REST_API_TOKEN``) plus a
Resend API key (``RESEND_API_KEY``) and a verified sender
(``VIBE_AGENT_EMAIL_FROM``). Without them email sign-in reports itself as
not configured; nothing falls back to an insecure path.
"""
from __future__ import annotations

import hashlib
import html
import json
import os
import re
import secrets
import time
import urllib.error
import urllib.request
from http.cookies import SimpleCookie
from typing import Any, Optional

from . import job_store

SESSION_COOKIE = "va_session"
SESSION_TTL = int(os.environ.get("VIBE_AGENT_SESSION_TTL") or str(30 * 24 * 3600))
LINK_TTL = 15 * 60
MAX_EMAIL_LENGTH = 254
EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$")
TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{32,128}$")
HOST_RE = re.compile(r"^[A-Za-z0-9.-]+(?::[0-9]{1,5})?$")
RESEND_URL = "https://api.resend.com/emails"

_LINK_PREFIX = "vibeagent:auth:link:"
_SESSION_PREFIX = "vibeagent:auth:session:"
_USER_PREFIX = "vibeagent:auth:user:"


class SignInError(ValueError):
    """A problem the user can act on (bad email, bad or expired link)."""


class NotConfigured(RuntimeError):
    """Email sign-in is missing Redis or an email provider."""


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _kv(*args: Any) -> Any:
    return job_store._kv_command(*args)


def _redis_ready() -> bool:
    return job_store._kv_enabled()


def _email_from() -> str:
    return (os.environ.get("VIBE_AGENT_EMAIL_FROM") or "").strip()


def email_configured() -> bool:
    return bool(_redis_ready() and (os.environ.get("RESEND_API_KEY") or "").strip() and _email_from())


def normalize_email(raw: Any) -> str:
    email = (raw if isinstance(raw, str) else "").strip().lower()
    if not email or len(email) > MAX_EMAIL_LENGTH or not EMAIL_RE.fullmatch(email):
        raise SignInError("Enter a valid email address.")
    return email


def public_base_url(host_header: Optional[str]) -> str:
    """Where sign-in links point.

    Never taken from the Host header of a public request: a host that doesn't
    pin Host would let anyone send a victim a real sign-in link that points at
    their own server and collect the token. Use the configured URL, then the
    project's Vercel production domain. The Host header is only used for local
    development (localhost / 127.0.0.1).
    """
    configured = (os.environ.get("VIBE_AGENT_PUBLIC_URL") or "").strip().rstrip("/")
    if configured.startswith("https://") or configured.startswith("http://localhost"):
        return configured
    production = (os.environ.get("VERCEL_PROJECT_PRODUCTION_URL") or "").strip().lower().rstrip("/")
    if production and HOST_RE.fullmatch(production):
        return f"https://{production}"
    host = (host_header or "").strip().lower()
    if HOST_RE.fullmatch(host) and host.split(":", 1)[0] in {"localhost", "127.0.0.1"}:
        return f"http://{host}"
    raise NotConfigured("set VIBE_AGENT_PUBLIC_URL so sign-in links point at this site")


# ---------------------------------------------------------------------------
# Email links
# ---------------------------------------------------------------------------

def start_email_signin(email: str, base_url: str) -> None:
    """Create a single-use link for *email* and send it."""
    if not email_configured():
        raise NotConfigured("email sign-in is not configured on this deployment")
    email = normalize_email(email)
    token = secrets.token_urlsafe(32)
    payload = json.dumps({"email": email, "created": int(time.time())}, separators=(",", ":"))
    _kv("SET", _LINK_PREFIX + _hash(token), payload, "EX", LINK_TTL)
    send_signin_email(email, f"{base_url}/signin?token={token}")


def finish_email_signin(token: Any) -> dict:
    """Use up a sign-in token and return a new session ``{"sid", "email"}``."""
    if not _redis_ready():
        raise NotConfigured("email sign-in is not configured on this deployment")
    if not isinstance(token, str) or not TOKEN_RE.fullmatch(token):
        raise SignInError("This sign-in link is not valid.")
    raw = _kv("GETDEL", _LINK_PREFIX + _hash(token))
    record = _decode(raw)
    if not record or not record.get("email"):
        raise SignInError("This sign-in link has expired or was already used. Request a new one.")
    email = normalize_email(record["email"])
    now = int(time.time())
    _kv("SET", _USER_PREFIX + email, json.dumps({"email": email, "created": now}), "NX")
    sid = secrets.token_urlsafe(32)
    session = {"email": email, "method": "email", "created": now}
    _kv("SET", _SESSION_PREFIX + _hash(sid), json.dumps(session), "EX", SESSION_TTL)
    return {"sid": sid, "email": email}


def send_signin_email(email: str, link: str) -> None:
    key = (os.environ.get("RESEND_API_KEY") or "").strip()
    safe_link = html.escape(link, quote=True)
    body = json.dumps({
        "from": _email_from(),
        "to": [email],
        "subject": "Your VibeAgent sign-in link",
        "text": (
            "Sign in to VibeAgent:\n\n" + link + "\n\n"
            "This link works once and expires in 15 minutes. "
            "If you didn't ask for it, ignore this email."
        ),
        "html": (
            "<p>Sign in to VibeAgent:</p>"
            f'<p><a href="{safe_link}">Sign in</a></p>'
            "<p>This link works once and expires in 15 minutes. "
            "If you didn't ask for it, ignore this email.</p>"
        ),
    }).encode("utf-8")
    req = urllib.request.Request(
        RESEND_URL,
        data=body,
        headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            if resp.status >= 300:
                raise RuntimeError(f"email provider returned HTTP {resp.status}")
    except urllib.error.URLError as exc:
        raise RuntimeError("email provider request failed") from exc


# ---------------------------------------------------------------------------
# Sessions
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


def _session_id(headers) -> str:
    jar = SimpleCookie()
    try:
        jar.load(headers.get("Cookie") or "")
    except Exception:
        return ""
    morsel = jar.get(SESSION_COOKIE)
    value = morsel.value if morsel else ""
    return value if TOKEN_RE.fullmatch(value or "") else ""


def session_from_headers(headers) -> Optional[dict]:
    """Return ``{"email", "method", "created"}`` for a signed-in request."""
    sid = _session_id(headers)
    if not sid or not _redis_ready():
        return None
    try:
        return _decode(_kv("GET", _SESSION_PREFIX + _hash(sid)))
    except Exception:
        return None


def end_session(headers) -> None:
    sid = _session_id(headers)
    if sid and _redis_ready():
        try:
            _kv("DEL", _SESSION_PREFIX + _hash(sid))
        except Exception:
            pass


def session_cookie(sid: str) -> str:
    return f"{SESSION_COOKIE}={sid}; Path=/; Max-Age={SESSION_TTL}; Secure; HttpOnly; SameSite=Lax"


def clear_session_cookie() -> str:
    return f"{SESSION_COOKIE}=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Lax"
