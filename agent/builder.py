"""Builder mode: the deployment owner's unlocked console.

Unlocked by visiting ``/#code:<code>%Foxxed909%Unlocked%<name>``. The SHA-256
of the owner's code is committed (``DEFAULT_CODE_SHA256``), but it only applies
on the owner's own Vercel project (see ``is_owner_deployment``); any other
deployment has builder mode off until it sets ``VIBE_AGENT_BUILDER_CODE_SHA256``
or ``VIBE_AGENT_BUILDER_CODE`` itself.

The session cookie (HttpOnly, Secure, SameSite=Strict) carries a server-checked
expiry. With ``VIBE_AGENT_BUILDER_SESSION_SECRET`` set it does not contain the
code at all; without it, it does (there is no other server secret to sign with).
Ownership challenges and proofs for builder runs are signed with a key derived
from that code, so they work without Redis or a verification secret.

What builder mode unlocks:
* no invite code and no per-user provider keys (deployment keys, or Vercel
  AI Gateway with no key);
* the ``max`` depth profile, enterprise tier and org-managed stress;
* any well-formed model ID, not only the public allowlist;
* one-click ownership for the owner's own hosts (``OWNER_HOSTS``);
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
from urllib.parse import urlsplit

# SHA-256 of the owner's builder code. Rotate by replacing this value.
DEFAULT_CODE_SHA256 = "10f5915f7ee18a2c0500683c1f84f987e3e65e3c090f9e676aa6a70c1a14a686"
# The owner's own sites: approved for builder runs in one click.
OWNER_HOSTS = {"vibe-agent-six.vercel.app"}

COOKIE_NAME = "va_builder"
LABEL_COOKIE = "va_builder_name"
SESSION_TTL = int(os.environ.get("VIBE_AGENT_BUILDER_SESSION_TTL") or str(30 * 24 * 3600))
PROOF_TTL = 7 * 24 * 3600
MIN_CODE_LENGTH = 12
# A plain code set in the environment is guessable if short, and the unlock
# rate limit is off without Redis, so require real length there.
ENV_MIN_CODE_LENGTH = 24
SESSION_SECRET_ENV = "VIBE_AGENT_BUILDER_SESSION_SECRET"
CUSTOM_MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,159}$")
URL_MARKER = "%Foxxed909%Unlocked%"
VERIFY_PATH = "/.well-known/vibeagent-verification.txt"

_ACTIVE: ContextVar[str] = ContextVar("vibeagent_builder_code", default="")


def is_owner_deployment() -> bool:
    """True only on the repository owner's own Vercel project.

    Vercel exposes the project's production domain to every deployment of that
    project (production and preview). A fork or a "Deploy to Vercel" clone gets
    its own domain, so the committed owner hash never applies there: otherwise
    every self-hosted copy would accept the original owner's code and let it
    spend that deployment's model keys.
    """
    host = (os.environ.get("VERCEL_PROJECT_PRODUCTION_URL") or "").strip().lower().rstrip("/.")
    if "://" in host:
        host = urlsplit(host).hostname or ""
    return bool(host) and host in OWNER_HOSTS


def _expected_digest() -> str:
    if (os.environ.get("VIBE_AGENT_BUILDER_DISABLED") or "").strip().lower() in {"1", "true", "yes"}:
        return ""
    digest = (os.environ.get("VIBE_AGENT_BUILDER_CODE_SHA256") or "").strip().lower()
    if re.fullmatch(r"[0-9a-f]{64}", digest):
        return digest
    plain = (os.environ.get("VIBE_AGENT_BUILDER_CODE") or "").strip()
    if len(plain) >= ENV_MIN_CODE_LENGTH:
        return hashlib.sha256(plain.encode("utf-8")).hexdigest()
    return DEFAULT_CODE_SHA256 if is_owner_deployment() else ""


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


def _same(a: str, b: str) -> bool:
    """Constant-time string compare that doesn't raise on non-ASCII input."""
    return hmac.compare_digest(str(a).encode("utf-8"), str(b).encode("utf-8"))


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _unb64(data: str) -> bytes:
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


def _cookies(headers) -> SimpleCookie:
    jar = SimpleCookie()
    try:
        jar.load(headers.get("Cookie") or "")
    except Exception:
        pass
    return jar


def _session_secret() -> bytes:
    value = (os.environ.get(SESSION_SECRET_ENV) or "").strip()
    return value.encode("utf-8") if len(value) >= 32 else b""


def _derived_key(secret: bytes) -> str:
    """Signing material for proofs when the cookie doesn't carry the code."""
    mac = hmac.new(secret, ("builder-key|" + _expected_digest()).encode("utf-8"), hashlib.sha256)
    return "derived:" + mac.hexdigest()


def _code_mac(code: str, message: str) -> str:
    key = hashlib.sha256(("vibeagent-builder-session|" + code).encode("utf-8")).digest()
    return _b64(hmac.new(key, message.encode("utf-8"), hashlib.sha256).digest())


def _session_value(code: str, now: Optional[float] = None) -> str:
    """Cookie value with a server-checked expiry.

    With ``VIBE_AGENT_BUILDER_SESSION_SECRET`` set, the cookie is a signed
    expiry only: it never contains the code, so a stolen cookie stops working
    when it expires and can be revoked by changing that secret. Without one
    there is nothing secret on the server to sign with, so the cookie still
    carries the code, but the expiry is bound to it and checked here, not just
    left to the browser's Max-Age.
    """
    exp = int((now if now is not None else time.time()) + SESSION_TTL)
    secret = _session_secret()
    if secret:
        body = _b64(json.dumps({"exp": exp, "d": _expected_digest()[:16]}, separators=(",", ":")).encode())
        sig = _b64(hmac.new(secret, ("session|" + body).encode("utf-8"), hashlib.sha256).digest())
        return "s1." + body + "." + sig
    code = extract_code(code)
    body = _b64(code.encode("utf-8")) + "." + str(exp)
    return "c1." + body + "." + _code_mac(code, body)


def _session_key(value: str) -> Optional[str]:
    """Return the proof-signing key for a valid, unexpired cookie value."""
    now = time.time()
    parts = value.split(".")
    if parts[0] == "s1" and len(parts) == 3:
        secret = _session_secret()
        if not secret or not _expected_digest():
            return None
        expected = _b64(hmac.new(secret, ("session|" + parts[1]).encode("utf-8"), hashlib.sha256).digest())
        if not _same(parts[2], expected):
            return None
        try:
            payload = json.loads(_unb64(parts[1]))
        except Exception:
            return None
        # Rotating the code (a new digest) also ends secret-signed sessions.
        if payload.get("d") != _expected_digest()[:16] or int(payload.get("exp") or 0) < now:
            return None
        return _derived_key(secret)
    if parts[0] == "c1" and len(parts) == 4:
        try:
            code = _unb64(parts[1]).decode("utf-8")
            exp = int(parts[2])
        except Exception:
            return None
        if exp < now or not check_code(code):
            return None
        if not _same(parts[3], _code_mac(code, parts[1] + "." + parts[2])):
            return None
        return extract_code(code)
    return None


def session_from_headers(headers) -> Optional[dict]:
    """Return {"code", "label"} when the request carries a valid builder cookie.

    ``code`` is the key builder proofs are signed with: the code itself, or a
    value derived from the session secret when one is configured.
    """
    jar = _cookies(headers)
    morsel = jar.get(COOKIE_NAME)
    if not morsel or not morsel.value or len(morsel.value) > 768:
        return None
    key = _session_key(morsel.value)
    if not key:
        return None
    label_m = jar.get(LABEL_COOKIE)
    label = ""
    if label_m and label_m.value:
        try:
            label = _unb64(label_m.value).decode("utf-8")[:40]
        except Exception:
            label = ""
    return {"code": key, "label": label}


def is_builder_request(handler) -> bool:
    return session_from_headers(handler.headers) is not None


def session_cookies(code: str, label: str = "") -> list[str]:
    attrs = f"Path=/; Max-Age={SESSION_TTL}; Secure; SameSite=Strict"
    return [
        f"{COOKIE_NAME}={_session_value(code)}; {attrs}; HttpOnly",
        f"{LABEL_COOKIE}={_b64((label or '')[:40].encode('utf-8'))}; {attrs}; HttpOnly",
    ]


def clear_cookies() -> list[str]:
    attrs = "Path=/; Max-Age=0; Secure; SameSite=Strict; HttpOnly"
    return [f"{COOKIE_NAME}=; {attrs}", f"{LABEL_COOKIE}=; {attrs}"]


# ---------------------------------------------------------------------------
# Ownership proofs for builder runs, keyed by the owner's code.
# ---------------------------------------------------------------------------

class BuilderVerificationError(ValueError):
    pass


def _key(code: str) -> bytes:
    return hashlib.sha256(("vibeagent-builder-verify|" + extract_code(code)).encode("utf-8")).digest()


def exact_https_host(target: str) -> str:
    raw = (target or "").strip()
    if "*" in raw:
        raise BuilderVerificationError("wildcard targets cannot be ownership-verified")
    try:
        parsed = urlsplit(raw if "://" in raw else "https://" + raw)
        port = parsed.port
    except ValueError as exc:
        raise BuilderVerificationError("invalid target URL") from exc
    host = (parsed.hostname or "").lower().rstrip(".")
    if parsed.scheme != "https" or not host or parsed.username or parsed.password or port not in (None, 443):
        raise BuilderVerificationError("ownership verification requires an exact HTTPS target")
    return host


def owner_hosts() -> set[str]:
    extra = {
        h.strip().lower().rstrip(".")
        for h in (os.environ.get("VIBE_AGENT_OWNER_APPROVED_HOSTS") or "").split(",")
        if h.strip() and "*" not in h and "/" not in h and ":" not in h
    }
    return set(OWNER_HOSTS) | extra


def challenge_token(code: str, host: str) -> str:
    mac = hmac.new(_key(code), ("challenge|" + host).encode("utf-8"), hashlib.sha256).digest()
    return "vibeagent-builder-" + _b64(mac)[:40]


def issue_proof(code: str, host: str) -> str:
    body = _b64(json.dumps({"h": host, "exp": int(time.time()) + PROOF_TTL}, separators=(",", ":")).encode())
    sig = _b64(hmac.new(_key(code), ("proof|" + body).encode("utf-8"), hashlib.sha256).digest())
    return "vab." + body + "." + sig


def proof_valid(code: str, target: str, proof: Optional[str]) -> bool:
    try:
        host = exact_https_host(target)
    except BuilderVerificationError:
        return False
    if host in owner_hosts():
        return True
    if not proof or not proof.startswith("vab.") or proof.count(".") != 2 or len(proof) > 512:
        return False
    _, body, sig = proof.split(".")
    expected = _b64(hmac.new(_key(code), ("proof|" + body).encode("utf-8"), hashlib.sha256).digest())
    if not _same(sig, expected):
        return False
    try:
        payload = json.loads(_unb64(body))
    except Exception:
        return False
    return payload.get("h") == host and int(payload.get("exp") or 0) >= time.time()


def verify_action(code: str, target: str, action: str) -> dict:
    host = exact_https_host(target)
    if action == "approve":
        if host not in owner_hosts():
            raise BuilderVerificationError("this host is not one of your listed sites; use a challenge instead")
        return {"host": host, "verified": True, "proof": issue_proof(code, host), "mode": "builder"}
    if action == "challenge":
        return {
            "host": host,
            "token": challenge_token(code, host),
            "path": VERIFY_PATH,
            "verification_url": "https://" + host + VERIFY_PATH,
            "mode": "builder",
        }
    if action == "confirm":
        from .net_safety import NetworkSafetyError, request_url

        try:
            response = request_url(
                "https://" + host + VERIFY_PATH,
                headers={"User-Agent": "VibeAgent-OwnershipVerifier/1.0", "Accept": "text/plain"},
                timeout=10, max_bytes=4096, require_https=True,
            )
        except NetworkSafetyError as exc:
            raise BuilderVerificationError(str(exc)) from exc
        if response.status != 200:
            raise BuilderVerificationError(f"verification URL returned HTTP {response.status}")
        actual = response.body.decode("utf-8", errors="replace").strip()
        if not _same(actual, challenge_token(code, host)):
            raise BuilderVerificationError("verification token did not match")
        return {"host": host, "verified": True, "proof": issue_proof(code, host), "mode": "builder"}
    raise BuilderVerificationError("unsupported verification action")


# Per-request flag consulted by the model router.
def activate(code: str):
    return _ACTIVE.set(extract_code(code))


def deactivate(token) -> None:
    _ACTIVE.reset(token)


def is_active() -> bool:
    return bool(_ACTIVE.get())


def active_proof_valid(target: str, proof: Optional[str]) -> bool:
    """Builder-signed ownership proof check for the current request, if any."""
    code = _ACTIVE.get()
    return bool(code) and proof_valid(code, target, proof)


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
        "verification": True,
        "owner_deployment": is_owner_deployment(),
        "builder_session_secret": bool(_session_secret()),
        "models": models,
        "default_model": (env.get("VIBEAGENT_MODEL") or "").strip() or None,
        "owner_approved_hosts": sorted(owner_hosts()),
        "email_signin": redis and has("RESEND_API_KEY") and has("VIBE_AGENT_EMAIL_FROM"),
        "queue_enabled": (env.get("VIBE_AGENT_QUEUE_ENABLED") or "").strip() in {"1", "true", "yes"},
    }
