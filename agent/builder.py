"""Builder mode: the deployment owner's unlocked console.

Unlocked by visiting ``/code:<code>%Foxxed909%Unlocked%<name>``. Nothing has to
be configured on Vercel: only the SHA-256 of the owner's code is committed
(``DEFAULT_CODE_SHA256``). The code is long and random, so the public hash
cannot be reversed or guessed. ``VIBE_AGENT_BUILDER_CODE_SHA256`` or
``VIBE_AGENT_BUILDER_CODE`` in the environment override it, if ever wanted.

Because no server secret exists, the session cookie carries the code itself
(HttpOnly, Secure, SameSite=Strict) and is re-checked on every request.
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
CUSTOM_MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,159}$")
URL_MARKER = "%Foxxed909%Unlocked%"
VERIFY_PATH = "/.well-known/vibeagent-verification.txt"

_ACTIVE: ContextVar[str] = ContextVar("vibeagent_builder_code", default="")


def _expected_digest() -> str:
    if (os.environ.get("VIBE_AGENT_BUILDER_DISABLED") or "").strip().lower() in {"1", "true", "yes"}:
        return ""
    digest = (os.environ.get("VIBE_AGENT_BUILDER_CODE_SHA256") or "").strip().lower()
    if re.fullmatch(r"[0-9a-f]{64}", digest):
        return digest
    plain = (os.environ.get("VIBE_AGENT_BUILDER_CODE") or "").strip()
    if len(plain) >= MIN_CODE_LENGTH:
        return hashlib.sha256(plain.encode("utf-8")).hexdigest()
    return DEFAULT_CODE_SHA256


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


def session_from_headers(headers) -> Optional[dict]:
    """Return {"code", "label"} when the request carries a valid builder cookie."""
    jar = _cookies(headers)
    morsel = jar.get(COOKIE_NAME)
    if not morsel or not morsel.value or len(morsel.value) > 512:
        return None
    try:
        code = _unb64(morsel.value).decode("utf-8")
    except Exception:
        return None
    if not check_code(code):
        return None
    label_m = jar.get(LABEL_COOKIE)
    label = ""
    if label_m and label_m.value:
        try:
            label = _unb64(label_m.value).decode("utf-8")[:40]
        except Exception:
            label = ""
    return {"code": extract_code(code), "label": label}


def is_builder_request(handler) -> bool:
    return session_from_headers(handler.headers) is not None


def session_cookies(code: str, label: str = "") -> list[str]:
    attrs = f"Path=/; Max-Age={SESSION_TTL}; Secure; SameSite=Strict"
    return [
        f"{COOKIE_NAME}={_b64(extract_code(code).encode('utf-8'))}; {attrs}; HttpOnly",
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
    sig = _b64(hmac.new(_key(code), ("proof|" + body).encode("ascii"), hashlib.sha256).digest())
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
    expected = _b64(hmac.new(_key(code), ("proof|" + body).encode("ascii"), hashlib.sha256).digest())
    if not hmac.compare_digest(sig, expected):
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
        if not hmac.compare_digest(actual, challenge_token(code, host)):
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
        "models": models,
        "default_model": (env.get("VIBEAGENT_MODEL") or "").strip() or None,
        "owner_approved_hosts": sorted(owner_hosts()),
        "email_signin": redis and has("RESEND_API_KEY") and has("VIBE_AGENT_EMAIL_FROM"),
        "queue_enabled": (env.get("VIBE_AGENT_QUEUE_ENABLED") or "").strip() in {"1", "true", "yes"},
    }
