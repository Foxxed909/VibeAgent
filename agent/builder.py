"""Builder mode: the deployment owner's unlocked console.

Unlocked by visiting ``/#code:<code>%Foxxed909%Unlocked%<name>``.

Which code is accepted:
* ``VIBE_AGENT_BUILDER_CODE_SHA256`` or ``VIBE_AGENT_BUILDER_CODE`` in the
  environment, when set; otherwise
* the committed ``DEFAULT_CODE_SHA256``, but only on the owner's own Vercel
  project (``OWNER_PROJECT_IDS`` / ``OWNER_HOSTS``) or when
  ``VIBE_AGENT_BUILDER_USE_DEFAULT=1``. The repository is public, so a fork or
  self-hosted copy must not accept the upstream owner's code by default.

Sessions: when a server secret exists (``VIBE_AGENT_BUILDER_SESSION_SECRET``,
or else ``VIBE_AGENT_VERIFICATION_SECRET``), the cookie is a signed, expiring
token and never contains the code. Sessions end when the code or the secret
changes, or for everything issued before ``VIBE_AGENT_BUILDER_SESSIONS_NOT_BEFORE``
(a Unix time). Without a secret, the cookie falls back to carrying the code
(HttpOnly, Secure, SameSite=Strict), re-checked on every request.

Ownership challenges and proofs for builder runs are signed with a key derived
from the session's key material, so they work without Redis.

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
# The owner's Vercel project(s). The committed default code works only there.
OWNER_PROJECT_IDS = {"prj_rnwpdNNi2sgDS53ChcPXwOONxs7G"}

COOKIE_NAME = "va_builder"
LABEL_COOKIE = "va_builder_name"
SESSION_PREFIX = "vbs1."
MIN_SECRET_LENGTH = 32
SESSION_TTL = int(os.environ.get("VIBE_AGENT_BUILDER_SESSION_TTL") or str(30 * 24 * 3600))
PROOF_TTL = 7 * 24 * 3600
MIN_CODE_LENGTH = 12
CUSTOM_MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,159}$")
URL_MARKER = "%Foxxed909%Unlocked%"
VERIFY_PATH = "/.well-known/vibeagent-verification.txt"

_ACTIVE: ContextVar[str] = ContextVar("vibeagent_builder_code", default="")


def _truthy(name: str) -> bool:
    return (os.environ.get(name) or "").strip().lower() in {"1", "true", "yes"}


def is_owner_deployment() -> bool:
    """True only on the upstream owner's own Vercel project."""
    if _truthy("VIBE_AGENT_BUILDER_USE_DEFAULT"):
        return True
    project_id = (os.environ.get("VERCEL_PROJECT_ID") or "").strip()
    if project_id and project_id in OWNER_PROJECT_IDS:
        return True
    prod_url = (os.environ.get("VERCEL_PROJECT_PRODUCTION_URL") or "").strip().lower().rstrip("/")
    return bool(prod_url) and prod_url in OWNER_HOSTS


def _expected_digest() -> str:
    if _truthy("VIBE_AGENT_BUILDER_DISABLED"):
        return ""
    digest = (os.environ.get("VIBE_AGENT_BUILDER_CODE_SHA256") or "").strip().lower()
    if re.fullmatch(r"[0-9a-f]{64}", digest):
        return digest
    plain = (os.environ.get("VIBE_AGENT_BUILDER_CODE") or "").strip()
    if len(plain) >= MIN_CODE_LENGTH:
        return hashlib.sha256(plain.encode("utf-8")).hexdigest()
    return DEFAULT_CODE_SHA256 if is_owner_deployment() else ""


def _session_secret() -> str:
    for name in ("VIBE_AGENT_BUILDER_SESSION_SECRET", "VIBE_AGENT_VERIFICATION_SECRET"):
        value = (os.environ.get(name) or "").strip()
        if len(value) >= MIN_SECRET_LENGTH:
            return value
    return ""


def _session_key(digest: str) -> bytes:
    # Bound to the code's digest: rotating the code ends every session.
    return hmac.new(_session_secret().encode("utf-8"), ("builder-session|" + digest).encode("ascii"), hashlib.sha256).digest()


def _key_material(digest: str) -> str:
    """Stable per-deployment secret that stands in for the code in signed mode."""
    return "sess:" + _b64(hmac.new(_session_key(digest), b"key-material", hashlib.sha256).digest())


def _not_before() -> int:
    try:
        return int((os.environ.get("VIBE_AGENT_BUILDER_SESSIONS_NOT_BEFORE") or "0").strip() or 0)
    except ValueError:
        return 0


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
    if _session_secret():
        # Signed mode: legacy cookies that carry the raw code are refused.
        material = _verify_session_token(morsel.value)
        if not material:
            return None
    else:
        try:
            code = _unb64(morsel.value).decode("utf-8")
        except Exception:
            return None
        if not check_code(code):
            return None
        material = extract_code(code)
    label_m = jar.get(LABEL_COOKIE)
    label = ""
    if label_m and label_m.value:
        try:
            label = _unb64(label_m.value).decode("utf-8")[:40]
        except Exception:
            label = ""
    return {"code": material, "label": label}


def _issue_session_token(digest: str) -> str:
    now = int(time.time())
    body = _b64(json.dumps({"iat": now, "exp": now + SESSION_TTL}, separators=(",", ":")).encode())
    sig = _b64(hmac.new(_session_key(digest), body.encode("ascii"), hashlib.sha256).digest())
    return SESSION_PREFIX + body + "." + sig


def _verify_session_token(value: str) -> str:
    """Return the session's key material, or "" when the token is not valid."""
    digest = _expected_digest()
    if not digest or not value.startswith(SESSION_PREFIX):
        return ""
    parts = value[len(SESSION_PREFIX):].split(".")
    if len(parts) != 2:
        return ""
    body, sig = parts
    expected = _b64(hmac.new(_session_key(digest), body.encode("ascii"), hashlib.sha256).digest())
    if not hmac.compare_digest(sig, expected):
        return ""
    try:
        payload = json.loads(_unb64(body))
        iat, exp = int(payload.get("iat") or 0), int(payload.get("exp") or 0)
    except Exception:
        return ""
    if exp < time.time() or iat < _not_before():
        return ""
    return _key_material(digest)


def is_builder_request(handler) -> bool:
    return session_from_headers(handler.headers) is not None


def session_cookies(code: str, label: str = "") -> list[str]:
    attrs = f"Path=/; Max-Age={SESSION_TTL}; Secure; SameSite=Strict"
    if _session_secret() and _expected_digest():
        value = _issue_session_token(_expected_digest())
    else:
        value = _b64(extract_code(code).encode("utf-8"))
    return [
        f"{COOKIE_NAME}={value}; {attrs}; HttpOnly",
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
        "signed_sessions": bool(_session_secret()),
        "email_signin": redis and has("RESEND_API_KEY") and has("VIBE_AGENT_EMAIL_FROM"),
        "queue_enabled": (env.get("VIBE_AGENT_QUEUE_ENABLED") or "").strip() in {"1", "true", "yes"},
    }
