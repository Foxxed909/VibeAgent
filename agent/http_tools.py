"""Lightweight HTTP probes for Vercel (no VibeHacking checkout required)."""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

from .cf_detect import challenge_note, is_challenge_page
from .net_safety import request_url
from .request_context import current_cookie

import re
from contextvars import ContextVar

UA = "VibeAgent/0.2 (+authorized-scan)"

# Per-call timeout set by the depth profile via run_builtin(timeout_s=...).
# A ContextVar keeps concurrent scans in a long-lived worker from clobbering
# each other's budget.
DEFAULT_TOOL_TIMEOUT_S = 12
_tool_timeout: ContextVar[int] = ContextVar("vibeagent_tool_timeout", default=DEFAULT_TOOL_TIMEOUT_S)

API_GUESS_PATHS = [
    "/api", "/api/", "/api/v1", "/api/v1/", "/api/v2",
    "/api/health", "/api/v1/health", "/health", "/healthz", "/ready", "/readyz",
    "/status", "/api/status", "/ping", "/api/ping",
    "/graphql", "/api/graphql", "/graphiql",
    "/_next/data", "/.well-known/openid-configuration",
    "/swagger", "/swagger.json", "/openapi.json", "/api/openapi.json", "/api/docs", "/docs", "/redoc",
    "/v1", "/v2", "/rest", "/rpc",
    "/api/auth", "/api/login", "/api/user", "/api/users", "/api/me",
    "/api/config", "/api/version", "/version",
]

SCHEMA_PATHS = (
    "/openapi.json",
    "/swagger.json",
    "/api/openapi.json",
    "/api/swagger.json",
    "/docs/openapi.json",
)

PROTECTED_PATHS = (
    "/dashboard", "/billing", "/settings", "/admin", "/profile", "/account", "/api/admin",
)

ENV_PATHS = (
    "/.env", "/.env.local", "/api/config", "/api/debug", "/debug", "/server-status",
)

SECRET_MARKERS = (
    "OPENAI_API_KEY",
    "OPENROUTER_API_KEY",
    "AWS_SECRET_ACCESS_KEY",
    "DATABASE_URL",
    "JWT_SECRET",
    "BEGIN PRIVATE KEY",
)


# Real key shapes, not substrings: "sk-" alone matches CSS like mask-image.
SECRET_SHAPES = (
    (re.compile(r"(?<![A-Za-z0-9_-])sk-(?:proj-|live-|ant-|or-v1-)?[A-Za-z0-9_-]{20,}"), "possible API secret key"),
    (re.compile(r"(?<![A-Za-z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![0-9A-Z])"), "AWS access key ID"),
    (re.compile(r"AWS_SECRET_ACCESS_KEY\s*[:=]\s*[\"']?[A-Za-z0-9/+=]{30,}"), "AWS secret assignment"),
    (re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"), "private key block"),
    (re.compile(r"(?i)\bapi[_-]?key[\"']?\s*[:=]\s*[\"'][A-Za-z0-9_\-]{16,}[\"']"), "hard-coded api_key value"),
)


def _same_as_shell(body: str, shell: str) -> bool:
    """True when *body* is the SPA catch-all page rather than a real route."""
    return bool(body and shell and body[:200] == shell[:200])


def _catch_all_shell(base: str) -> str:
    """Fetch a random path; if it returns 200, its body is the SPA shell."""
    st, body, _ = _fetch(base + "/__vibe_baseline_control_9f3a2c1e__")
    return body if st == 200 and body else ""


def _extra_headers() -> Dict[str, str]:
    h: Dict[str, str] = {}
    cookie = current_cookie()
    if cookie:
        h["Cookie"] = cookie
    return h


def _fetch(
    url: str,
    method: str = "GET",
    headers: Optional[Dict[str, str]] = None,
    timeout: Optional[int] = None,
) -> Tuple[int, str, Dict[str, str]]:
    actual_timeout = timeout if timeout is not None else _tool_timeout.get()
    req_headers = {"User-Agent": UA, "Accept": "*/*"}
    req_headers.update(_extra_headers())
    if headers:
        req_headers.update(headers)
    try:
        response = request_url(
            url,
            method=method,
            headers=req_headers,
            timeout=actual_timeout,
            max_bytes=200_000,
        )
        return (
            response.status,
            response.body.decode("utf-8", errors="replace"),
            response.headers,
        )
    except Exception as e:
        return 0, str(e), {}


def _maybe_challenge_note(url: str, status: int, body: str, headers: Dict[str, str]) -> List[str]:
    if is_challenge_page(status, body, headers):
        return [challenge_note(url)]
    return []


def _same_origin(base: str, candidate: str) -> bool:
    a = urlparse(base)
    b = urlparse(candidate)
    return (a.scheme, a.hostname, a.port) == (b.scheme, b.hostname, b.port)


def tool_vibe_headers(url: str) -> str:
    status, body, headers = _fetch(url)
    lines = [f"URL: {url}", f"HTTP status: {status}"]
    if status == 0:
        return "\n".join(lines + [f"INCONCLUSIVE: network request failed: {body[:200]}"])
    if status >= 400:
        return "\n".join(lines + [f"INCONCLUSIVE: HTTP {status}; cannot infer missing security headers"])
    lines.extend(_maybe_challenge_note(url, status, body, headers))
    interesting = [
        "server", "x-powered-by", "x-frame-options", "content-security-policy",
        "strict-transport-security", "x-content-type-options", "referrer-policy",
        "permissions-policy", "access-control-allow-origin", "x-vercel-id", "cf-ray",
    ]
    for h in interesting:
        if h in headers:
            lines.append(f"{h}: {headers[h]}")
        elif h in ("content-security-policy", "x-frame-options", "strict-transport-security", "x-content-type-options"):
            if not is_challenge_page(status, body, headers):
                lines.append(f"MISSING: {h}  [CRITICAL]")
    return "\n".join(lines)


def tool_ash(url: str) -> str:
    parsed = urlparse(url)
    lines = [f"Target: {url}", f"Host: {parsed.hostname}", f"Scheme: {parsed.scheme}"]
    status, body, headers = _fetch(url)
    lines.append(f"HTTP status: {status}")
    lines.extend(_maybe_challenge_note(url, status, body, headers))
    for h in ("server", "x-powered-by", "x-vercel-cache", "x-vercel-id", "cf-ray", "via"):
        if h in headers:
            lines.append(f"{h}: {headers[h]}")
    if is_challenge_page(status, body, headers):
        return "\n".join(lines)
    base = url.rstrip("/")
    for path in ("robots.txt", "sitemap.xml", ".well-known/security.txt"):
        st, content, hdrs = _fetch(f"{base}/{path}")
        if is_challenge_page(st, content, hdrs):
            lines.append(f"{path}: challenge page")
            continue
        if st == 200 and content and "<!doctype html" not in content[:80].lower():
            lines.append(f"FOUND {path} ({len(content)} bytes)")
        elif st in (401, 403):
            lines.append(f"{path}: {st}")
    return "\n".join(lines)


def tool_cloud_scout(url: str) -> str:
    base = url.rstrip("/")
    status, body, headers = _fetch(base + "/")
    lines = [f"Target: {base}", f"HTTP status: {status}"]
    lines.extend(_maybe_challenge_note(base, status, body, headers))
    providers: List[str] = []
    if "cf-ray" in headers or "cf-cache-status" in headers or "cloudflare" in headers.get("server", "").lower():
        providers.append("Cloudflare")
    if "x-vercel-id" in headers or "x-vercel-cache" in headers or (urlparse(base).hostname or "").endswith(".vercel.app"):
        providers.append("Vercel")
    aws_markers = ("x-amz-cf-id", "x-amz-cf-pop", "x-amzn-requestid", "x-amz-request-id")
    if any(h in headers for h in aws_markers) or "cloudfront" in headers.get("via", "").lower():
        providers.append("AWS")
    lines.append("Edge providers: " + (", ".join(sorted(set(providers))) if providers else "none confidently identified"))

    for path in ("/.well-known/security.txt", "/api/health", "/api/config"):
        st, content, hdrs = _fetch(base + path)
        if is_challenge_page(st, content, hdrs):
            lines.append(f"{path}: challenge")
            continue
        if st in (200, 401, 403):
            ct = hdrs.get("content-type", "")
            lines.append(f"{path}: {st} ct={ct[:40]} bytes={len(content)}")
    return "\n".join(lines)


def tool_spider(url: str, depth: int = 1) -> str:
    depth = max(1, min(int(depth or 1), 2))
    start = url.rstrip("/") + "/"
    queue: List[Tuple[str, int]] = [(start, 0)]
    seen = set()
    routes: List[str] = []
    forms: List[str] = []

    while queue and len(seen) < 20:
        current, level = queue.pop(0)
        if current in seen or level > depth:
            continue
        seen.add(current)
        st, body, headers = _fetch(current)
        if is_challenge_page(st, body, headers):
            continue
        routes.append(f"{st} {current}")
        ct = headers.get("content-type", "")
        if st != 200 or "html" not in ct.lower():
            continue

        for tag in re.findall(r"<form\b[^>]*>", body, re.IGNORECASE):
            action_m = re.search(r"action\s*=\s*[\"']([^\"']*)[\"']", tag, re.IGNORECASE)
            method_m = re.search(r"method\s*=\s*[\"']?([A-Za-z]+)", tag, re.IGNORECASE)
            action = urljoin(current, action_m.group(1) if action_m else current)
            if _same_origin(start, action):
                forms.append(f"{(method_m.group(1) if method_m else 'GET').upper()} {action}")

        for attr in ("href", "src"):
            pattern = attr + r"\s*=\s*[\"']([^\"'#]+)[\"']"
            for match in re.finditer(pattern, body, re.IGNORECASE):
                nxt = urljoin(current, match.group(1))
                if _same_origin(start, nxt) and nxt not in seen and level < depth:
                    queue.append((nxt, level + 1))

    lines = [f"Spider depth={depth}", f"Discovered {len(routes)} same-origin route(s)"]
    lines.extend("ROUTE " + r for r in routes[:20])
    lines.extend("FORM " + f for f in sorted(set(forms))[:10])
    return "\n".join(lines)


def tool_openapi_scout(url: str) -> str:
    base = url.rstrip("/")
    lines = [f"Schema scout: {base}"]
    schemas = 0
    for path in SCHEMA_PATHS:
        st, body, headers = _fetch(base + path)
        if is_challenge_page(st, body, headers) or st != 200 or not body:
            continue
        body_l = body.lstrip()
        if not body_l.startswith("{"):
            continue
        has_schema_marker = any(marker in body for marker in ('"openapi"', '"swagger"', '"paths"'))
        if not has_schema_marker:
            continue
        schemas += 1
        endpoint_count = len(re.findall(r'"\/(?:[^"\\]|\\.)*"\s*:', body))
        lines.append(f"SCHEMA {path}: exposed ({len(body)} bytes, ~{endpoint_count} path entries)")

    for path in ("/graphql", "/api/graphql"):
        st, body, headers = _fetch(base + path)
        if is_challenge_page(st, body, headers):
            continue
        if st in (200, 400, 405):
            lines.append(f"GRAPHQL candidate {path}: HTTP {st}")
    if not schemas:
        lines.append("No exposed OpenAPI/Swagger schema confirmed")
    return "\n".join(lines)


def tool_corscan(url: str) -> str:
    host = urlparse(url).hostname or "target.invalid"
    origins = ("https://evil.example", "null", f"https://{host}.evil.example")
    lines = [f"CORS audit: {url}"]
    for origin in origins:
        st, body, headers = _fetch(url, headers={"Origin": origin})
        if is_challenge_page(st, body, headers):
            lines.append(f"{origin}: challenge")
            continue
        acao = headers.get("access-control-allow-origin", "")
        acac = headers.get("access-control-allow-credentials", "").lower()
        if not acao:
            lines.append(f"{origin}: no ACAO")
        elif acao == origin and acac == "true":
            lines.append(f"CRITICAL: reflected Origin with credentials=true ({origin})")
        elif acao == "*" and acac == "true":
            lines.append("CRITICAL: wildcard ACAO with credentials=true")
        elif acao in (origin, "*"):
            lines.append(f"OBSERVED: cross-origin reads allowed for {origin} (ACAO={acao!r})")
        else:
            lines.append(f"{origin}: constrained ACAO={acao!r}")
    return "\n".join(lines)


def tool_phantom(url: str) -> str:
    status, body, headers = _fetch(url)
    lines = [f"Session hygiene: {url}", f"HTTP status: {status}"]
    lines.extend(_maybe_challenge_note(url, status, body, headers))
    cookies = [c.strip() for c in (headers.get("set-cookie") or "").split("\n") if c.strip()]
    for raw in cookies:
        lower = raw.lower()
        name = raw.split("=", 1)[0].strip() or "(cookie)"
        issues = []
        if url.lower().startswith("https://") and "secure" not in lower:
            issues.append("Secure missing")
        if "httponly" not in lower:
            issues.append("HttpOnly missing")
        if "samesite" not in lower:
            issues.append("SameSite missing")
        if issues:
            lines.append(f"OBSERVED: cookie {name} missing " + ", ".join(issues))
        else:
            lines.append(f"Cookie {name}: Secure/HttpOnly/SameSite present")
    if not cookies:
        lines.append("No Set-Cookie header observed on this endpoint")

    jwt_like = re.findall(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*", body or "")
    if jwt_like:
        lines.append(f"JWT-like token(s) present in response body: {min(len(jwt_like), 5)} (values redacted)")
    return "\n".join(lines)


def tool_leep(url: str) -> str:
    """Authorization boundary auditor — relies on status codes, not English body text."""
    base = url.rstrip("/")
    lines = [f"Authorization boundary audit: {base}"]
    shell = _catch_all_shell(base)
    if shell:
        lines.append("SPA catch-all baseline active — ignoring shell clones")
    for path in PROTECTED_PATHS:
        st, body, headers = _fetch(base + path)
        if is_challenge_page(st, body, headers):
            continue
        if st == 200 and _same_as_shell(body, shell):
            lines.append(f"{path}: SPA shell (client-side route; server auth not observable)")
            continue
        if st == 200:
            # 200 with no auth challenge — status alone is the signal
            lines.append(f"OBSERVED: {path} returned 200 unauthenticated")
        elif st in (401, 403):
            lines.append(f"{path}: protected ({st})")
        elif st == 302:
            location = headers.get("location", "")
            lines.append(f"{path}: redirect → {location[:120]}")
        elif st == 404:
            continue
        else:
            lines.append(f"{path}: HTTP {st}")
    return "\n".join(lines)


def tool_env_probe(url: str) -> str:
    base = url.rstrip("/")
    lines = [f"Environment/config exposure audit: {base}"]
    hits = 0
    for path in ENV_PATHS:
        st, body, headers = _fetch(base + path)
        if is_challenge_page(st, body, headers) or st != 200 or not body:
            continue
        body_l = body.lower()
        if body_l.lstrip().startswith("<!doctype") or body_l.lstrip().startswith("<html"):
            continue
        found = [marker for marker in SECRET_MARKERS if marker.lower() in body_l]
        if found:
            hits += 1
            lines.append(f"CRITICAL: {path} contains sensitive configuration marker(s): {', '.join(found)} [values redacted]")
        elif path in ("/api/config", "/api/debug", "/debug", "/server-status"):
            lines.append(f"OBSERVED: {path} HTTP 200, non-HTML response ({len(body)} bytes)")
    if hits == 0:
        lines.append("No high-confidence environment secret markers confirmed")
    return "\n".join(lines)


def tool_ghost(url: str) -> str:
    base = url.rstrip("/")
    root_st, root_body, root_h = _fetch(base + "/")
    lines = [f"Root status: {root_st}"]
    lines.extend(_maybe_challenge_note(base + "/", root_st, root_body, root_h))
    if is_challenge_page(root_st, root_body, root_h):
        lines.append("Root is behind bot protection — sensitive-path checks deferred")
        return "\n".join(lines)
    ctrl_st, ctrl_body, _ = _fetch(base + "/__vibe_baseline_control_9f3a2c1e__")
    lines.append(f"Control status: {ctrl_st}")
    spa = False
    if root_body and ctrl_body and root_body[:200] == ctrl_body[:200] and "<!doctype html" in root_body[:200].lower():
        spa = True
        lines.append("SPA catch-all baseline active — ignoring shell clones")
    hits = 0
    for p in (".env", ".git/HEAD", "config.json", "wp-config.php", "backup.sql"):
        st, body, hdrs = _fetch(f"{base}/{p}")
        if is_challenge_page(st, body, hdrs):
            continue
        if st != 200 or not body:
            continue
        if spa and body[:200] == (root_body or "")[:200]:
            continue
        if "<!doctype html" in body[:80].lower() or "<html" in body[:80].lower():
            continue
        hits += 1
        lines.append(f"CRITICAL: /{p} exposed — status={st} bytes={len(body)}")
    if hits == 0:
        lines.append("No sensitive file exposures detected")
    return "\n".join(lines)


def tool_api_finder(url: str, max_paths: int = 30) -> str:
    base = url.rstrip("/")
    root_st, root_body, root_h = _fetch(base + "/")
    lines = [f"Base: {base}", f"Probing up to {max_paths} common API paths\u2026"]
    lines.extend(_maybe_challenge_note(base + "/", root_st, root_body, root_h))
    hits: List[str] = []
    for path in API_GUESS_PATHS[:max_paths]:
        target = urljoin(base + "/", path.lstrip("/"))
        if path.endswith("/") and not target.endswith("/"):
            target += "/"
        st, body, headers = _fetch(target)
        if st == 0:
            continue
        if is_challenge_page(st, body, headers):
            hits.append(f"{path} \u2192 CHALLENGE status={st}")
            continue
        ct = headers.get("content-type", "")
        if root_body and body and body[:120] == root_body[:120] and "text/html" in ct:
            continue
        interesting = (
            "json" in ct
            or st in (401, 403, 405, 301, 302)
            or (
                st == 200
                and body
                and not body.lstrip().lower().startswith("<!doctype")
                and not body.lstrip().lower().startswith("<html")
            )
        )
        if interesting:
            preview = (body or "").replace("\n", " ")[:80]
            hits.append(f"{path} \u2192 {st} ct={ct[:32]} preview={preview!r}")
    if hits:
        lines.append(f"Found {len(hits)} candidate(s) \u2014 follow up on non-challenge hits:")
        lines.extend(hits)
    else:
        lines.append("No non-SPA API endpoints confirmed from common path list")
    return "\n".join(lines)


def tool_senoria(url: str) -> str:
    status, body, headers = _fetch(url)
    lines = [f"Status: {status}", f"Body bytes: {len(body)}"]
    lines.extend(_maybe_challenge_note(url, status, body, headers))
    if is_challenge_page(status, body, headers):
        return "\n".join(lines)
    found = [label for pattern, label in SECRET_SHAPES if pattern.search(body or "")]
    if found:
        lines.append("CRITICAL: Markers found (values redacted; review manually): " + ", ".join(found))
    else:
        lines.append("No high-confidence secret markers in first body chunk")
    return "\n".join(lines)


def tool_api_check(url: str) -> str:
    status, body, headers = _fetch(url)
    if not status:
        return f"Endpoint: {url}\nINCONCLUSIVE: request failed: {body[:200]}"
    return "\n".join([
        f"Endpoint: {url}", f"HTTP status: {status}",
        f"Content-Type: {headers.get('content-type', '(none)')}",
        f"Cache-Control: {headers.get('cache-control', '(none)')}",
        f"Sampled bytes: {len(body)}",
    ])


def tool_nextjs_rsc_audit(url: str) -> str:
    base = url.rstrip("/")
    lines = [f"Next.js / RSC passive audit: {base}"]
    status, body, headers = _fetch(base)
    if not status:
        return "\n".join(lines + ["INCONCLUSIVE: target unreachable"])
    markers = ("__NEXT_DATA__", "/_next/", "next-route-announcer")
    lines.append("Next.js markers observed" if any(m in body for m in markers) or "x-nextjs-cache" in headers else "No Next.js markers in the sampled response")
    for path in ("/_next/data/", "/_next/static/"):
        st, _, hdrs = _fetch(base + path)
        if st in (200, 401, 403):
            lines.append(f"OBSERVED: {path} HTTP {st} type={hdrs.get('content-type', '(none)')}")
    return "\n".join(lines)


def tool_redirect(url: str) -> str:
    from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
    parsed = urlsplit(url)
    probe = "https://redirect-test.invalid/vibeagent-canary"
    lines = [f"Redirect policy check: {url}"]
    for name in ("next", "redirect", "return", "url"):
        query = dict(parse_qsl(parsed.query, keep_blank_values=True))
        query[name] = probe
        candidate = urlunsplit((parsed.scheme, parsed.netloc, parsed.path or "/", urlencode(query), ""))
        status, _, headers = _fetch(candidate)
        location = headers.get("location", "")
        if status in (301, 302, 303, 307, 308) and location.startswith(probe):
            lines.append(f"CRITICAL: open redirect via {name} parameter, HTTP {status}")
    if len(lines) == 1:
        lines.append("No externally controllable redirect observed for common query parameters")
    return "\n".join(lines)


def tool_cache_audit(url: str) -> str:
    base = url.rstrip("/")
    lines = [f"Cache audit — candidate private routes: {base}"]
    shell = _catch_all_shell(base)
    for path in ("/api/me", "/api/user", "/api/account", "/api/profile"):
        status, body, headers = _fetch(base + path)
        if status == 200 and _same_as_shell(body, shell):
            continue
        if status == 200:
            cc = headers.get("cache-control", "(none)")
            lines.append(f"OBSERVED: {path} HTTP 200 Cache-Control={cc}")
    if len(lines) == 1:
        lines.append("No HTTP 200 on the sampled candidate routes")
    return "\n".join(lines)


BUILTIN = {
    "vibe_headers": tool_vibe_headers,
    "ash": tool_ash,
    "cloud_scout": tool_cloud_scout,
    "spider": tool_spider,
    "openapi_scout": tool_openapi_scout,
    "corscan": tool_corscan,
    "phantom": tool_phantom,
    "leep": tool_leep,
    "env_probe": tool_env_probe,
    "ghost": tool_ghost,
    "api_finder": tool_api_finder,
    "senoria": tool_senoria,
    "api_check": tool_api_check,
    "nextjs_rsc_audit": tool_nextjs_rsc_audit,
    "redirect": tool_redirect,
    "cache_audit": tool_cache_audit,
}


def run_builtin(name: str, args: Dict[str, Any], *, timeout_s: Optional[int] = None) -> Dict[str, Any]:
    """Run a named portable probe.  Pass timeout_s to override the depth-profile
    timeout; omit to use the module default (12 s)."""
    timeout_token = _tool_timeout.set(int(timeout_s)) if timeout_s is not None else None
    try:
        return _run_builtin(name, args)
    finally:
        if timeout_token is not None:
            _tool_timeout.reset(timeout_token)


def _run_builtin(name: str, args: Dict[str, Any]) -> Dict[str, Any]:
    fn = BUILTIN.get(name)
    if not fn:
        return {"stub": True, "message": f"No portable implementation for {name}"}
    url = args.get("url") or ""
    if not url:
        return {"error": "url required"}
    try:
        if name == "api_finder":
            out = fn(url, max_paths=int(args.get("max_paths") or 30))
        elif name == "spider":
            out = fn(url, depth=int(args.get("depth") or 1))
        else:
            out = fn(url)
        return {"returncode": 0, "stdout": out, "stderr": ""}
    except Exception as e:
        return {"returncode": 1, "stdout": "", "stderr": str(e)}
