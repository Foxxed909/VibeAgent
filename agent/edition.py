"""Internal edition: the owner's private, code-gated deployment.

This file exists only on the ``internal`` branch. With ``INTERNAL`` on:

* every API endpoint except the builder unlock (``/api/builder``), the sign-in
  status read (``GET /api/auth``) and the health check (``/api``) requires a
  valid builder session, so the builder code is the only way in;
* failures shown to the builder include the underlying error text, not just
  an error ID;
* logs default to debug level and reports are kept for 30 days;
* reports live under their own Redis prefix, apart from the public product's.

Ownership verification and the network-safety (SSRF) guards are unchanged:
they keep the tool pointed only at hosts the owner controls.

``VIBE_AGENT_INTERNAL=0`` turns the edition off without a code change.
"""
from __future__ import annotations

import os

INTERNAL = (os.environ.get("VIBE_AGENT_INTERNAL") or "1").strip().lower() not in {"0", "false", "no"}

# Paths reachable without a builder session (method, path). "*" = any method.
OPEN_PATHS = {
    ("*", "/api/builder"),
    ("GET", "/api/auth"),
    ("OPTIONS", "/api/auth"),
}

STORE_PREFIX = "vibeagent-internal" if INTERNAL else "vibeagent"
DEFAULT_JOB_TTL = 30 * 24 * 3600 if INTERNAL else 24 * 3600
DEFAULT_LOG_LEVEL = "debug" if INTERNAL else "info"


def path_is_open(method: str, path: str) -> bool:
    clean = (path or "").split("?", 1)[0].rstrip("/") or "/"
    return ("*", clean) in OPEN_PATHS or ((method or "").upper(), clean) in OPEN_PATHS
