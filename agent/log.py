"""Structured server logs.

One JSON object per line on stderr, which Vercel's runtime logs (and any
container log collector) capture as-is. Nothing here logs request bodies,
cookies, tokens or provider keys: callers pass only the fields they choose.

``log_exception`` returns a short error ID. Handlers include it in the error
they send back, so a user's "scan failed (error a1b2c3d4)" can be matched to
the full traceback in the logs.
"""
from __future__ import annotations

import json
import os
import secrets
import sys
import time
import traceback
from typing import Any

_LEVELS = {"debug": 10, "info": 20, "warning": 30, "error": 40}


def _threshold() -> int:
    from .edition import DEFAULT_LOG_LEVEL

    level = (os.environ.get("VIBE_AGENT_LOG_LEVEL") or DEFAULT_LOG_LEVEL).strip().lower()
    return _LEVELS.get(level, 20)


def log(level: str, event: str, **fields: Any) -> None:
    if _LEVELS.get(level, 20) < _threshold():
        return
    record = {"ts": round(time.time(), 3), "level": level, "event": event}
    for key, value in fields.items():
        if value is not None:
            record[key] = value
    try:
        sys.stderr.write(json.dumps(record, default=str) + "\n")
        sys.stderr.flush()
    except Exception:
        pass


def info(event: str, **fields: Any) -> None:
    log("info", event, **fields)


def warning(event: str, **fields: Any) -> None:
    log("warning", event, **fields)


def log_exception(event: str, exc: BaseException, **fields: Any) -> str:
    """Log *exc* with its traceback and return an error ID to show the user."""
    error_id = secrets.token_hex(4)
    tb = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
    log(
        "error", event,
        error_id=error_id,
        error_type=type(exc).__name__,
        error=str(exc)[:500],
        traceback=tb[-4000:],
        **fields,
    )
    return error_id
