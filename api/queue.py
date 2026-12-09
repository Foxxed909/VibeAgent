"""POST /api/queue — enqueue an authorized scan or cancel it with a one-use capability."""
from __future__ import annotations

import json
import os
import sys
from http.server import BaseHTTPRequestHandler

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from agent.models import OpenRouterError, validate_requested_model
from agent.product import resolve_depth
from agent.queue_store import cancel, enqueue, require_queue, worker_online
from agent.scope import Authorization, ScopeError, normalize_target
from agent.target_verification import is_target_verified, is_operator_approved_proof
from agent import log
from api._security import (
    apply_cors,
    check_rate_limit,
    confirmation_error,
    parse_provider_keys,
    read_json_body,
    require_allowed_origin,
    require_scan_access,
    customer_keys_required,
)

# Shares the same env vars and bucket as api/scan.py so the per-client
# job-submission cap is enforced regardless of which endpoint is used.
_SCAN_RATE_LIMIT = int(os.environ.get("VIBE_AGENT_SCAN_RATE_LIMIT") or "5")
_SCAN_RATE_WINDOW = int(os.environ.get("VIBE_AGENT_SCAN_RATE_WINDOW") or "3600")


class handler(BaseHTTPRequestHandler):
    def do_OPTIONS(self):
        if not require_allowed_origin(self):
            return
        self.send_response(204)
        apply_cors(self)
        self.end_headers()

    def do_POST(self):
        if not require_allowed_origin(self):
            return
        raw, error, status = read_json_body(self)
        if error:
            return self._json(status, {"ok": False, "error": error})
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return self._json(400, {"ok": False, "error": "invalid JSON"})
        if not isinstance(data, dict):
            return self._json(400, {"ok": False, "error": "JSON body must be an object"})

        try:
            require_queue()
        except RuntimeError as exc:
            return self._json(503, {"ok": False, "error": str(exc)})

        # Cancellations must always pass through; they consume no scan resources.
        if data.get("action") == "cancel":
            job_id, token = data.get("job_id"), data.get("cancel_token")
            if not isinstance(job_id, str) or not isinstance(token, str):
                return self._json(400, {"ok": False, "error": "job_id and cancel_token required"})
            try:
                cancelled = cancel(job_id, token)
            except ValueError:
                cancelled = False
            return self._json(
                202 if cancelled else 403,
                {"ok": cancelled, "status": "cancellation_requested" if cancelled else "denied"},
            )

        # Apply the shared scan rate-limit bucket before doing any further work.
        if not check_rate_limit(self, "scan", _SCAN_RATE_LIMIT, _SCAN_RATE_WINDOW):
            return

        fields = ("tier", "confirmation", "app_name", "company_name", "model",
                  "depth", "agent_mode", "execution_backend", "access_code", "cookie")
        if any(data.get(k) is not None and not isinstance(data[k], str) for k in fields):
            return self._json(400, {"ok": False, "error": "text fields must be strings"})
        keys, key_error = parse_provider_keys(data)
        if key_error:
            return self._json(400, {"ok": False, "error": key_error})
        if keys or data.get("cookie"):
            return self._json(400, {"ok": False, "error": "queued scans use worker environment credentials; provider_keys and cookies are not accepted"})
        if data.get("stress_multiplier") or data.get("dry_run"):
            return self._json(400, {"ok": False, "error": "queued stress mode and dry-run are not supported"})
        if customer_keys_required():
            return self._json(403, {"ok": False, "error": "Shared-customer scans must use personal model keys in the live browser mode; queue jobs cannot store customer keys."})
        if not require_scan_access(self, data.get("access_code"), data.get("tier")):
            return
        problem = confirmation_error(data)
        if problem:
            return self._json(400, {"ok": False, "error": problem})
        try:
            if not worker_online():
                return self._json(503, {"ok": False, "error": "No durable scan worker is online. Start the worker before submitting queued scans."})
        except Exception as exc:
            error_id = log.log_exception("queue.worker_check_failed", exc)
            return self._json(503, {"ok": False, "error": f"Worker availability could not be checked (error {error_id})"})
        targets = data.get("targets") or []
        if isinstance(targets, str):
            targets = [x.strip() for x in targets.splitlines() if x.strip()]
        if not isinstance(targets, list) or not all(isinstance(x, str) for x in targets):
            return self._json(400, {"ok": False, "error": "targets must be a list of strings"})
        proofs = data.get("ownership_proofs") or {}
        if not isinstance(proofs, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in proofs.items()):
            return self._json(400, {"ok": False, "error": "ownership_proofs must be a string map"})
        proofs = {normalize_target(k): v for k, v in proofs.items() if normalize_target(k)}
        try:
            auth = Authorization(
                tier=(data.get("tier") or "hobby").lower(), targets=targets,
                confirmation=(data.get("confirmation") or "").strip(),
                app_name=data.get("app_name") or None, company_name=data.get("company_name") or None,
                access_code=data.get("access_code") or None,
            ).validated()
            if os.environ.get("VIBE_AGENT_REQUIRE_OWNERSHIP", "1").lower() not in {"0", "false", "no"}:
                if not all(is_target_verified(t, proofs.get(normalize_target(t))) for t in auth.targets):
                    raise ScopeError("Target ownership verification is required before a live scan")
            model = validate_requested_model(data.get("model") or None)
            depth = resolve_depth(auth.tier, data.get("depth"), auth.access_code)
            if any(is_operator_approved_proof(t, proofs.get(normalize_target(t))) for t in auth.targets) and depth != "quick":
                raise ScopeError("operator-approved assessment requires Quick depth")
            mode = data.get("agent_mode") or "vibe"
            if mode not in {"vibe", "break"}:
                raise ScopeError("agent_mode must be vibe or break")
            job_id, cancel_token = enqueue(
                auth, model=model, depth=depth, mode=mode,
                execution_backend=data.get("execution_backend") or "portable",
                ownership_proofs=proofs,
            )
            return self._json(202, {"ok": True, "job_id": job_id, "status": "queued", "cancel_token": cancel_token})
        except (ScopeError, OpenRouterError, ValueError) as exc:
            return self._json(400, {"ok": False, "error": str(exc)})
        except Exception as exc:
            error_id = log.log_exception("queue.enqueue_failed", exc)
            return self._json(503, {"ok": False, "error": f"queue persistence failed; scan was not accepted (error {error_id})"})

    def _json(self, code, body):
        payload = json.dumps(body).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        apply_cors(self)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, format, *args):
        return
