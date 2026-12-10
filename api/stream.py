"""POST /api/stream — run scan and stream SSE events live.

Each event: data: {json}\n\n
Final event type=final includes full report.
"""
from __future__ import annotations

import json
import os
import sys
from http.server import BaseHTTPRequestHandler

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from agent.scope import Authorization, ScopeError, normalize_target
from agent.models import OpenRouterError, validate_requested_model
from agent.orchestrator import run_job
from agent.job_store import save_job, ensure_durable_store
from agent.web_scan_policy import check_browser_only_request
from agent.product import resolve_depth, resolve_stress, resolve_builder_depth, resolve_builder_stress
from agent import builder
from agent import edition, log
from agent.job_store import _kv_enabled as durable_store_available
from agent.target_verification import is_target_verified, is_operator_approved_proof
from api._security import (
    apply_cors,
    check_rate_limit,
    confirmation_error,
    parse_provider_keys,
    request_owner,
    account_plan,
    read_json_body,
    require_allowed_origin,
    require_scan_access,
    require_operator_scan_access,
    customer_keys_required,
    personal_key_error,
)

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
        session = builder.session_from_headers(self.headers)
        is_builder = session is not None
        builder_token = builder.activate(session["code"]) if is_builder else None
        try:
            self._post(is_builder, session)
        finally:
            if builder_token is not None:
                builder.deactivate(builder_token)

    def _post(self, is_builder: bool, session=None):
        raw, error, code = read_json_body(self)
        if error:
            self._json(code, {"ok": False, "error": error})
            return
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._json(400, {"ok": False, "error": "invalid JSON"})
            return
        if not isinstance(data, dict):
            self._json(400, {"ok": False, "error": "JSON body must be an object"})
            return
        text_fields = (
            "tier", "confirmation", "app_name", "company_name", "contact_email",
            "emergency_contact", "note", "access_code", "model", "depth",
            "stress_mode", "cookie", "agent_mode", "execution_backend",
        )
        if any(data.get(key) is not None and not isinstance(data.get(key), str) for key in text_fields):
            self._json(400, {"ok": False, "error": "text fields must contain strings"})
            return
        provider_keys, provider_error = parse_provider_keys(data)
        if provider_error:
            self._json(400, {"ok": False, "error": provider_error})
            return

        targets = data.get("targets") or []
        if isinstance(targets, str):
            targets = [t.strip() for t in targets.splitlines() if t.strip()]
        if not isinstance(targets, list) or not all(isinstance(t, str) for t in targets):
            self._json(400, {"ok": False, "error": "targets must be a string or list of strings"})
            return
        ownership_proofs = data.get("ownership_proofs") or {}
        if not isinstance(ownership_proofs, dict) or not all(
            isinstance(key, str) and isinstance(value, str)
            for key, value in ownership_proofs.items()
        ):
            self._json(400, {"ok": False, "error": "ownership_proofs must be a string map"})
            return
        ownership_proofs = {
            normalize_target(key): value
            for key, value in ownership_proofs.items()
            if normalize_target(key)
        }

        auth = Authorization(
            tier=(data.get("tier") or "hobby").lower(),
            targets=targets,
            confirmation=(data.get("confirmation") or "").strip(),
            app_name=data.get("app_name") or None,
            company_name=data.get("company_name") or None,
            contact_email=data.get("contact_email") or None,
            emergency_contact=data.get("emergency_contact") or None,
            note=data.get("note") or None,
            access_code=data.get("access_code") or None,
        )

        plan = "free"
        if is_builder:
            # Owner console: no invite code; tier labels are filled in for them.
            auth.access_code = None
            if auth.tier == "enterprise" and not auth.company_name:
                auth.company_name = "Builder"
            if not auth.app_name:
                auth.app_name = "Builder run"
            depth = resolve_builder_depth(data.get("depth"))
            stress_m, stress_mode = resolve_builder_stress(
                data.get("stress_multiplier"), data.get("stress_mode")
            )
        else:
            plan = account_plan(self)
            depth = resolve_depth(auth.tier, data.get("depth"), auth.access_code, plan)
            stress_m, stress_mode = resolve_stress(
                auth.tier, auth.access_code, data.get("stress_multiplier"), data.get("stress_mode"), plan
            )
        if not is_builder and any(is_operator_approved_proof(t, ownership_proofs.get(normalize_target(t))) for t in targets):
            if depth != "quick" or stress_m:
                self._json(400, {"ok": False, "error": "operator-approved assessment requires Quick depth with stress disabled"})
                return
        cookie = (data.get("cookie") or "").strip() or None
        try:
            model = validate_requested_model(data.get("model") or None)
        except OpenRouterError as exc:
            self._json(400, {"ok": False, "error": str(exc)})
            return
        dry = bool(data.get("dry_run"))
        browser_only = data.get("browser_only") is True and not is_builder
        persist = True
        if is_builder:
            # Deployment keys are used. On Vercel, AI Gateway can authenticate
            # with the per-request OIDC token, so no key is needed at all.
            oidc = (self.headers.get("x-vercel-oidc-token") or "").strip()
            if oidc and not provider_keys.get("gateway"):
                provider_keys["gateway"] = oidc
            persist = not dry and durable_store_available()
        elif browser_only or customer_keys_required():
            key_problem = personal_key_error(model or (os.environ.get("VIBEAGENT_MODEL") or ""), provider_keys)
            if key_problem:
                return self._json(400, {"ok": False, "error": key_problem})
        if "browser_only" in data and not isinstance(data["browser_only"], bool):
            return self._json(400, {"ok": False, "error": "browser_only must be a boolean"})
        if is_builder:
            pass
        elif browser_only:
            denied = check_browser_only_request(
                data, targets, ownership_proofs, depth=depth, stress_multiplier=stress_m,
            )
            if denied:
                return self._json(403, {"ok": False, "error": denied})
            # This option is strictly deployment-admin only, not invite-based.
            if not require_operator_scan_access(self):
                return
        else:
            try:
                if not dry:
                    ensure_durable_store()
            except RuntimeError:
                return self._json(503, {"ok": False, "error": "persistent scan storage is not configured"})
            if not dry and not require_scan_access(self, data.get("access_code"), auth.tier):
                return
        if not dry and not is_builder:
            problem = confirmation_error(data)
            if problem:
                return self._json(400, {"ok": False, "error": problem})
        if not dry and (os.environ.get("VIBE_AGENT_REQUIRE_OWNERSHIP", "1").strip().lower() not in {"0", "false", "no"}):
            unverified = [
                target for target in targets
                if not is_target_verified(target, ownership_proofs.get(normalize_target(target)))
                and not (is_builder and builder.proof_valid(
                    session["code"], target, ownership_proofs.get(normalize_target(target))
                ))
            ]
            if unverified:
                self._json(403, {"ok": False, "error": "Target ownership verification is required before a live scan."})
                return
        # Same per-client cap as /api/scan and /api/queue. The builder console
        # is exempt; dry runs are cheap validation and are not counted.
        if not dry and not is_builder and not check_rate_limit(self, "scan", _SCAN_RATE_LIMIT, _SCAN_RATE_WINDOW):
            return
        agent_mode = data.get("agent_mode") or "vibe"
        execution_backend = data.get("execution_backend") or "portable"
        owner = None if (dry or browser_only) else request_owner(self)
        log.info(
            "scan.start", endpoint="stream", dry_run=dry, builder=is_builder,
            browser_only=browser_only, agent_mode=agent_mode, depth=depth,
            targets=len(targets), signed_in=bool(owner),
        )

        # Start SSE
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        apply_cors(self)
        self.end_headers()

        def send_event(obj: dict) -> None:
            try:
                chunk = f"data: {json.dumps(obj, default=str)}\n\n".encode("utf-8")
                self.wfile.write(chunk)
                self.wfile.flush()
            except Exception:
                pass

        def on_event(ev: dict) -> None:
            send_event(ev)

        try:
            report = run_job(
                auth,
                dry_run=dry,
                model=model,
                depth=depth,
                stress_multiplier=stress_m,
                stress_mode=stress_mode,
                cookie=cookie,
                on_event=on_event,
                agent_mode=agent_mode,
                execution_backend=execution_backend,
                ownership_proofs=ownership_proofs,
                provider_keys=provider_keys,
            )
            if owner:
                report["owner"] = owner
                if plan != "free":
                    report["plan"] = plan
            if is_builder and not persist:
                # No Redis configured: the browser keeps the live report.
                report["stored"] = False
            elif browser_only:
                # Never write company evidence to cloud Redis or the Vercel
                # filesystem. Browser receives the real live report and may
                # explicitly download it locally.
                report["browser_only"] = True
                report["stored"] = False
            else:
                try:
                    save_job(report)
                except Exception as exc:
                    error_id = log.log_exception("scan.persist_failed", exc, job_id=report.get("job_id"))
                    if is_builder:
                        report["stored"] = False
                        send_event({"type": "final", "ok": True, "job_id": report.get("job_id"), "report": report})
                        return
                    send_event({"type": "final", "ok": False, "error": f"report persistence failed (error {error_id})",
                                "error_id": error_id, "job_id": report.get("job_id")})
                    return
            log.info("scan.finish", endpoint="stream", job_id=report.get("job_id"), status=report.get("status"),
                     findings=len(report.get("findings") or []),
                     stop_reason=(report.get("loop") or {}).get("stop_reason"))
            send_event({"type": "final", "ok": True, "job_id": report.get("job_id"), "report": report})
        except ScopeError as e:
            send_event({"type": "final", "ok": False, "error": str(e)})
        except Exception as exc:
            error_id = log.log_exception("scan.failed", exc, endpoint="stream", agent_mode=agent_mode, depth=depth)
            event = {"type": "final", "ok": False, "error": f"scan failed (error {error_id})", "error_id": error_id}
            if is_builder and edition.INTERNAL:
                # Internal edition: the owner sees the real cause right away.
                event["error"] = f"scan failed (error {error_id}): {type(exc).__name__}: {exc}"[:1000]
            send_event(event)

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
