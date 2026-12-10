"""Durable job storage.

Backends (first available wins for writes; reads try all):
1. Vercel KV / Upstash REST — if KV_REST_API_URL + KV_REST_API_TOKEN set
2. Filesystem under VIBEAGENT_JOBS_DIR (local /tmp)

Without KV, jobs still work via sessionStorage on the client; server poll may 404.
"""
from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional

from .edition import DEFAULT_JOB_TTL, STORE_PREFIX

JOBS_DIR = Path(os.environ.get("VIBEAGENT_JOBS_DIR", "/tmp/vibeagent_jobs"))
KV_URL = (os.environ.get("KV_REST_API_URL") or os.environ.get("UPSTASH_REDIS_REST_URL") or "").rstrip("/")
KV_TOKEN = os.environ.get("KV_REST_API_TOKEN") or os.environ.get("UPSTASH_REDIS_REST_TOKEN") or ""
TTL_SECONDS = int(os.environ.get("VIBEAGENT_JOB_TTL") or DEFAULT_JOB_TTL)
PAID_TTL_SECONDS = max(TTL_SECONDS, int(os.environ.get("VIBEAGENT_PAID_JOB_TTL", str(30 * 86400))))  # Pro/Team: 30 days


def report_ttl(report: Dict[str, Any]) -> int:
    """Reports from paid plans are kept longer."""
    return PAID_TTL_SECONDS if report.get("plan") in {"pro", "team"} else TTL_SECONDS


def ensure_durable_store() -> None:
    """Hosted scans must not rely on ephemeral instance storage."""
    if (os.environ.get("VERCEL") or os.environ.get("VERCEL_ENV")) and not _kv_enabled():
        raise RuntimeError("KV/Upstash durable storage is required for hosted scans")
JOB_ID_RE = re.compile(r"^[A-Za-z0-9_-]{6,64}$")


def _valid_job_id(job_id: str) -> bool:
    return bool(JOB_ID_RE.fullmatch((job_id or "").strip()))


def _kv_enabled() -> bool:
    return bool(KV_URL and KV_TOKEN)


def _kv_key(job_id: str) -> str:
    return f"{STORE_PREFIX}:job:{job_id}"


JOBS_INDEX_KEY = f"{STORE_PREFIX}:jobs:index"


def _account_index_key(account: str) -> str:
    return f"{JOBS_INDEX_KEY}:acct:{account}"


def report_account(report: Dict[str, Any]) -> str:
    """The signed-in account that owns *report*, or "" for link-only reports."""
    owner = report.get("owner")
    if isinstance(owner, dict):
        account = str(owner.get("account") or "")
        if re.fullmatch(r"[0-9a-f]{32}", account):
            return account
    return ""


def _account_index_key(account: str) -> str:
    return f"{JOBS_INDEX_KEY}:acct:{account}"


def report_account(report: Dict[str, Any]) -> str:
    """The signed-in account that owns *report*, or "" for link-only reports."""
    owner = report.get("owner")
    if isinstance(owner, dict):
        account = str(owner.get("account") or "")
        if re.fullmatch(r"[0-9a-f]{32}", account):
            return account
    return ""


def _kv_command(*args: Any) -> Any:
    body = json.dumps(list(args)).encode("utf-8")
    req = urllib.request.Request(
        KV_URL,
        data=body,
        headers={
            "Authorization": f"Bearer {KV_TOKEN}",
            "Content-Type": "application/json",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    if not isinstance(data, dict):
        raise RuntimeError("invalid response from Redis REST storage")
    if data.get("error"):
        raise RuntimeError("Redis storage operation failed")
    return data.get("result")


def save_job(report: Dict[str, Any]) -> str:
    """Persist a completed or in-progress report.

    Callers are responsible for invoking ensure_durable_store() before
    starting a scan on hosted environments. save_job itself does not call
    ensure_durable_store() so that it can be used safely by the queue worker,
    which runs outside of the Vercel serverless context.
    """
    job_id = str(report.get("job_id") or "").strip()
    if not _valid_job_id(job_id):
        raise ValueError("invalid job_id")
    payload = json.dumps(report)

    if _kv_enabled():
        _kv_command("SET", _kv_key(job_id), payload, "EX", report_ttl(report))
        _kv_command("LREM", JOBS_INDEX_KEY, 0, job_id)
        _kv_command("LPUSH", JOBS_INDEX_KEY, job_id)
        _kv_command("LTRIM", JOBS_INDEX_KEY, 0, 99)
        account = report_account(report)
        if account:
            index = _account_index_key(account)
            _kv_command("LREM", index, 0, job_id)
            _kv_command("LPUSH", index, job_id)
            _kv_command("LTRIM", index, 0, 99)
        return _kv_key(job_id)

    try:
        JOBS_DIR.mkdir(parents=True, exist_ok=True)
        path = JOBS_DIR / f"{job_id}.json"
        path.write_text(payload, encoding="utf-8")
        return str(path)
    except Exception as exc:
        raise RuntimeError("Local report persistence failed") from exc


def _decode_report(raw: Any) -> Optional[Dict[str, Any]]:
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8")
    if isinstance(raw, str):
        try:
            value = json.loads(raw)
        except ValueError:
            return None
        return value if isinstance(value, dict) else None
    return raw if isinstance(raw, dict) else None


def load_job(job_id: str) -> Optional[Dict[str, Any]]:
    job_id = (job_id or "").strip()
    if not _valid_job_id(job_id):
        return None

    if _kv_enabled():
        try:
            raw = _kv_command("GET", _kv_key(job_id))
            if raw:
                if isinstance(raw, bytes):
                    raw = raw.decode("utf-8")
                if isinstance(raw, str):
                    return json.loads(raw)
                if isinstance(raw, dict):
                    return raw
        except Exception:
            pass

    path = JOBS_DIR / f"{job_id}.json"
    if path.exists():
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return None
    return None


def _job_summary(report: Dict[str, Any], *, include_findings: bool = False) -> Dict[str, Any]:
    summary = {
        "job_id": report.get("job_id"),
        "status": report.get("status"),
        "agent_mode": report.get("agent_mode"),
        "agent_name": report.get("agent_name"),
        "execution_backend": report.get("execution_backend") or "portable",
        "targets": report.get("targets") or [],
        "app_name": report.get("app_name"),
        "company_name": report.get("company_name"),
        "depth": report.get("depth"),
        "model": report.get("model"),
        "provider": report.get("provider"),
        "summary": report.get("summary") or {
            "total_findings": len(report.get("findings") or []),
            "severity": {},
            "errors": len(report.get("errors") or []),
        },
    }
    if include_findings:
        summary["findings"] = report.get("findings") or []
    return summary


def list_jobs(
    limit: int = 30, *, include_findings: bool = False, account: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Recent reports. With *account*, only that signed-in account's reports."""
    limit = max(1, min(int(limit or 30), 100))
    reports: List[Dict[str, Any]] = []
    seen = set()
    index = _account_index_key(account) if account else JOBS_INDEX_KEY

    if _kv_enabled():
        try:
            ids = [
                i.decode("utf-8") if isinstance(i, bytes) else str(i)
                for i in (_kv_command("LRANGE", index, 0, limit - 1) or [])
            ]
            ids = [i for i in dict.fromkeys(ids) if _valid_job_id(i)]
            # One MGET round trip instead of one GET per job.
            raws = _kv_command("MGET", *[_kv_key(i) for i in ids]) if ids else []
            for job_id, raw in zip(ids, raws or []):
                report = _decode_report(raw)
                if report and (not account or report_account(report) == account):
                    seen.add(job_id)
                    reports.append(_job_summary(report, include_findings=include_findings))
                if len(reports) >= limit:
                    return reports
        except Exception:
            pass

    try:
        JOBS_DIR.mkdir(parents=True, exist_ok=True)
        paths = sorted(
            JOBS_DIR.glob("*.json"),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
        for path in paths:
            job_id = path.stem
            if job_id in seen or not _valid_job_id(job_id):
                continue
            report = load_job(job_id)
            if report and (not account or report_account(report) == account):
                seen.add(job_id)
                reports.append(_job_summary(report, include_findings=include_findings))
            if len(reports) >= limit:
                break
    except Exception:
        pass
    return reports


def backend_name() -> str:
    if _kv_enabled():
        return "vercel_kv"
    return "filesystem"
