# VibeAgent — codebase review (Nov 2026)

_Scope: the whole repository at `2ca59ab` — `agent/` (21 modules), `api/` (12 handlers),
the six static pages, CI and deploy config. Every finding below marked **verified** was
reproduced with a script or by reading the exact code path; the rest are judgement calls.
This replaces the previous REVIEW.md, most of whose items have since been fixed
(trial code in the client, cookie leak via `os.environ`, model allowlist, body caps,
SSRF address checks, missing tests)._

**Baseline:** `python -m unittest discover -s tests` — 129 tests, all passing.

---

## Summary

The security architecture is strong for a stdlib-only project: DNS-pinned outbound
requests with redirect refusal, signed, host-bound ownership proofs with canonical
base64 checks, per-request `ContextVar` secrets, same-origin CORS, request-size caps,
a lease-based Redis queue that never replays orphaned scans, and a model allowlist.

The weak spots are in three places:

1. **Edges that drifted out of sync with refactors** — a health endpoint that crashes,
   a rate limiter that one header defeats, and the main scan path having no limiter.
2. **Finding quality.** The findings *are* the product, and several probes produce
   confident false positives on ordinary sites (a CSS `mask-image` rule becomes a
   **critical** leaked-secret finding).
3. **The frontend.** Six pages with six separate inline palettes. The shared theme exists
   but no page links it, and the landing page has a form that calls a removed endpoint.

---

## 1. High

### H1 — `GET /api` crashes with ImportError (HTTP 500) · verified
`api/index.py:6` imports `require_api_token` from `api._security`, but that function
doesn't exist. Every request to `/api` fails at import time. `deploy.html` step 3 tells
self-hosters to "check `/api` for basic health", so the first check a new operator runs
fails. No test imports `api.index`.
**Fix:** use `require_operator_scan_access` (or a silent token compare) and add a smoke test
that imports every `api/*.py` module.

### H2 — Rate limiter is bypassed by sending any random token · verified
`api/_security.py:rate_limit_key` uses a hash of the `X-VibeAgent-Token` header as the bucket
whenever the header is *present*, without checking that it's valid. Each new random value
gets a new bucket:
```
rate_limit_key(token="aaa") -> rl:scan:tok:9834876dcfb05cb1
rate_limit_key(token="bbb") -> rl:scan:tok:3e744b9dc39389ba
```
This defeats the limiter in exactly the case `api/verify_target.py` says it exists for: the
comment says the limiter stops brute-forcing the operator token, but a brute-force attempt
*is* a new token each time. An invite-code holder can also send junk tokens to get
unlimited `/api/scan` and `/api/queue` submissions.
**Fix:** key by token only after `hmac.compare_digest` succeeds; otherwise key by IP.

### H3 — `/api/stream`, the endpoint the UI actually uses, has no rate limit · verified
`api/scan.py` and `api/queue.py` call `check_rate_limit(..., "scan", ...)`; `api/stream.py`
never does. The scan form (`scan.html` → `thread.html`) launches every live scan through
`/api/stream`, so the per-client cap described in commit `db34358` doesn't cover the main path.
**Fix:** apply the same shared `"scan"` bucket in `stream.py` before `run_job` (skip for dry runs).

### H4 — `senoria` reports a critical "secret" on ordinary pages · verified
`agent/http_tools.py:tool_senoria` checks for raw substrings `"sk-"` and `"api_key"`.
`"sk-"` matches `mask-image`, `-webkit-mask-`, `task-`, `desk-`, `disk-`, `risk-`.
A page containing `.x{-webkit-mask-image:url(a.svg)}` produces:
```
CRITICAL: Markers found (values redacted; review manually): possible API key prefix, api_key string
→ finding severity: critical
```
Since `senoria` runs in the baseline of every VibeAgent scan, most modern sites will get a
false critical finding.
**Fix:** match real key shapes using word boundaries and length, e.g. `\bsk-(?:proj-|live-)?[A-Za-z0-9_-]{20,}`,
`\bAKIA[0-9A-Z]{16}\b`, `-----BEGIN (?:RSA |EC )?PRIVATE KEY-----`. Report `api_key` only as
`api_key\s*[:=]\s*["'][^"']{12,}`.

### H5 — `leep` and `cache_audit` flag every SPA as broken access control · verified
Both treat `HTTP 200` on `/admin`, `/dashboard`, `/api/me`, … as evidence. On an SPA with a
catch-all rewrite (the default for many Vercel apps), every path returns the same
`index.html` with status 200, so `leep` emits seven `OBSERVED: … returned 200 unauthenticated`
lines, each harvested as a **medium** CWE-862 finding. `ghost` already handles this with a
random-path control request (`__vibe_baseline_control_…`). The two tools should do the same:
skip any response whose body matches the control response.

---

## 2. Medium

### M1 — Finding harvest matches "CRITICAL" anywhere in a line · verified
`orchestrator._harvest_findings` checks `line.startswith(prefix) or prefix in line`. With the
bare prefix `"CRITICAL"`, the line `No CRITICAL issues found` becomes a **critical** finding.
`_normalize_severity` repeats the substring test (`"critical" in text`). Anchor the harvest
to the structured prefixes the tools actually emit (`CRITICAL:`, `OBSERVED:`, `MISSING:`)
at the start of the line.

### M2 — Rate-limit keys can become permanent · verified by reading
`agent/rate_limit.py:check` runs `INCR`, then `EXPIRE` only when `count == 1`. If that one
`EXPIRE` call fails (timeout, transient error) the key has no TTL. Later calls read
`TTL == -1`, report a full window, and never repair it, so that client is locked out
permanently once it hits the limit. The docstring says the worst outcome is "a window that
is slightly longer than intended", but a missing TTL means it never ends.
**Fix:** when `ttl < 0`, call `EXPIRE` again (or use a single `SET key 0 EX w NX` + `INCR`
in a Lua `EVAL`, as the queue code already does).

### M3 — Only the last `Set-Cookie` header is audited
`net_safety.request_url` builds `{key.lower(): value for key, value in getheaders()}`, so
repeated `Set-Cookie` headers collapse to the last one. `phantom` (cookie hygiene) then
audits one cookie per response and can miss the session cookie entirely.
**Fix:** keep a multi-value map for `set-cookie`.

### M4 — Duplicate findings are hidden in the live thread · verified by reading
`thread.html:row()` de-duplicates on `kind|who|first 100 chars of body`. Two
`Missing security header: content-security-policy` findings on different URLs have
identical first 100 characters (the URL comes later), so the second never renders. API
follow-ups make this the common case. _Fixed in this redesign: findings now dedupe on
their stable `VA-…` id._

### M5 — Landing-page waitlist always fails · verified
`index.html` posts to `/api/waitlist`, which now returns `410 {"error":"endpoint removed"}`,
so every visitor who submits sees "endpoint removed". _Fixed in this redesign: the dead
form is removed._

### M6 — Workspace list is N+1 against Redis
`job_store.list_jobs` runs one `GET` per job ID: up to 100 sequential Upstash round trips,
each with a 15s timeout, on every `/app` load. Use one `MGET`.

### M7 — Confirmation phrase: enforced in the UI, not on the server
`agent/scope.py` says `CONFIRM_PHRASE` is "no longer enforced", but `scan.html` blocks
submission without it and the README says the CLI requires it. Keep it as a deliberate
consent step (document it as UI-only) or remove it from both places. The landing copy
("Type the authorization phrase… Worker-backed execution adds a one-time proof") also
understates the gate: *all* hosted live scans need ownership proof. _Landing copy
corrected in this redesign._

---

## 3. Low / nits

- **CORS wildcard branch is dead code.** `findings._CORS_WILDCARD_PATTERNS` looks for
  `acao: *`, but `corscan` emits `ACAO='*'`. Wildcard results fall through to the generic
  "CORS policy weakness" title and medium severity.
- **Native-worker jobs always report `completed`** (`_run_native_worker_job`), even when the
  worker's own status is partial or failed.
- **`_tool_timeout_s` is a module-level global** that `run_builtin` mutates. It's harmless in
  the current single-threaded runtimes, but the comment's safety argument ("one request per
  process") isn't true of a long-lived worker; pass the timeout through instead.
- `http_tools.py` imports `re` twice (`re = __import__('re')` and `import re`).
- `product.resolve_stress`: the final `elif m not in allowed` is always true (previously
  reported as Q3; still present).
- `_client_ip` trusts the first `X-Forwarded-For` hop. That's correct behind Vercel but
  spoofable on other hosts. Document the assumption or gate it on `VERCEL`.
- `api/index.py` and `api/job.py` / `api/report.py` import `api._security` before inserting
  the repo root into `sys.path`. This works on Vercel but is inconsistent with the other handlers.

---

## 4. What's good (keep it)

- `net_safety.request_url`: resolve, check every address with `is_global`, connect to the
  checked IP, SNI the hostname, never follow redirects. This closes DNS rebinding and
  redirect SSRF in one place.
- Ownership proofs: HMAC-signed, host-bound, expiring, canonical-base64 checks, with no wildcard
  or CIDR verification.
- Queue: atomic `RPOPLPUSH` + lease in one `EVAL`; report writes are lease-checked; orphans are
  failed, never replayed; cancel tokens stored only as hashes.
- Demo mode is provably offline (a test runs it under Node with `fetch`/`sessionStorage`
  booby-trapped).
- Stdlib-only Python and a quick, meaningful test suite.

---

## 5. Frontend (addressed by this redesign)

| Before | After |
|---|---|
| Six pages with six inline palettes (`#22c55e`, `#4ce68a`, `#5be79b`, …), three font setups; `assets/theme.css` orphaned | One token system in `assets/theme.css`, linked by every page; light and dark peers |
| Near-black + neon-green "hacker" default | Original "chain of custody" world (see DESIGN.md) |
| Scan form: one 560px column of 25+ fields, inline styles, ownership proof buried mid-form | Four-step form (agent → scope & ownership → run settings → credentials & consent) with a sticky run summary |
| Thread: chat bubbles with ⚙/! glyph avatars | Evidence log with a time rail, severity-coded finding entries, sticky status bar |
| Workspace: hero-metric tiles + cards | Dense runs table, severity-sorted findings list, reports list |
| Emoji / unicode as icons | One inline SVG icon set, 1.5px stroke |
| Dead waitlist form; copy that understates the ownership gate | Removed; copy corrected |

All element IDs, storage keys and request payloads the scripts depend on are unchanged.
`tests/test_frontend_contract.py` and `tests/test_landing.py` still pass. One landing
test changed: it asserted the waitlist copy, and the waitlist is gone.

## 6. Fix status (follow-up pass)

Fixed, with regression tests in `tests/test_review_fixes.py` (14 of its 16 tests fail on the old code):

| Item | Fix |
|---|---|
| H1 `/api` ImportError | Uses a new silent `has_operator_token`; a test imports every `api/*.py` handler |
| H2 rate-limit bypass | Token bucket only for the *valid* operator token; anything else is keyed by IP |
| H3 `/api/stream` unlimited | Shared `"scan"` bucket on live, non-builder runs |
| H4 `senoria` false critical | Matches real key shapes (`sk-…{20,}`, `AKIA…`, PEM headers, quoted `api_key=` values) |
| H5 SPA = broken access control | `leep` and `cache_audit` compare each 200 against a random-path control body |
| M1 "CRITICAL" anywhere | Harvest and severity anchored to the `CRITICAL:` line prefix |
| M2 permanent rate-limit keys | `EXPIRE` re-applied when `TTL` is -1 |
| M3 one `Set-Cookie` audited | Repeated headers are kept; `phantom` audits every cookie |
| M6 N+1 workspace load | One `MGET` |
| CORS wildcard dead branch | Patterns now match `ACAO='*'` as `corscan` emits it |
| Native worker always "completed" | Worker polling stops on failed/partial threads instead of waiting for timeout; report status mirrors the worker |
| Global `_tool_timeout_s` | `ContextVar`, reset after each call |
| `resolve_stress` dead branch | Rounds down to the nearest allowed step |
| Duplicate `import re`, handler import order | Cleaned up |

Also found and fixed in this pass:

- **Builder kill switch ignored.** `VIBE_AGENT_BUILDER_DISABLED=1` had no effect when
  `VIBE_AGENT_BUILDER_CODE_SHA256` or `VIBE_AGENT_BUILDER_CODE` was set, because those were
  checked first. The kill switch now wins.
- **Phone nav silently clipped.** At 390px the app header cut off "Keys"/"Self-host" with no
  hint that the nav scrolls. The wordmark collapses to the flag below 480px and the nav edge fades.
- **Misaligned form fields.** `.field` grids stretched rows to the tallest neighbour, so inputs in
  two-column rows sat at different heights. `align-content: start`.
- **Workspace "0 critical or high" in red.** Now red only when the count is above zero.

Still open: M7 (confirmation phrase is UI-only) is a product decision, and the
false-positive fixture corpus suggested earlier would still be worth building.

## 7. Production-readiness pass (Dec 2026)

| Item | Status |
|---|---|
| Committed builder hash accepted by every fork | Fixed: honoured only on the owner's Vercel project (`OWNER_PROJECT_IDS` / `OWNER_HOSTS`) or with `VIBE_AGENT_BUILDER_USE_DEFAULT=1` |
| Builder cookie carried the raw master code | Fixed: signed, expiring session token; revoke with `VIBE_AGENT_BUILDER_SESSIONS_NOT_BEFORE`, or by rotating the code or secret |
| No server logs; failures collapsed to "scan failed" | Fixed: JSON logs on stderr (`agent/log.py`); user-facing failures carry an error ID |
| Signed-in users' reports not tied to them | Fixed: runs started while signed in are owned by that account; `/api/job`, `/api/report`, `/api/jobs` enforce it |
| Deep/max silently cut short by the 180s Vercel budget | Made visible: notice in the thread, `loop.time_budget_s` in the report |
| `X-Forwarded-For` trusted on any host | Fixed: only on Vercel or with `VIBE_AGENT_TRUST_PROXY_HEADERS=1` |
| Confirmation phrase UI-only (M7) | Fixed: required by `/api/stream`, `/api/scan`, `/api/queue` for live non-builder scans |

Still open, and not code-only: billing (pricing is shown but nothing charges), terms of service / privacy / abuse-contact pages, the false-positive fixture corpus, and queued (worker) jobs are not yet account-owned.
