# Changelog

All notable changes to Ra.One 2.0 are documented in this file.
Versions `5.0` and above follow the "Stabilize and Prove" sprint sequence from baseline pre-5.0 HEAD `a74547d`.

## [5.4] - 2026-12-05

### IPC DoS Resilience, Budget Cross-Check & Security Audit Forwarding (I1, I2, I3)
- Rewrote `SupervisorIPCServer` in `ra_one_core/supervisor/ipc.py` to dispatch client sockets onto bounded daemon worker threads (`max_connections=32`), enforce an overall monotonic read deadline (`read_timeout_seconds=1.0`) resisting slowloris trickle/idle sockets without stalling `accept()`, and cap oversized frames (`max_request_bytes=1_048_576`).
- Added out-of-band gateway usage reporting (`HydraRouter.set_scope_usage_reporter`, `SupervisorIPCClient.report_gateway_usage`, `op="gateway_usage"` in `Supervisor`) wired into `cli.py` and `main.py`; `Supervisor` cross-checks worker heartbeats against gateway totals and monotonic high-water marks, logs `heartbeat_usage_mismatch` (`tamper_detected`) into the HMAC-keyed `audit_chain.jsonl` on downward/falsified claims, preserves effective usage in `heartbeat.json`, and enforces `max_budget_usd` triggers immediately.
- Updated `AuditLogger.append` (`SECURITY_AUDIT_EVENT_TYPES`) to preserve security event categories and redacted details when mirroring to supervisor `audit_append`, wired auth/rate-limit/knowledge/mutation auditing in `main.py`, standalone out-of-scope audit forwarding in `security_pack.py`, and budget/kill/mutation/audit_code events in `agent_graph.py`.
- Added real socket, router-gateway, and agent-graph verification coverage in `ra_one_core/tests/test_v54_ipc_budget_audit.py`.

## [5.3] - 2026-12-05

### Quality, Security Hygiene & Gate Truthfulness (C1, C2, C3)
- Fixed all Ruff & Bandit hygiene findings across `raone.py`, `ra_one_core/`, `scripts/`, and tests: quoted SQLite identifiers in `media.py` (`_quote_sqlite_ident`), swapped `sandbox_runner` default bind host from `0.0.0.0` to `127.0.0.1`, moved `E402` imports above `fcntl` guards (`audit_log.py`, `mutation_engine.py`, `telemetry.py`), replaced `random` jitter with `secrets.SystemRandom`, introduced typed `ProviderHTTPStatusError` / `RequestLevelError` attributes without `setattr`, validated URL schemes prior to `urlopen`, replaced silent `except: pass/continue` with `contextlib.suppress` or explicit handling, and scrubbed unused locals.
- Updated `scripts/run_gates.py` (`compute_overall_summary`, expanded `_run_ast_hygiene`) so ANY `Blocked`, `Failed`, `Partially verified`, or `Implemented but untested` gate explicitly reports `OVERALL: NOT GREEN` and exits non-zero rather than passing silently.
- Updated `scripts/check_secrets.py` to record explicit `scan_mode` (`git ls-files` vs `workspace walk (no .git mounted)`) and updated `.github/workflows/ci.yml` to run AST/version checks alongside Ruff, Bandit, `pip-audit`, `unittest`, and `pytest` across Python `3.11` and `3.12`.
- Added regression coverage in `ra_one_core/tests/test_v53_quality_gates.py`.

## [5.2] - 2026-12-05

### Kill Boundary & Persistent Kill Latch (K1, K2)
- Decoupled Docker `pid:` and `depends_on:` cycle (`ra_one_matrix` now runs in `pid: "service:supervisor"` with `depends_on: supervisor` and `init: true` + `tini -s`, ensuring agent processes are never PID 1 and `supervisor` survives agent termination/restart).
- Added `/proc` PID/UID/PPid tree inspection and `SO_PEERCRED` PID tracking in `Supervisor` (`_collect_kill_targets`, `RA_ONE_AGENT_UID`), discarding any caller-supplied `pgid` in IPC (`register_pid` / `heartbeat`) so forged PGIDs cannot kill unrelated or supervisor processes while `setsid()` grandchildren are reliably killed via `SIGKILL`.
- Added persistent `kill_latch.json` state in `Supervisor` (`allow_run` IPC op, `SupervisorGuard.check_run_allowed`, pre-checks in `cli.py`, `main.py`, and `daemon.py`) refusing new runs, `--resume`, `/chat`, and `/queue/flush` after any kill until signed `raone reset` clears the latch.
- Upgraded `agent_graph._run_with_heartbeat` to poll `kill_check_fn()` / `cancel_check_fn()` during long async model or sandbox calls and abort immediately into terminal `KILLED`/`CANCELLED`/`BLOCKED` states without waiting for model timeouts.
- Updated `scripts/docker_smoke.sh`, added `OWNER_VERIFY.md`, and added real subprocess/IPC kill-boundary tests in `test_v52_kill_boundary.py`.

## [5.1] - 2026-12-05

### Security & Supervisor Isolation (S1)
- Removed all caller-supplied code execution (`test_cmd`, `canary_code`, `post_flip_check_code`) from `Supervisor._run_promote_ipc`; supervisor explicitly audits and ignores any caller-provided execution payloads.
- Added supervisor-owned promotion policy loader (`RA_ONE_SUPERVISOR_PROMOTION_CONFIG`, `/etc/raone/supervisor/promotion_policy.json`, verified `0700`/`0600` non-group/world-writable ownership) requiring both mandatory `test_code` and `canary_code` and failing closed if missing or unsafe.
- Routed all candidate promotion test, canary, and post-flip checks strictly through isolated `sandbox_runner` via `RemoteSandboxBackend` with bounded `sandbox_files` (no supervisor secrets, no internet), performing only static `ast.parse` inside supervisor.
- Added operator-only `RA_ONE_PROMOTION_SECRET` and `raone approve-promotion <mutation_id>` issuing HMAC-SHA256 single-use expiring tokens bound to `(mutation_id, target_file, candidate_sha256)` with atomic replay nonce consumption (`used_promotion_nonces.json`).
- Added `test_v51_promotion_security.py` covering malicious IPC payload rejection, secret isolation inside `sandbox_runner`, policy permission fail-closure, and missing/forged/wrong-hash/expired/replayed token rejection.

## [5.0] - 2026-12-05

### Security & Isolation
- Added automated secret/tracked-`.env` verification script (`scripts/check_secrets.py`) and updated `HISTORY_CLEANUP.md` with explicit `git rm --cached .env` and credential rotation instructions.
- Configured Docker multi-UID isolation (`raone` 10001, `supervisor` 10002, shared `raoneipc` group 10100), pre-created `/var/lib/raone/{supervisor,releases,candidates}` and `/run/raone` (`2770`), enabled `pid: "service:ra_one_matrix"` + `CAP_KILL` on `supervisor`, and added `scripts/docker_smoke.sh`.
- Removed `Supervisor()` construction from `ra_one_core/main.py` so core never attempts to load supervisor secrets; wired `SupervisorIPCClient` into `/supervisor/status` (clean unreachable response, never 500), `/chat`, `/queue/flush`, and `cli.py`.
- Implemented fail-closed supervisor grace-period guard (`RA_ONE_SUPERVISOR_GRACE_SECONDS`) refusing T2/T3 actions when required supervisor IPC is unreachable, removed silent local-heartbeat fallback in IPC mode, and switched supervisor budget heartbeats to read gateway-tracked `HydraRouter.get_scope_usage(run_id)`.
- Implemented enforced `SIGKILL` of registered worker PIDs/PGIDs in `Supervisor` (`SO_PEERCRED` + `register_pid` + `enforce_kill`).
- Added supervisor-held HMAC-keyed audit chaining (`supervisor/audit_chain.jsonl`) and monotonic audit anchors (`audit_anchors.json`) with `raone audit verify` checking both SHA-256 chain and supervisor anchor/HMAC to catch truncation or full file re-chaining.
- Moved Tier-B E2E candidate verification, audit, atomic release flip, and auto-revert into Supervisor IPC (`op="promote"`), gated behind `PolicyEngine` T2/T3 confirmation.
- Hardened `SecurityDefensivePack` (`security_pack.py`) with scope-first host/path/URL allowlist enforcement, de-obfuscation scanning (`hex`/`base64`/concatenation/URL-encoding), and T3 per-call confirmation gates.

### Reliability, Tooling & Documentation
- Rewrote checkpoint crash/resume tests in `test_phase5_reliability.py` to execute real graph `ainvoke()` without `hasattr(_nodes)` skips, and added route/IPC tests for `/supervisor/status`.
- Added `/VERSION`, `/ra_one_core/version.py`, `raone --version`, version metadata in `/health` and `raone status`, `ruff.toml`, CI hardening (`.github/workflows/ci.yml`), `scripts/run_gates.py`, and updated operational/architecture/security docs.
