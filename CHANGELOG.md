# Changelog

All notable changes to Ra.One 2.0 are documented in this file.
Versions `5.0` and above follow the "Stabilize and Prove" sprint sequence from baseline pre-5.0 HEAD `a74547d`.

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
