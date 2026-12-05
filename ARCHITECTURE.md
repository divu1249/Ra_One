# Ra.One 2.0 ("RAVANA") — System Architecture

## 1. Canonical Runtime Boundary
- **Python Canonical Core (`ra_one_core/`):** Owns cognition, Hydra routing, LangGraph/offline loop execution, deterministic verifiers, sandbox execution, mutation engine, episodic memory, SQLite checkpoints, audit log, hardware profiles, media inspection, skill packs, and simulation.
- **Thin Authenticated Proxy (`server.ts`):** Proxies `/api/*` HTTP & SSE requests to `RA_ONE_CORE_URL` (`http://127.0.0.1:8000`) and serves built `ra_one_terminal/` HUD assets. Legacy TypeScript core files under `server/*.ts` remain untouched as non-canonical references unless explicitly retired.
- **Preserved HUD (`ra_one_terminal/`):** React + Vite HUD preserved without visual or UX alterations; protected from agent filesystem writes (`is_protected_hud_path`).

## 2. Core Execution Flow
1. **Env & Security Gate (`env_manager.py`, `security.py`, `redaction.py`):** Loads process env -> `RA_ONE_ENV_FILE` -> `.env`, enforces startup fail-closed checks, and installs `RedactingLogFilter` on root loggers.
2. **Task Routing & Planning (`skills_registry.py`, `reasoning.py`):** Matches incoming task to one of 10 domain skill packs under `/skills/`, classifies `fast_path` vs `deliberate_path`, and builds bounded `StepPlan` / `PlanOption` pre-mortem specs.
3. **Actor -> Policy -> Executor -> Deterministic Verifier -> Grounding/Critic (`agent_graph.py`):**
   - `PolicyEngine` (`tools_policy.py`) + `egress.py` + `WorkspaceManager` (`workspace_manager.py`) mediate filesystem writes, HTTP egress, and single-use expiring human confirmations `(action, args_hash)`.
   - `ArtifactStore` + `ContextBudgetBuilder` (`token_optimizer.py`) cap prompt bloat with content-addressed artifact pointers (`art_<sha>`).
   - `DeterministicVerifier` (`verifiers.py`) runs executable checks before any LLM Critic fallback is consulted.
   - `GroundingVerifier` (`grounding.py`) validates citations and abstains (`abstain=True`) on fabricated or unbacked claims.
4. **Out-of-Process Supervision & Watchdog (`supervisor/`, `hardware_watchdog.py`):**
   - `ra_one_matrix` (`uid 10001`) communicates exclusively over Unix domain socket (`RA_ONE_SUPERVISOR_SOCKET`) using `SupervisorIPCClient` / `SupervisorGuard` and never holds `RA_ONE_SUPERVISOR_SECRET` or `RA_ONE_WATCHDOG_SECRET`.
   - `supervisor` (`uid 10002`, group `raoneipc` `10100`, sharing PID namespace `pid: "service:ra_one_matrix"` with `CAP_KILL`) authenticates worker PIDs via Linux `SO_PEERCRED`, tracks dead-man lease heartbeats + `HydraRouter.get_scope_usage(run_id)`, enforces real `SIGKILL` on worker PIDs/PGIDs, and exposes Tier-B `op="promote"` over IPC.
5. **Supervisor-Anchored Audit & Telemetry (`audit_log.py`, `telemetry.py`):** Writes SHA-256 hash-chained `audit_log.jsonl`, anchors monotonic `(seq, entry_hash)` + HMAC checkpoints in supervisor state (`audit_anchors.json`), and emits secret-free `telemetry_metrics.jsonl`.

## 3. Directory Map
- `VERSION`, `ra_one_core/version.py`, `CHANGELOG.md` — Kernel-locked single source of truth for release versioning (`raone --version`, `/health`, `raone status`).
- `raone.py` — Root CLI entrypoint delegating to `ra_one_core/cli.py`.
- `ra_one_core/` — Canonical Python modules, `supervisor/`, `runtime/`, `providers/`, `adapters/`, and `tests/`.
- `scripts/` — `check_secrets.py`, `run_gates.py`, and `docker_smoke.sh`.
- `skills/` — 10 modular RAVANA skill packs (`manifest.json`, `prompt.md`, `eval_tasks.json`) + `system_skills/`.
- `security_scope.toml` — Declarative defensive-only policy for `SecurityDefensivePack`.
- `firmware/` — Hardware ESP32 watchdog firmware sources (`D5`).
- `docker-compose.yml` — Multi-service deployment (`ra_one_matrix`, `sandbox_runner`, `supervisor`) with read-only rootfs, multi-UID isolation, shared `pid` kill boundary, loopback binding, and capability drops.
