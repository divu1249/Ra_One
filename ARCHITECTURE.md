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
4. **Supervision & Watchdog (`supervisor/`, `hardware_watchdog.py`):** Supports independent process supervision (`RA_ONE_SUPERVISOR_SOCKET`), dead-man lease heartbeats, signed `kill`/`reset` nonce commands, and hardware E-STOP cutoff.
5. **Audit & Telemetry (`audit_log.py`, `telemetry.py`):** Writes hash-chained `audit_log.jsonl` and secret-free `telemetry_metrics.jsonl`.

## 3. Directory Map
- `raone.py` — Root CLI entrypoint delegating to `ra_one_core/cli.py`.
- `ra_one_core/` — Canonical Python modules, `supervisor/`, `runtime/`, `providers/`, `adapters/`, and `tests/`.
- `skills/` — 10 modular RAVANA skill packs (`manifest.json`, `prompt.md`, `eval_tasks.json`) + `system_skills/`.
- `security_scope.toml` — Declarative defensive-only policy for `SecurityDefensivePack`.
- `firmware/` — Hardware ESP32 watchdog firmware sources (`D5`).
- `docker-compose.yml` — Multi-service deployment (`ra_one_matrix`, `sandbox_runner`, `supervisor`) with read-only rootfs, non-root user, loopback binding, and capability drops.
