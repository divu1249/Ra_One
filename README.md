# Ra.One 2.0 ("RAVANA") — Deterministic Autonomous Local Agent

Ra.One 2.0 is a security-hardened, deterministic autonomous engineering runtime centered on **Python (`ra_one_core/`)** as the canonical cognitive, routing, verification, sandbox, and supervision engine, paired with a thin authenticated TypeScript proxy (`server.ts`) and preserved React HUD (`ra_one_terminal/`).

## Key Capabilities
- **Canonical Autonomous Core (`ra_one_core/`):**
  - Deterministic Actor–Verifier–Critic loop (`agent_graph.py`, `verifiers.py`, `runtime/engine.py`) ending cleanly in `DONE`, `BLOCKED`, `BUDGET_EXHAUSTED`, or `KILLED`.
  - **Hydra Multi-Provider Router (`hydra_router.py`):** Failover across Gemini, Groq, DeepSeek, OpenRouter, local Ollama/vLLM/llama.cpp (`LOCAL_LLM_URL`), and FreeLLMAPI overflow with capability routing, request- vs provider-level fault classification, daily caps, independent gateway token/USD enforcement, and SQLite offline queue with exponential backoff + dead-lettering.
  - **Immutable Kernel & Reversible Evolution (`mutation_engine.py`, `workspace_manager.py`):** Tier A (`tools/learned/`, `strategies/`, `prompts/`) and Tier B (`stage_tier_b_candidate` + E2E canary + rollback) mutations, strict Tier C immutable kernel locks (`IMMUTABLE_KERNEL_FILES`, `TIER_C_IMMUTABLE_FILES`, `IMMUTABLE_PACKAGE_PREFIXES`), and reversible file edits/moves via `raone undo`.
  - **Ten RAVANA Pillars:**
    1. *Reasoning (`reasoning.py`)*: Fast vs deliberate complexity routing, pre-mortem option scoring, machine-checkable step predicates, bounded replanning, hypothesis logs.
    2. *Auditability (`audit_log.py`)*: Secret-redacted, `flock`-locked SHA-256 hash-chained `audit_log.jsonl` + `raone audit verify/summary`.
    3. *Defensive Security Pack (`security_pack.py`, `security_scope.toml`)*: Authorized secret scans, permission audits, security header & dependency checks; hard-refusal of offensive keywords & out-of-scope targets.
    4. *Relentless Bounded Loop (`checkpoint_store.py`, `agent_graph.py`)*: SQLite crash recovery (`--resume`), A->B->A cycle/oscillation detection, deadline/token/USD ceilings.
    5. *Bounded Self-Healing (`self_healing.py`)*: Transient cooldown/auth recovery and Tier A/B repair staging (Tier C strictly blocked).
    6. *Token Optimizer (`token_optimizer.py`)*: Content-addressed `ArtifactStore`, bounded context builder, TTL cache, per-skill cost attribution.
    7. *Zero-Hallucination Grounding (`grounding.py`)*: Verifies URLs, `file:line`, artifact IDs, and numeric/pass claims against observed evidence (`abstain=True` when ungrounded).
    8. *Compute Profiles & Multimodal Engine (`profiles.py`, `media.py`)*: `lite`, `standard`, `performance`, `offline`, `headless` profiles, hardware probing, contained CSV/JSON/GeoJSON+Haversine/SQLite/WAV/PNG/JPEG/PDF inspection.
    9. *Simulation, Telemetry & Quarantined Learning (`simulation.py`, `telemetry.py`, `learning_engine.py`)*: Fault-injection replay harness, secret-free JSONL telemetry, semantic dedup, TTL decay pruning, and deterministic replay gate before promoting quarantined web rules.
    10. *10 Domain Skill Packs & Headless Operator (`skills/`, `skills_registry.py`, `operator_service.py`)*: 10 validated skill packs (`>=3` eval tasks each), dry-run/confirm/undo `FilesOrganizerEngine`, and REPL/Unix-socket `OperatorService`.

## Quickstart (CLI)
```bash
# 1. Initialize mode-0600 .env template (never commit .env) & inspect readiness
python3 raone.py env init
python3 raone.py env check

# 2. Initialize stores & run system/hardware readiness check
python3 raone.py init
python3 raone.py doctor --json

# 3. Inspect skill packs & run offline pack evals
python3 raone.py skills list --json
python3 raone.py skills eval --json

# 4. Preview & apply reversible workspace file organization
python3 raone.py workspace add /path/to/folder
python3 raone.py organize /path/to/folder --json
python3 raone.py organize /path/to/folder --apply --confirm-organize --json
python3 raone.py undo --count 1 --json

# 5. Defensive workspace security audit & audit-chain verification
python3 raone.py security-scan --path . --json
python3 raone.py audit verify --json
```

See [ENV_REQUIREMENTS.md](./ENV_REQUIREMENTS.md), [ARCHITECTURE.md](./ARCHITECTURE.md), [SECURITY.md](./SECURITY.md), and [OPERATIONS.md](./OPERATIONS.md) for full details.
