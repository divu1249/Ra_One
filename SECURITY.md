# Ra.One 2.0 ("RAVANA") — Security Model & Threat Controls

## 1. Secret Management & Redaction (`D0`, `redaction.py`, `env_manager.py`)
- `.env` is ignored by `.gitignore`; secrets are loaded via process environment or `RA_ONE_ENV_FILE` (`chmod 0600`).
- `RedactingLogFilter`, `redact_secrets()`, and `redact_data()` scrub API keys (`gsk_...`, `AIza...`, `tvly-...`, `sk-...`, `sk-or-...`), Bearer tokens, JWTs, and sensitive dict keys across CLI output, audit logs, and telemetry exports.
- **Required Upstream Owner Action (`D0`):** Because `.git` is not present inside the build container, the repository owner must execute [HISTORY_CLEANUP.md](./HISTORY_CLEANUP.md) on `https://github.com/divu1249/Ra_One` to purge historical `.env` commits and rotate exposed credentials.

## 2. Immutable Kernel & Mutation Tiers (`mutation_engine.py`)
- **Tier C (Immutable Kernel):** `IMMUTABLE_KERNEL_FILES`, `IMMUTABLE_BASENAMES`, `TIER_C_IMMUTABLE_FILES`, and `IMMUTABLE_PACKAGE_PREFIXES` block autonomous writes or self-healing repairs to core Python modules, `security_scope.toml`, Docker/compose configs, `server.ts`, `.env*`, and `.git*`. Path normalization rejects `..` traversal and symlinks escaping `base_dir`.
- **Tier B (`TIER_B_CORE_FILES`):** Candidate staging (`RA_ONE_CANDIDATES_DIR`), operator-minted HMAC single-use expiring promotion token (`RA_ONE_PROMOTION_SECRET` via `raone approve-promotion`, never exposed to `ra_one_matrix`), supervisor-owned policy & mandatory test/canary execution inside isolated `sandbox_runner` (no secrets/no internet), independent audit, atomic symlink promotion, and post-flip auto-rollback execute inside Supervisor (`op="promote"` via Unix IPC) gated by `PolicyEngine` T2/T3 confirmation (`promote_tier_b`). Supervisor ignores any caller-supplied `test_cmd`/`canary_code`/`post_flip_check_code`.
- **Tier A (`tools/learned/`, `strategies/`, `prompts/`):** Sandbox-verified before `ALLOW_LIVE_MUTATIONS=true` apply.
- **Protected HUD:** `ra_one_terminal/` is protected against agent filesystem writes (`is_protected_hud_path`) and organization moves.

## 3. Sandbox, Policy & Network Egress (`sandbox.py`, `tools_policy.py`, `egress.py`, `web_engine.py`)
- Remote sandbox execution (`RA_ONE_SANDBOX_BACKEND=remote`) requires HMAC/shared secret (`RA_ONE_SANDBOX_SECRET`) distinct from `RA_ONE_API_TOKEN`; no silent downgrade to host subprocess is permitted unless `RA_ONE_ALLOW_INSECURE_SUBPROCESS=true` is explicitly configured for local dev.
- `RA_ONE_NET_MODE=strict` fails closed when `RA_ONE_ALLOWED_NET_DOMAINS` is empty; `web_engine.py` enforces DNS-pinned SSRF checks blocking private, loopback, link-local, and cloud metadata IPs (`169.254.169.254`).
- Human confirmations are bound to single-use expiring `(action, args_hash)` tokens (`RA_ONE_CONFIRMATION_TTL_SECONDS`). When `supervisor_required=true`, `SupervisorGuard` fails closed past `RA_ONE_SUPERVISOR_GRACE_SECONDS`, blocking T2/T3 actions (`error_class="safety"`) and transitioning runs to `BLOCKED`.

## 4. Defensive Security Pack (`security_pack.py`, `security_scope.toml`)
- `raone security-scan` enforces `[allowed_path_scope]` workspace containment (blocking `/etc`, `/root`, `/proc`, `/var/run`, `.ssh`), `[allowed_hosts]` (`127.0.0.1`, `localhost`, `::1`), and `[allowed_defensive_checks]`.
- Requests are normalized across URL `%xx`, `\xNN`/`\uNNNN` hex escapes, quote concatenation (`'ex'+'ploit'`), shell smuggling markers, and base64 blobs before offensive-keyword rejection (`exit 2`). Non-loopback or `--target-host` scans require explicit T3 confirmation (`--confirm-scan` or `PolicyContext.confirm_call`).

## 5. Supervisor-Anchored Audit Chain & Grounding (`audit_log.py`, `grounding.py`)
- Agent audit entries are SHA-256 hash-chained under `flock` and mirrored/anchored to the external supervisor (`audit_anchors.json` HMAC checkpoints). `raone audit verify --require-anchor` detects both truncation and full delete+rewrite+re-chain tampering.
- `GroundingVerifier` rejects ungrounded citations (`file:line`, URLs, artifact IDs) and unsupported metric/pass claims.

## 6. Severity-Ranked Residual Risks & Container Verification Boundaries
1. **High (Owner Action Required — Upstream Git History):** Historical commits containing `.env` / credentials on `github.com/divu1249/Ra_One` remain exposed until cleaned via [HISTORY_CLEANUP.md](./HISTORY_CLEANUP.md) and keys rotated.
2. **Medium (Container Runtime Boundaries):** `docker`, `fastapi`, `ruff`, `bandit`, `pip-audit`, and `pytest` are absent from the build container; FastAPI route tests and multi-container compose IPC/kill smoke checks (`scripts/docker_smoke.sh`) are documented as *Implemented but untested* / *Blocked* until executed in CI or host Docker.
3. **Low (Optional Media/OCR Extractors):** PDF/OCR deep extraction degrades gracefully to metadata inspection when `pypdf`/`pytesseract` are not installed.
