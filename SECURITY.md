# Ra.One 2.0 ("RAVANA") — Security Model & Threat Controls

## 1. Secret Management & Redaction (`D0`, `redaction.py`, `env_manager.py`)
- `.env` is ignored by `.gitignore`; secrets are loaded via process environment or `RA_ONE_ENV_FILE` (`chmod 0600`).
- `RedactingLogFilter`, `redact_secrets()`, and `redact_data()` scrub API keys (`gsk_...`, `AIza...`, `tvly-...`, `sk-...`, `sk-or-...`), Bearer tokens, JWTs, and sensitive dict keys across CLI output, audit logs, and telemetry exports.
- **Required Upstream Owner Action (`D0`):** Because `.git` is not present inside the build container, the repository owner must execute [HISTORY_CLEANUP.md](./HISTORY_CLEANUP.md) on `https://github.com/divu1249/Ra_One` to purge historical `.env` commits and rotate exposed credentials.

## 2. Immutable Kernel & Mutation Tiers (`mutation_engine.py`)
- **Tier C (Immutable Kernel):** `IMMUTABLE_KERNEL_FILES`, `IMMUTABLE_BASENAMES`, `TIER_C_IMMUTABLE_FILES`, and `IMMUTABLE_PACKAGE_PREFIXES` block autonomous writes or self-healing repairs to core Python modules, `security_scope.toml`, Docker/compose configs, `server.ts`, `.env*`, and `.git*`. Path normalization rejects `..` traversal and symlinks escaping `base_dir`.
- **Tier B (`TIER_B_CORE_FILES`):** Requires staging + HMAC-bound critic approval (`RA_ONE_APPROVAL_SECRET`) + E2E canary + rollback via `ReleaseManager` (`promote_tier_b_e2e`).
- **Tier A (`tools/learned/`, `strategies/`, `prompts/`):** Sandbox-verified before `ALLOW_LIVE_MUTATIONS=true` apply.
- **Protected HUD:** `ra_one_terminal/` is protected against agent filesystem writes (`is_protected_hud_path`) and organization moves.

## 3. Sandbox, Policy & Network Egress (`sandbox.py`, `tools_policy.py`, `egress.py`, `web_engine.py`)
- Remote sandbox execution (`RA_ONE_SANDBOX_BACKEND=remote`) requires HMAC/shared secret (`RA_ONE_SANDBOX_SECRET`) distinct from `RA_ONE_API_TOKEN`; no silent downgrade to host subprocess is permitted unless `RA_ONE_ALLOW_INSECURE_SUBPROCESS=true` is explicitly configured for local dev.
- `RA_ONE_NET_MODE=strict` fails closed when `RA_ONE_ALLOWED_NET_DOMAINS` is empty; `web_engine.py` enforces DNS-pinned SSRF checks blocking private, loopback, link-local, and cloud metadata IPs (`169.254.169.254`).
- Human confirmations are bound to single-use expiring `(action, args_hash)` tokens (`RA_ONE_CONFIRMATION_TTL_SECONDS`).

## 4. Defensive Security Pack (`security_pack.py`, `security_scope.toml`)
- `raone security-scan` permits only authorized local workspace hygiene scans (`secret_scan`, `file_permissions`, `header_audit`, `dependency_hygiene`) and authorized hosts (`127.0.0.1`, `localhost`, `::1`).
- Offensive keywords (`exploit`, `payload`, `brute_force`, `sqlmap`, `ransomware`, `ddos`, `backdoor`, etc.) and external target hosts are hard-refused with exit code `2` and logged to the SHA-256 hash-chained audit log.

## 5. Audit Chain & Grounding (`audit_log.py`, `grounding.py`)
- Every sensitive LLM call, policy decision, sandbox run, file organize move, and security refusal is appended under `flock` with `prev_hash` + `entry_hash` SHA-256 chaining (`raone audit verify` detects single-byte tampering).
- `GroundingVerifier` rejects ungrounded citations (`file:line`, URLs, artifact IDs) and unsupported metric/pass claims.
