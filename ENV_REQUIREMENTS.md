# RA.ONE 2.0 "RAVANA" — ENVIRONMENT VARIABLES & INTAKE SPECIFICATION

Ra.One loads environment variables cleanly in strict precedence order:
1. Existing process environment (`os.environ` — highest precedence; container/CI overrides always win)
2. Explicit `RA_ONE_ENV_FILE` path (recommended for secrets outside the repository, mode `0600`)
3. Repository-local `.env` (development convenience fallback only; never committed to Git)

Run `python3 raone.py env init` to generate a mode-`0600` `.env` template, and `python3 raone.py env check` to verify configuration readiness without printing any secret values or lengths.

---

## Variable Matrix

### 1. Security, Auth & Isolation (Required for Protected Runtime)

| Variable | Tier / Category | Default / Format | Effect if Missing / Empty |
|---|---|---|---|
| `RA_ONE_API_TOKEN` | Required (HTTP Server) | Non-empty secret string (`>=16` chars recommended) | HTTP `/chat`, `/status`, `/metrics`, `/queue` fail closed (`401`); CLI offline mode still works (`exit 3` on `env check`) |
| `RA_ONE_SANDBOX_SECRET` | Required when `RA_ONE_SANDBOX_BACKEND=remote` | High-entropy secret (`!= RA_ONE_API_TOKEN`) | Remote `sandbox_runner` refuses to start and sandbox execution fails closed |
| `RA_ONE_SUPERVISOR_SECRET` | Required when `RA_ONE_SUPERVISOR_REQUIRED=true` | High-entropy HMAC secret (`>=16` chars) | Signed `kill`/`reset` verification & supervisor startup fail closed unless explicitly disabled for local dev |
| `RA_ONE_PROMOTION_SECRET` | Required when `ALLOW_LIVE_MUTATIONS=true` (supervisor/operator host only) | High-entropy HMAC secret (`!= RA_ONE_API_TOKEN`, never given to `ra_one_matrix`) | Tier-B release promotions fail closed (`raone approve-promotion` signs single-use expiring tokens) |
| `RA_ONE_SUPERVISOR_REQUIRED` | Security toggle | `true` (`true`/`false`) | Defaults to `true` (strict signed command verification) |
| `RA_ONE_WATCHDOG_SECRET` | Required when `RA_ONE_ALLOW_HARDWARE=true` | High-entropy HMAC secret | Hardware watchdog pulses & ESP32 replay protection degrade/fail closed |
| `RA_ONE_APPROVAL_SECRET` | Required when `ALLOW_LIVE_MUTATIONS=true` or `RA_ONE_REQUIRE_PERSISTENT_APPROVAL_SECRET=true` | High-entropy HMAC secret | Durable approvals across restarts fail; live mutations blocked (`D9`) |
| `RA_ONE_REQUIRE_PERSISTENT_APPROVAL_SECRET` | Security toggle | `false` (`true`/`false`) | `false` uses ephemeral in-memory secret per boot |
| `RA_ONE_BIND_HOST` | Network | `127.0.0.1` | Binds loopback only |
| `RA_ONE_CORE_PORT` | Network | `8000` (`1..65535`) | Uses port `8000` |
| `RA_ONE_CORE_URL` | Proxy Target | `http://127.0.0.1:8000` (`http(s)://...`) | Node proxy defaults to local core |
| `RA_ONE_ALLOWED_ORIGINS` | CORS | `http://localhost:3000,http://127.0.0.1:3000` | Wildcard `*` rejected |
| `RA_ONE_TRUST_PROXY` | Proxy IP | `false` | Ignores `X-Forwarded-For` |
| `RA_ONE_RATE_LIMIT_REQUESTS` | Rate limit | `60` | Positive integer |
| `RA_ONE_RATE_LIMIT_WINDOW_SECONDS` | Rate limit | `60` | Positive integer |
| `RA_ONE_MAX_CONCURRENT_CHATS` | Concurrency | `4` | Positive integer |
| `RA_ONE_ENV_FILE` | Env Intake | File path (outside repo recommended) | Falls back to repo `.env` if present |

### 2. LLM Providers (At Least One Required for Live Cognition; Optional in Offline/Mock Mode)

| Variable | Category | Format Hint | Effect if Missing |
|---|---|---|---|
| `GEMINI_API_KEY` (or `GOOGLE_API_KEY`) | Tier-0 Primary | Google AI key (`AIza...`) | Gemini provider skipped (`offline` failover to Groq/DeepSeek/OpenRouter/Local) |
| `GEMINI_MODEL` | Model ID | `gemini-2.5-flash` | Uses default |
| `GEMINI_THINKING_BUDGET` | Tuning | `1024` (non-negative int) | Uses default |
| `GROQ_API_KEY` | Tier-0 Failover | Groq key (`gsk_...`) | Groq provider unavailable |
| `GROQ_MODEL` | Model ID | `llama-3.3-70b-versatile` | Uses default |
| `DEEPSEEK_API_KEY` | Tier-0 Failover | DeepSeek key (`sk-...`) | DeepSeek provider unavailable |
| `DEEPSEEK_MODEL` | Model ID | `deepseek-chat` | Uses default |
| `OPENROUTER_API_KEY` | Tier-0 Failover | OpenRouter key (`sk-or-...`) | OpenRouter provider unavailable |
| `OPENROUTER_MODEL` | Model ID | `meta-llama/llama-3.3-70b-instruct` | Uses default |
| `LOCAL_LLM_URL` | Tier-1 Local SLM | `http(s)://...` (e.g. `http://127.0.0.1:11434/v1`) | Local SLM fallback unavailable |
| `LOCAL_LLM_MODEL` | Model ID | `llama3.2:3b` | Uses default |
| `RA_ONE_LOCAL_LLM_RUNTIME` | Runtime hint | `ollama` / `vllm` / `llamacpp` / `lmstudio` | Auto-probed via `raone doctor` |
| `FREELLMAPI_ENABLED` | Overflow | `false` | Overflow router disabled |
| `FREELLMAPI_BASE_URL` | Overflow | `http(s)://...` | Ignored unless enabled |
| `FREELLMAPI_API_KEY` | Overflow | Bearer key | Ignored unless enabled |
| `RA_ONE_ALLOW_GENERIC_API_KEY` | Safety toggle | `false` | Blocks ambiguous `API_KEY` env var |

### 3. Runtime, Sandbox, Supervisor, Policy & Hardware

| Variable | Category | Default | Effect / Behavior |
|---|---|---|---|
| `RA_ONE_PROFILE` | Compute Profile | `standard` (`lite`/`standard`/`performance`/`offline`/`headless`) | Tunes deadlines, concurrency, cache & media features |
| `RA_ONE_SANDBOX_BACKEND` | Sandbox | `remote` (`remote`/`subprocess`) | `remote` requires `RA_ONE_SANDBOX_URL` + `RA_ONE_SANDBOX_SECRET` |
| `RA_ONE_ALLOW_INSECURE_SUBPROCESS` | Sandbox | `false` | Required `true` only for explicit local subprocess fallback |
| `RA_ONE_SANDBOX_URL` | Sandbox | `http://sandbox_runner:8090/execute` | Required for `remote` backend |
| `SANDBOX_TIMEOUT_SECONDS` | Sandbox | `10` | Per-execution wall timeout |
| `SANDBOX_MEMORY_MB` | Sandbox | `512` | Subprocess memory cap |
| `HYDRA_DEADLINE_SECONDS` | Hydra | `45` | Total failover deadline |
| `RA_ONE_LOOP_DEADLINE_SECONDS` | Runtime | `180` | Max task wall time |
| `RA_ONE_TOKEN_BUDGET` | Budget | `40000` | Gateway + loop token ceiling |
| `RA_ONE_BUDGET_USD` | Budget | `0` (`0` = disabled unless set) | Gateway + loop USD spend cap |
| `RA_ONE_NET_MODE` | Egress | `strict` (`strict`/`open-research`) | `strict` fails closed when `RA_ONE_ALLOWED_NET_DOMAINS` empty |
| `RA_ONE_ALLOWED_NET_DOMAINS` | Egress | `""` (comma-separated domains) | Empty denies outbound web tools under `strict` mode |
| `RA_ONE_CONFIRMATION_TTL_SECONDS` | Policy | `300` | Expiry window for single-use `(action, args_hash)` confirmations |
| `RA_ONE_HEARTBEAT_INTERVAL_SECONDS` | Supervisor | `5` | Background heartbeat period (`< lease/3`) |
| `RA_ONE_SUPERVISOR_SOCKET` | Supervisor IPC | `""` (e.g. `/run/raone/supervisor.sock`) | Unix socket path for out-of-process supervisor |
| `RA_ONE_SUPERVISOR_PROMOTION_CONFIG` | Supervisor Promotion | `""` (e.g. `/etc/raone/supervisor/promotion_policy.json`) | Supervisor-owned promotion policy JSON (mandatory test/canary/sandbox settings) |
| `RA_ONE_SUPERVISOR_GRACE_SECONDS` | Supervisor IPC | `15` | Grace window before unreachable supervisor causes fail-closed T2/T3 denial & `BLOCKED` transition |
| `RA_ONE_IPC_GID` | Supervisor IPC | `10100` (optional int) | Shared Unix group ID applied (`chmod 0660`) on supervisor IPC socket |
| `RA_ONE_AGENT_UID` | Supervisor Kill | `""` (`10001` in Docker) | Optional agent UID scanned via `/proc` during enforced `SIGKILL` |
| `RA_ONE_CANDIDATES_DIR` | Evolution | `""` (e.g. `/var/lib/raone/candidates`) | Shared staging directory for Tier-B candidates verified by supervisor IPC |
| `RA_ONE_RELEASES_DIR` | Evolution | `""` (e.g. `/var/lib/raone/releases`) | Supervisor-owned immutable release trees & `current` / `last_known_good` symlinks |
| `RA_ONE_ALLOW_HARDWARE` | Hardware | `false` | `false` denies GPIO/Serial hardware actuators |
| `RA_ONE_ALLOWED_PINS` | Hardware | `""` (comma-separated ints) | Allowlisted BCM pins |
| `RA_ONE_ALLOWED_SERIAL_PORTS` | Hardware | `""` (comma-separated paths) | Allowlisted serial devices |
| `RA_ONE_WATCHDOG_TIMEOUT_SECONDS` | Hardware | `10` | ESP32 / hardware watchdog timeout |
| `ALLOW_LIVE_MUTATIONS` | Evolution | `false` | Enables verified Tier-A / Tier-B application |
| `TAVILY_API_KEY` | Web Search | `""` (`tvly-...`) | Tavily search degraded; DuckDuckGo/allowed HTTP fallback |
| `ALLOW_JINA_SCRAPER` | Web Scraper | `false` | Direct bounded HTTP scraper only |
| `RESPECT_ROBOTS_TXT` | Web Scraper | `true` | Respects `robots.txt` directives |
| `SUPABASE_URL` / `SUPABASE_KEY` | Cloud Memory | `""` | Falls back to local SQLite + JSON episodic memory |
| `RA_ONE_AUDIT_LOG_PATH` | Audit | `data/supervisor/audit_chain.jsonl` | Hash-chained audit log location |
| `RA_ONE_AUDIT_REQUIRE_ANCHOR` | Audit | `false` | Requires supervisor monotonic anchor (`audit_anchors.json`) when verifying agent audit logs |
| `RA_ONE_WORKSPACES_CONFIG` | Workspaces | `data/workspaces.json` | Authorized workspace directories |
| `RA_ONE_SECURITY_SCOPE_FILE` | Pillar 3 | `security_scope.toml` | Authorized defensive security targets |

## Exit Codes for `raone env check`
- `0`: All required variables present and well-formed, plus >=1 LLM provider configured (or `RA_ONE_PROFILE=offline` with valid offline config).
- `2`: Required core security vars present, but optional/provider vars missing or degraded features detected.
- `3`: Required variable missing or invalid format detected (e.g. missing `RA_ONE_API_TOKEN`, `RA_ONE_SUPERVISOR_SECRET` when required, or remote sandbox secrets).
