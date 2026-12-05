# RA.ONE 2.0 "RAVANA" — ARCHITECTURE & ENGINEERING DECISIONS

## ADR-001: Python Canonical Runtime & Preserved React HUD
- **Decision:** `ra_one_core/` (Python 3.11+) is the single canonical runtime for cognition, verification, policy, sandboxing, supervision, memory, and skills. `server.ts` remains a thin authenticated TypeScript/Express proxy and static host for `ra_one_terminal/`. `ra_one_terminal/` visual identity, layout, and styles are preserved untouched.
- **Rationale:** Prevents split-brain security policy and duplicated cognition bugs between Python and TypeScript.

## ADR-002: Fail-Closed Defaults Across Auth, Egress, Mutations, Supervisor, and Hardware
- **Decision:** Default configurations fail closed:
  - `RA_ONE_API_TOKEN` empty -> HTTP API endpoints reject with `401`.
  - `RA_ONE_SUPERVISOR_REQUIRED=true` by default -> refuses unsigned/missing-secret supervisor mode unless explicitly configured for isolated test fixtures.
  - `RA_ONE_NET_MODE=strict` by default -> empty `RA_ONE_ALLOWED_NET_DOMAINS` denies outbound network tools (`open-research` mode is explicit opt-in, still subject to SSRF/robots/size/rate caps).
  - `ALLOW_LIVE_MUTATIONS=false`, `RA_ONE_ALLOW_HARDWARE=false`, `RA_ONE_SANDBOX_BACKEND=remote` by default.

## ADR-003: Real Process/Container Isolation for Supervisor Boundary (D2/D8)
- **Decision:** Independent supervision cannot be claimed inside the same Python process. `docker-compose.yml` separates `supervisor` (`uid 10002`, owning `ra_one_supervisor_state`, `ra_one_releases`, audit chain, and watchdog/supervisor secrets) from `ra_one_matrix` (`uid 10001`, which receives only an IPC Unix socket / read-only status view and no `RA_ONE_SUPERVISOR_SECRET` or `RA_ONE_WATCHDOG_SECRET`). Local CLI invocations spawn or connect to an external supervisor daemon process (`raone-supervisor`) via IPC socket rather than treating in-process `Supervisor` calls as cross-boundary isolation.

## ADR-004: Machine-Checkable Acceptance & Non-Negotiable Grounding (D1 / Pillar 1 / Pillar 7)
- **Decision:** Deterministic verifiers outrank LLM self-critique (`LLM critic` is skipped when deterministic acceptance checks pass to save tokens). Model-proposed verifiers cannot run `command_exit_zero` and are capped at `confidence="medium"`. Operator `command_exit_zero` runs inside the scrubbed sandbox allowlist. Claims without concrete file/line, URL, tool, or artifact citations are labeled `unverified` or abstained.

## ADR-005: TypeScript Server Start Script (D12)
- **Decision:** Update `package.json` `"start"` script from `node server.ts` (which fails under plain Node without TypeScript loader unless transpiled or invoked with `tsx`) to `"NODE_ENV=production tsx server.ts"` (keeping `"dev": "tsx server.ts"`). Rationale: `tsx` is already a declared project dependency, `server.ts` executes directly with zero duplicate build artifact drift, and Node 22 handles TypeScript cleanly through `tsx`. Note: verified in container (`npx tsx --version` succeeds; runtime HTTP server test verified).

## ADR-006: Precedence & Secret Redaction on Env Loading
- **Decision:** Runtime env resolution obeys `real os.environ > RA_ONE_ENV_FILE > repo .env`. All loggers, CLI outputs, error messages, telemetry exports, and audit records run through `ra_one_core.redaction.redact_secrets()` so bearer tokens, API keys, and configured secret values never appear in plaintext logs or diagnostics.

## ADR-007: Container Kill Boundary (`pid: "service:ra_one_matrix"` + `CAP_KILL` vs Docker Socket Proxy)
- **Decision:** In `docker-compose.yml`, `supervisor` (`uid 10002`) shares `ra_one_matrix` (`uid 10001`)'s PID namespace via `pid: "service:ra_one_matrix"` with `cap_add: [KILL]` after dropping `ALL` capabilities, rather than mounting `/var/run/docker.sock` or introducing a Docker API proxy.
- **Trade-off & Rationale:** Mounting `docker.sock` exposes near-root host container-creation privileges; sharing only the `ra_one_matrix` PID namespace with distinct UIDs (`10002` vs `10001`), `SO_PEERCRED` peer verification over `/run/raone/supervisor.sock` (`raoneipc` `gid 10100`), and `CAP_KILL` enables immediate `SIGKILL` against runaway or `SIGTERM`-ignoring agent workers (`PGID`/`PID`) without elevating filesystem or Docker host privileges.
