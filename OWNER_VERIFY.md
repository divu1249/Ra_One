# Owner Verification Checklist

In the build container, `docker` and `git` are unavailable (`Blocked`), and third-party Python linters/scanners (`ruff`, `bandit`, `pytest`, `pip-audit`) are not installed. Accordingly, container orchestration and Docker runtime behaviors are marked **Implemented but untested** until verified on your host machine.

Run these exact commands from the repository root on your machine.

---

## 1. Secret Hygiene & Git Status (Before Committing)

```bash
git status --short
git ls-files .env
python3 scripts/check_secrets.py --repo-root .
```

**Expected output:**
- `git ls-files .env` outputs nothing (empty).
- `python3 scripts/check_secrets.py --repo-root .` exits `0` and prints:
  `OK: 0 violations across <N> files (git ls-files).`

---

## 2. Docker Compose Validation & Build

Set ephemeral smoke secrets in your shell (or use a local non-committed `.env` via `RA_ONE_ENV_FILE`):

```bash
export RA_ONE_API_TOKEN="$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
export RA_ONE_SANDBOX_SECRET="$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
export RA_ONE_SUPERVISOR_SECRET="$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
export RA_ONE_PROMOTION_SECRET="$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
export RA_ONE_SUPERVISOR_REQUIRED="true"

docker compose config
docker compose up -d --build
docker compose ps
```

**Expected output:**
- `docker compose config` exits `0` with no cycle/validation errors (`ra_one_matrix` has `pid: "service:supervisor"`, `supervisor` has `init: true` and `CAP_KILL`).
- `docker compose ps` shows `sandbox_runner` (`healthy`), `supervisor` (`Up`), and `ra_one_matrix` (`Up`).

---

## 3. End-to-End Docker Smoke Test (Non-PID-1 Kill, Policy Isolation, Latch & Reset)

```bash
bash scripts/docker_smoke.sh
```

**Expected output:**
- `[1/7] Validating compose configuration...`
- `health ok: 5.2` (or current `/VERSION`)
- `agent pid ok: <N>` (`N > 1`, proving agent is NOT PID 1)
- `policy perms ok` (`/etc/raone/supervisor/promotion_policy.json` is `0600` owned by UID `10002` and unreadable by UID `10001`)
- `supervisor ipc ok`
- `kill latch enforced: kill_sentinel:/var/lib/raone/supervisor/KILL`
- `reset cleared kill latch ok`
- `DOCKER SMOKE PASSED`

---

## 4. Python Kill Boundary & Tier-B Promotion Security Suites

```bash
python3 -m unittest \
  ra_one_core/tests/test_v51_promotion_security.py \
  ra_one_core/tests/test_v52_kill_boundary.py \
  ra_one_core/tests/test_v50_stabilize.py \
  ra_one_core/tests/test_stage2_supervisor.py \
  ra_one_core/tests/test_phase5_reliability.py -v
```

**Expected output:**
- Every test runs and passes with `OK` (no failures, no unexpected errors).

---

## 5. Quality Gates & Optional Host Scanners

```bash
python3 scripts/run_gates.py
```

If you have `ruff`, `bandit`, `pytest`, and `pip-audit` installed in your virtualenv, `scripts/run_gates.py` runs them automatically and reports `OVERALL: GREEN` only if every required gate passes with zero failures.
