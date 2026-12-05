# Ra.One 2.0 ("RAVANA") — Operations Runbook

## 1. Environment Intake & Readiness
- Generate local `.env` template (`chmod 0600`):
  ```bash
  python3 raone.py env init
  ```
- Validate env completeness without printing secrets (`exit 0` ready, `exit 2` degraded/optional missing, `exit 3` required config error):
  ```bash
  python3 raone.py env check --json
  ```
- Inspect system health, sandbox isolation, hardware inventory, and recommended compute profile (`lite` / `standard` / `performance` / `offline` / `headless`):
  ```bash
  python3 raone.py doctor --json
  ```

## 2. Running Tasks, Resuming & Stopping
- Execute a task deterministically:
  ```bash
  python3 raone.py run "Verify dataset CSV schema" --budget 0.50 --time 120s --max-iter 5 --json
  ```
- Inspect tracked runs & logs:
  ```bash
  python3 raone.py tasks --json
  python3 raone.py status --run-id <RUN_ID> --json
  python3 raone.py logs --run-id <RUN_ID> --json
  ```
- Resume or gracefully stop an active run (`exit 5`):
  ```bash
  python3 raone.py run --resume <RUN_ID>
  python3 raone.py stop <RUN_ID>
  ```
- Emergency signed kill & last-known-good release rollback:
  ```bash
  python3 raone.py kill --reason "emergency_stop"
  python3 raone.py reset --reason "rollback_bad_release"
  ```

## 3. Skill Packs, File Organization & Multimodal Inspection
- Validate and evaluate all 10 skill packs (`>=3` eval tasks per pack):
  ```bash
  python3 raone.py skills list --json
  python3 raone.py skills eval --json
  ```
- Safely organize a workspace folder (dry-run -> workspace add -> confirm -> undo):
  ```bash
  python3 raone.py organize /path/to/dir --json
  python3 raone.py workspace add /path/to/dir
  python3 raone.py organize /path/to/dir --apply --confirm-organize --json
  python3 raone.py undo --count 1 --json
  ```
- Inspect contained media/data artifacts (`csv`, `json`, `geojson`, `sqlite`, `wav`, `png`, `jpg`, `pdf`):
  ```bash
  python3 raone.py media inspect path/to/file.geojson --json
  ```
- Start local headless operator (one-shot, REPL, or Unix socket):
  ```bash
  python3 raone.py operator --once "doctor" --json
  python3 raone.py operator --socket /tmp/raone_op.sock
  ```

## 4. Audit Verification, Healing & Security Hygiene
- Check exact release version synchronization:
  ```bash
  python3 raone.py --version
  python3 raone.py version --json
  ```
- Verify tamper-evident SHA-256 audit chain + supervisor monotonic anchor (`audit_anchors.json`):
  ```bash
  python3 raone.py audit verify --path data/audit_log.jsonl --supervisor-dir data/supervisor --require-anchor --json
  python3 raone.py audit summary --path data/audit_log.jsonl --json
  ```
- Clear expired/stale provider cooldowns cleanly:
  ```bash
  python3 raone.py heal --json
  ```
- Run defensive workspace audit (use `--confirm-scan` when probing loopback host targets):
  ```bash
  python3 raone.py security-scan --path . --json
  python3 raone.py security-scan --path . --target-host http://127.0.0.1:3000 --confirm-scan --json
  ```
- Run full repository verification gates (outputs structured `gate_results.json`):
  ```bash
  python3 scripts/run_gates.py
  bash scripts/docker_smoke.sh   # on Docker-enabled host
  ```
