# NEXT_SESSION.md — Ra.One 2.0 (Version `5.0`) Handoff State

## Current Status: Version `5.0` ("STABILIZE AND PROVE") Completed in Container Scope
Part A (`R1–R9`) and Part C verification gates for Version `5.0` are implemented and recorded in `gate_results.json` and `ENGINEERING_PROGRESS.md`.

## Remaining Actions Requiring Host / Owner Environment
1. **`R1` Upstream Git History Purge & Key Rotation ([HISTORY_CLEANUP.md](./HISTORY_CLEANUP.md)):**
   - Remove historical `.env` blobs from git history (`git filter-repo --path .env --invert-paths --force`), revoke/rotate any previously exposed provider keys, and re-run `python3 scripts/check_secrets.py`.
2. **Host Verification of Container-Blocked Gates:**
   - Install full runtime/dev dependencies (`pip install -r ra_one_core/requirements.txt -r ra_one_core/requirements-dev.txt`) and re-run `python3 scripts/run_gates.py` so `fastapi`, `pytest`, `ruff`, `bandit`, and `pip-audit` execute unskipped.
   - Run `bash scripts/docker_smoke.sh` on a Docker-enabled host to verify multi-UID compose startup (`ra_one_matrix` `10001` / `supervisor` `10002`), IPC health, and cross-container `SIGKILL`.
3. **Next Feature Sprint (`5.1+`):**
   - Ready to begin sequential `5.1` implementation upon user specification of Part B feature milestones.
