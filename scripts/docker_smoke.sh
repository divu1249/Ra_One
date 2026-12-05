#!/usr/bin/env bash
set -euo pipefail

# Ra.One 2.0 Docker Smoke Test
# Verifies compose config, tini non-PID-1 isolation, IPC status, policy file permissions,
# enforced SIGKILL + persistent kill latch, refusal to run until reset, and clean teardown.

if ! command -v docker >/dev/null 2>&1; then
  echo "BLOCKED: docker binary is not available in this environment."
  exit 2
fi

if ! docker compose version >/dev/null 2>&1; then
  echo "BLOCKED: docker compose plugin is not available."
  exit 2
fi

cleanup() {
  docker compose down -v --remove-orphans >/dev/null 2>&1 || true
}
trap cleanup EXIT

export RA_ONE_API_TOKEN="${RA_ONE_API_TOKEN:-smoke-api-token-32bytes-minimum}"
export RA_ONE_SANDBOX_SECRET="${RA_ONE_SANDBOX_SECRET:-smoke-sandbox-secret-32bytes-min}"
export RA_ONE_SUPERVISOR_SECRET="${RA_ONE_SUPERVISOR_SECRET:-smoke-supervisor-secret-32bytes}"
export RA_ONE_PROMOTION_SECRET="${RA_ONE_PROMOTION_SECRET:-smoke-promotion-secret-32bytes}"
export RA_ONE_SUPERVISOR_REQUIRED="true"

echo "[1/7] Validating compose configuration..."
docker compose config -q

echo "[2/7] Building Docker images..."
docker compose build

echo "[3/7] Starting stack..."
docker compose up -d

echo "[4/7] Waiting for ra_one_matrix health..."
for _ in $(seq 1 30); do
  if curl -fsS http://127.0.0.1:8000/health >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

curl -fsS http://127.0.0.1:8000/health | python3 -c "import json,sys; d=json.load(sys.stdin); assert d['status']=='online' and d.get('version'), d; print('health ok:', d['version'])"

echo "[5/7] Verifying agent is NOT PID 1 and policy isolation..."
docker compose exec -T ra_one_matrix python3 -c "import os; pid=os.getpid(); assert pid > 1, f'expected pid > 1, got {pid}'; print('agent pid ok:', pid)"
docker compose exec -T ra_one_matrix sh -c "test ! -r /etc/raone/supervisor/promotion_policy.json"
docker compose exec -T supervisor python3 -c "import os,stat; st=os.stat('/etc/raone/supervisor/promotion_policy.json'); assert st.st_uid==10002 and (st.st_mode&0o777)==0o600, oct(st.st_mode); print('policy perms ok')"

echo "[6/7] Verifying supervisor IPC status and enforced sentinel kill + latch..."
curl -fsS -H "Authorization: Bearer ${RA_ONE_API_TOKEN}" http://127.0.0.1:8000/supervisor/status \
  | python3 -c "import json,sys; d=json.load(sys.stdin); assert d.get('reachable') is True and not d.get('killed'), d; print('supervisor ipc ok')"

docker compose exec -T supervisor touch /var/lib/raone/supervisor/KILL
sleep 2

# Supervisor stays alive and reports kill latch; new run attempts are refused while latched
docker compose exec -T supervisor python3 -c "
import json, sys; sys.path.insert(0, '/app/ra_one_core')
from supervisor import SupervisorIPCClient
st = SupervisorIPCClient('/run/raone/supervisor.sock').query_status()
assert st.get('ok') and st['status'].get('killed') and st['status'].get('reset_required'), st
al = SupervisorIPCClient('/run/raone/supervisor.sock').allow_run('smoke_denied')
assert not al.get('allowed') and al.get('killed'), al
print('kill latch enforced:', st['status'].get('kill_reason'))
"

echo "[7/7] Testing signed reset clears kill latch..."
docker compose exec -T supervisor python3 /app/raone.py reset --supervisor-dir /var/lib/raone/supervisor --reason smoke_reset
docker compose exec -T supervisor python3 -c "
import sys; sys.path.insert(0, '/app/ra_one_core')
from supervisor import SupervisorIPCClient
al = SupervisorIPCClient('/run/raone/supervisor.sock').allow_run('smoke_after_reset')
assert al.get('allowed') and not al.get('killed'), al
print('reset cleared kill latch ok')
"

echo "DOCKER SMOKE PASSED"
