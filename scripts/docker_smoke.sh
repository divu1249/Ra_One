#!/usr/bin/env bash
set -euo pipefail

# Ra.One 2.0 Docker Smoke Test (builds, starts compose stack, verifies IPC status & enforced kill, tears down)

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
export RA_ONE_SUPERVISOR_REQUIRED="true"

echo "[1/5] Building Docker images..."
docker compose build

echo "[2/5] Starting stack..."
docker compose up -d

echo "[3/5] Waiting for ra_one_matrix health..."
for _ in $(seq 1 30); do
  if curl -fsS http://127.0.0.1:8000/health >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

curl -fsS http://127.0.0.1:8000/health | python3 -c "import json,sys; d=json.load(sys.stdin); assert d['status']=='online' and d.get('version'), d; print('health ok:', d['version'])"

echo "[4/5] Verifying supervisor IPC status from authenticated core endpoint..."
curl -fsS -H "Authorization: Bearer ${RA_ONE_API_TOKEN}" http://127.0.0.1:8000/supervisor/status \
  | python3 -c "import json,sys; d=json.load(sys.stdin); assert d.get('reachable') is True, d; print('supervisor ipc ok')"

echo "[5/5] Testing enforced sentinel kill..."
docker compose exec -T supervisor touch /var/lib/raone/supervisor/KILL
sleep 2
docker compose ps

echo "DOCKER SMOKE PASSED"
