#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

echo "[1/5] protocol tests"
(cd protocol && python3 -m unittest discover -s tests -p 'test_*.py')
python3 -m compileall -q protocol/ydcloudpc protocol/bridge

echo "[2/5] frontend typecheck and static build"
(cd frontend && npm ci --no-audit --no-fund && npm run typecheck && node --experimental-strip-types tests/poll.mjs && npm run generate)

echo "[3/5] backend build"
(cd backend && cargo test --release --locked && cargo build --release --locked)

echo "[4/5] compose validation"
docker compose config --quiet
python3 -B scripts/test-compose-gateway.py

echo "[5/5] credential scan"
python3 scripts/check_repo_secrets.py

echo "verify: OK"
