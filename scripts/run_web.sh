#!/usr/bin/env bash
# Start Quarantix web UI strictly on localhost (127.0.0.1).
# Compatible with bash and zsh invocations.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"

if [ ! -f .env ]; then
    echo "ERROR: .env missing. Copy .env.example to .env and set SECRET_KEY and ADMIN_PASSWORD." >&2
    exit 1
fi

if [ ! -x .venv/bin/uvicorn ]; then
    echo "ERROR: .venv not initialized. Run ./scripts/setup_venv.sh first." >&2
    exit 1
fi

set -a
# shellcheck disable=SC1091
. ./.env
set +a

export APP_HOST="127.0.0.1"
PORT="${APP_PORT:-8080}"

.venv/bin/alembic upgrade head
exec .venv/bin/uvicorn app.main:create_app --factory --host 127.0.0.1 --port "$PORT"
