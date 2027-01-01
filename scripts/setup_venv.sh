#!/usr/bin/env bash
# Create or update the Quarantix Python 3.13 virtual environment (.venv).
# Compatible with bash and zsh invocations.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
VENV_DIR="${REPO_ROOT}/.venv"

if command -v python3.13 >/dev/null 2>&1; then
    PYTHON_BIN="$(command -v python3.13)"
elif command -v python3.12 >/dev/null 2>&1; then
    PYTHON_BIN="$(command -v python3.12)"
else
    echo "ERROR: Python 3.12 or 3.13 is required for .venv" >&2
    exit 1
fi

if [ ! -d "$VENV_DIR" ]; then
    "$PYTHON_BIN" -m venv "$VENV_DIR"
fi

"$VENV_DIR/bin/python" -m pip install --upgrade pip
"$VENV_DIR/bin/pip" install -r "$REPO_ROOT/requirements-dev.txt"

echo "Quarantix .venv ready at $VENV_DIR ($("$VENV_DIR/bin/python" --version))"
