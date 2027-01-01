#!/usr/bin/env bash
# Launch ADB server, Android emulator, and MobSF inside the isolated quarantix-ns namespace.
# Requires isolation to pass verification first (fail closed).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

NETNS="${SANDBOX_NETNS:-quarantix-ns}"
AVD="${AVD_NAME:-quarantix}"
MOBSF_DIR="${MOBSF_DIR:-$HOME/mobsf}"
ANDROID_SDK="${ANDROID_HOME:-$HOME/Android/Sdk}"
EMULATOR_BIN="$ANDROID_SDK/emulator/emulator"
ADB_BIN="${ADB_BIN:-$(command -v adb || echo "$ANDROID_SDK/platform-tools/adb")}"

# 1. Fail-closed verification
sudo "$REPO_ROOT/isolation/verify_isolation.sh"

if [ ! -x "$EMULATOR_BIN" ]; then
    echo "ERROR: Android emulator not found at $EMULATOR_BIN" >&2
    exit 1
fi

if [ ! -x "$MOBSF_DIR/run.sh" ] || [ ! -x "$MOBSF_DIR/.venv/bin/python" ]; then
    echo "ERROR: MobSF not found or virtualenv missing at $MOBSF_DIR" >&2
    exit 1
fi

echo "Starting ADB server inside '$NETNS'..."
sudo ip netns exec "$NETNS" "$ADB_BIN" start-server

echo "Starting AVD '$AVD' inside '$NETNS' (no-snapshot-save)..."
sudo ip netns exec "$NETNS" su - "$USER" -c \
    "ANDROID_HOME='$ANDROID_SDK' '$EMULATOR_BIN' -avd '$AVD' -no-snapshot-save -no-boot-anim" &
EMU_PID=$!

echo "Starting MobSF inside '$NETNS' on 127.0.0.1:8000..."
sudo ip netns exec "$NETNS" su - "$USER" -c \
    "cd '$MOBSF_DIR' && source .venv/bin/activate && MOBSF_DISABLE_UPDATE_CHECK=1 ./run.sh 127.0.0.1:8000" &
MOBSF_PID=$!

trap 'kill "$EMU_PID" "$MOBSF_PID" 2>/dev/null || true' EXIT INT TERM
wait
