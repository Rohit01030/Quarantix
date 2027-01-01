#!/usr/bin/env bash
# Tear down the Quarantix network namespace cleanly.
# Must be run as root (sudo).

set -euo pipefail

NETNS="${SANDBOX_NETNS:-quarantix-ns}"

if [ "$(id -u)" -ne 0 ]; then
    echo "ERROR: teardown_netns.sh must be run as root (use sudo)." >&2
    exit 1
fi

if ip netns list | awk '{print $1}' | grep -qx "$NETNS"; then
    ip netns del "$NETNS"
    echo "Removed network namespace '$NETNS'."
else
    echo "Network namespace '$NETNS' does not exist (nothing to remove)."
fi
