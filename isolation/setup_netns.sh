#!/usr/bin/env bash
# Create an isolated, air-gapped Linux network namespace for Quarantix.
# Must be run as root (sudo). Makes no changes to host firewall or routes.

set -euo pipefail

NETNS="${SANDBOX_NETNS:-quarantix-ns}"

if [ "$(id -u)" -ne 0 ]; then
    echo "ERROR: setup_netns.sh must be run as root (use sudo)." >&2
    exit 1
fi

if ! ip netns list | awk '{print $1}' | grep -qx "$NETNS"; then
    ip netns add "$NETNS"
fi

ip netns exec "$NETNS" ip link set lo up
ip netns exec "$NETNS" sysctl -q -w net.ipv4.ip_forward=0
ip netns exec "$NETNS" sysctl -q -w net.ipv6.conf.all.forwarding=0

echo "Network namespace '$NETNS' ready (loopback only, no default route)."
