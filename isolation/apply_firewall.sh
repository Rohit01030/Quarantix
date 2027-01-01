#!/usr/bin/env bash
# Apply fail-closed default-DROP IPv4 and IPv6 firewall rules inside quarantix-ns.
# Must be run as root (sudo).

set -euo pipefail

NETNS="${SANDBOX_NETNS:-quarantix-ns}"

if [ "$(id -u)" -ne 0 ]; then
    echo "ERROR: apply_firewall.sh must be run as root (use sudo)." >&2
    exit 1
fi

if ! ip netns list | awk '{print $1}' | grep -qx "$NETNS"; then
    echo "ERROR: Network namespace '$NETNS' does not exist. Run setup_netns.sh first." >&2
    exit 1
fi

ip netns exec "$NETNS" bash -euo pipefail -c '
    for tbl in filter nat mangle; do
        iptables -t "$tbl" -F
        iptables -t "$tbl" -X
        ip6tables -t "$tbl" -F
        ip6tables -t "$tbl" -X
    done

    iptables -P INPUT DROP
    iptables -P FORWARD DROP
    iptables -P OUTPUT DROP
    iptables -A INPUT -i lo -j ACCEPT
    iptables -A OUTPUT -o lo -j ACCEPT

    ip6tables -P INPUT DROP
    ip6tables -P FORWARD DROP
    ip6tables -P OUTPUT DROP
    ip6tables -A INPUT -i lo -j ACCEPT
    ip6tables -A OUTPUT -o lo -j ACCEPT
'

echo "Fail-closed IPv4/IPv6 firewall applied inside '$NETNS'."
