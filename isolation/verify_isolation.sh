#!/usr/bin/env bash
# Fail-closed pre-flight isolation verifier for Quarantix.
# Must pass (exit 0) before every dynamic analysis run.

set -euo pipefail

NETNS="${SANDBOX_NETNS:-quarantix-ns}"
WEB_PORT="${APP_PORT:-8080}"

fail() {
    echo "[FAIL] $1" >&2
    exit 1
}

pass() {
    echo "[PASS] $1"
}

if [ "$(id -u)" -ne 0 ]; then
    fail "verify_isolation.sh must be run as root (use sudo)"
fi

# 1. Namespace exists
if ! ip netns list | awk '{print $1}' | grep -qx "$NETNS"; then
    fail "Network namespace '$NETNS' does not exist"
fi
pass "Namespace '$NETNS' exists"

# 2. Only loopback interface inside namespace
non_lo_ifaces="$(ip netns exec "$NETNS" ip -o link show | awk -F': ' '{print $2}' | awk -F'@' '{print $1}' | grep -vx 'lo' || true)"
if [ -n "$non_lo_ifaces" ]; then
    fail "Unexpected non-loopback interfaces in '$NETNS': $non_lo_ifaces"
fi
pass "Only loopback interface present in '$NETNS'"

# 3. No default IPv4 or IPv6 route
v4_routes="$(ip netns exec "$NETNS" ip -4 route show default || true)"
v6_routes="$(ip netns exec "$NETNS" ip -6 route show default || true)"
if [ -n "$v4_routes" ] || [ -n "$v6_routes" ]; then
    fail "Default route found inside '$NETNS' (v4='$v4_routes', v6='$v6_routes')"
fi
pass "No default IPv4/IPv6 route in '$NETNS'"

# 4. Forwarding disabled
v4_fwd="$(ip netns exec "$NETNS" sysctl -n net.ipv4.ip_forward)"
v6_fwd="$(ip netns exec "$NETNS" sysctl -n net.ipv6.conf.all.forwarding)"
if [ "$v4_fwd" != "0" ] || [ "$v6_fwd" != "0" ]; then
    fail "IP forwarding enabled inside '$NETNS' (v4=$v4_fwd, v6=$v6_fwd)"
fi
pass "IPv4/IPv6 forwarding disabled inside '$NETNS'"

# 5. Default-DROP firewall policies
v4_rules="$(ip netns exec "$NETNS" iptables -S)"
v6_rules="$(ip netns exec "$NETNS" ip6tables -S)"
for policy in "-P INPUT DROP" "-P FORWARD DROP" "-P OUTPUT DROP"; do
    printf '%s\n' "$v4_rules" | grep -qx -- "$policy" || fail "Missing IPv4 policy: $policy"
    printf '%s\n' "$v6_rules" | grep -qx -- "$policy" || fail "Missing IPv6 policy: $policy"
done
pass "Default-DROP IPv4 and IPv6 firewall policies active"

# 6. Host web UI must bind only to localhost if running
if command -v ss >/dev/null 2>&1; then
    non_local_web="$(ss -H -tln "sport = :$WEB_PORT" 2>/dev/null | awk '{print $4}' | grep -Ev '^(127\.0\.0\.1|\[::1\]):' || true)"
    if [ -n "$non_local_web" ]; then
        fail "Web UI on port $WEB_PORT bound to non-localhost address: $non_local_web"
    fi
fi
pass "Web UI localhost-only check passed"

# 7. Live egress probe (IPv4 & IPv6 TCP/UDP must fail)
ip netns exec "$NETNS" python3 - << 'PYEOF'
import socket
import sys

probes = [
    (socket.AF_INET, socket.SOCK_DGRAM, ("1.1.1.1", 53), "IPv4 UDP/DNS"),
    (socket.AF_INET, socket.SOCK_STREAM, ("1.1.1.1", 443), "IPv4 TCP"),
    (socket.AF_INET6, socket.SOCK_DGRAM, ("2606:4700:4700::1111", 53), "IPv6 UDP/DNS"),
    (socket.AF_INET6, socket.SOCK_STREAM, ("2606:4700:4700::1111", 443), "IPv6 TCP"),
]
for family, sock_type, target, label in probes:
    s = socket.socket(family, sock_type)
    s.settimeout(1.0)
    try:
        s.connect(target)
        if sock_type == socket.SOCK_DGRAM:
            s.send(b"\x00")
    except OSError:
        continue
    finally:
        s.close()
    print(f"[FAIL] {label} egress succeeded unexpectedly to {target}", file=sys.stderr)
    sys.exit(1)
PYEOF
pass "Live IPv4/IPv6 egress probes blocked"
