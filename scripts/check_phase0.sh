#!/usr/bin/env bash
# Phase 0 environment verifier for Quarantix (Kali Linux bare metal).
# Compatible with execution from both bash and zsh (e.g. bash scripts/check_phase0.sh).
# Read-only: makes no system changes and requires no sudo.

set -u

PASS=0
WARN=0
FAIL=0

pass() {
    printf '[PASS] %s\n' "$1"
    PASS=$((PASS + 1))
}

warn() {
    printf '[WARN] %s\n' "$1"
    WARN=$((WARN + 1))
}

fail() {
    printf '[FAIL] %s\n' "$1"
    FAIL=$((FAIL + 1))
}

check_cmd() {
    local cmd="$1"
    local label="${2:-$1}"
    local required="${3:-yes}"
    local found
    if found="$(command -v "$cmd" 2>/dev/null)"; then
        pass "$label found ($found)"
    elif [ "$required" = "yes" ]; then
        fail "$label missing"
    else
        warn "$label missing (optional until later phase)"
    fi
}

printf '=== Quarantix Phase 0 Prerequisite Check ===\n\n'

# 1. OS & Kernel
if [ -r /etc/os-release ]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    if [ "${ID:-}" = "kali" ]; then
        pass "OS is ${PRETTY_NAME:-Kali Linux} (kernel $(uname -r))"
    else
        warn "OS is ${PRETTY_NAME:-unknown}; Quarantix targets bare-metal Kali Linux"
    fi
else
    warn "/etc/os-release not readable"
fi

# 2. Python 3.12+
if command -v python3 >/dev/null 2>&1; then
    py_ver="$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}")' 2>/dev/null || echo 'unknown')"
    py_ok="$(python3 -c 'import sys; print("1" if sys.version_info >= (3, 12) else "0")' 2>/dev/null || echo '0')"
    if [ "$py_ok" = "1" ]; then
        pass "python3 $py_ver (>= 3.12)"
    else
        fail "python3 $py_ver (< 3.12 required)"
    fi
    if python3 -m venv --help >/dev/null 2>&1; then
        pass "python3 venv module available"
    else
        fail "python3-venv missing"
    fi
else
    fail "python3 missing"
fi

# 3. Hardware virtualization & KVM
if grep -qE '\b(vmx|svm)\b' /proc/cpuinfo 2>/dev/null; then
    pass "CPU virtualization flag (vmx/svm) enabled"
else
    fail "CPU virtualization flag (vmx/svm) not found in /proc/cpuinfo"
fi

if [ -e /dev/kvm ]; then
    if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then
        pass "/dev/kvm present and read/write accessible"
    else
        warn "/dev/kvm exists but is not read/write for current user (check kvm group)"
    fi
else
    fail "/dev/kvm missing"
fi

if id -nG 2>/dev/null | grep -qw kvm; then
    pass "Current user is in kvm group"
else
    warn "Current user is not in kvm group (run: sudo usermod -aG kvm \$USER, then re-login)"
fi

if command -v kvm-ok >/dev/null 2>&1; then
    pass "kvm-ok installed (run 'sudo kvm-ok' manually to confirm acceleration)"
else
    fail "kvm-ok missing (package: cpu-checker)"
fi

# 4. Required CLI tools
check_cmd git git yes
check_cmd curl curl yes
check_cmd adb adb yes
check_cmd apktool apktool yes
check_cmd yara yara yes
check_cmd iptables iptables yes
check_cmd ip iproute2 yes
check_cmd tcpdump tcpdump yes
check_cmd gcc build-essential yes
check_cmd java java yes

# 5. GPU / NVIDIA driver
if command -v nvidia-smi >/dev/null 2>&1; then
    if gpu_raw="$(nvidia-smi --query-gpu=name,memory.total --format=csv,noheader 2>&1)"; then
        gpu_info="$(printf '%s\n' "$gpu_raw" | head -n 1)"
        pass "nvidia-smi working: $gpu_info"
    else
        warn "nvidia-smi installed but driver not loaded yet (reboot needed; check Secure Boot/MOK if it persists)"
    fi
else
    fail "nvidia-smi missing (package: linux-headers-amd64 nvidia-driver)"
fi

# 6. Android SDK & AVD 'quarantix'
sdk_dir="${ANDROID_HOME:-$HOME/Android/Sdk}"
emulator_bin=""
if command -v emulator >/dev/null 2>&1; then
    emulator_bin="$(command -v emulator)"
elif [ -x "$sdk_dir/emulator/emulator" ]; then
    emulator_bin="$sdk_dir/emulator/emulator"
fi

if [ -n "$emulator_bin" ]; then
    pass "Android emulator found ($emulator_bin)"
    if avd_list="$("$emulator_bin" -list-avds 2>/dev/null)" && printf '%s\n' "$avd_list" | grep -qx 'quarantix'; then
        pass "AVD 'quarantix' exists"
    else
        fail "AVD 'quarantix' not found (create API 30 without Google Play)"
    fi
else
    fail "Android emulator missing (ANDROID_HOME=${ANDROID_HOME:-unset})"
fi

# 7. MobSF (must live outside this repo in ~/mobsf)
mobsf_dir="${MOBSF_DIR:-$HOME/mobsf}"
if [ -d "$mobsf_dir" ] && [ -x "$mobsf_dir/run.sh" ]; then
    if [ -x "$mobsf_dir/venv/bin/python" ] || [ -x "$mobsf_dir/.venv/bin/python" ]; then
        pass "MobSF found and virtualenv ready at $mobsf_dir"
    else
        fail "MobSF cloned at $mobsf_dir, but ./setup.sh has not finished (no venv found)"
    fi
else
    fail "MobSF not found at $mobsf_dir"
fi

# 8. Local AI (deferred until Phase 6)
check_cmd ollama "ollama (Phase 6)" no

# 9. Disk space on current repo filesystem
avail_gb="$(df -BG --output=avail . 2>/dev/null | tail -n 1 | tr -dc '0-9')"
if [ -n "$avail_gb" ]; then
    if [ "$avail_gb" -ge 200 ]; then
        pass "Free disk space: ${avail_gb} GiB (>= 200 GiB recommended)"
    elif [ "$avail_gb" -ge 50 ]; then
        warn "Free disk space: ${avail_gb} GiB (below 200 GiB recommendation; keep AVD images minimal)"
    else
        fail "Free disk space: ${avail_gb} GiB (critically low)"
    fi
fi

# 10. Memory
mem_kb="$(awk '/^MemTotal:/ {print $2}' /proc/meminfo 2>/dev/null || echo 0)"
mem_gb=$((mem_kb / 1024 / 1024))
if [ "$mem_gb" -ge 14 ]; then
    pass "RAM: ~${mem_gb} GiB (meets 16 GB class target)"
else
    warn "RAM: ~${mem_gb} GiB (below 16 GB recommended)"
fi

printf '\nSummary: %d passed, %d warnings, %d failed\n' "$PASS" "$WARN" "$FAIL"
if [ "$FAIL" -gt 0 ]; then
    exit 1
fi
exit 0
