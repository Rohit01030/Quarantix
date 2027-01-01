"""Unit and privileged network-namespace leak tests for Phase 2 isolation."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from core.audit import verify_chain
from core.config import Settings
from core.db import build_engine, build_session_factory, init_db
from core.isolation import IsolationError, require_isolation, verify_isolation

REPO_ROOT = Path(__file__).resolve().parent.parent
ISOLATION_DIR = REPO_ROOT / "isolation"


def test_verify_isolation_fails_closed_when_script_missing(tmp_path: Path) -> None:
    cfg = Settings(_env_file=None, data_dir=tmp_path)
    report = verify_isolation(
        cfg,
        verifier_path=tmp_path / "does_not_exist.sh",
        use_sudo=False,
    )
    assert report.ok is False
    assert "missing" in report.reason.lower()


def test_require_isolation_aborts_and_audits_on_failure(tmp_path: Path) -> None:
    cfg = Settings(_env_file=None, data_dir=tmp_path)
    engine = build_engine(f"sqlite:///{tmp_path / 'iso.db'}")
    init_db(engine)
    SessionLocal = build_session_factory(engine)

    bad_script = tmp_path / "fail_check.sh"
    bad_script.write_text("#!/usr/bin/env bash\necho '[FAIL] route leaked' >&2\nexit 1\n")
    bad_script.chmod(0o755)

    good_script = tmp_path / "pass_check.sh"
    good_script.write_text("#!/usr/bin/env bash\necho '[PASS] isolated'\nexit 0\n")
    good_script.chmod(0o755)

    with SessionLocal() as session:
        with pytest.raises(IsolationError, match="route leaked"):
            require_isolation(
                session,
                case_id="case-iso-1",
                actor="analyst",
                settings=cfg,
                verifier_path=bad_script,
                use_sudo=False,
            )
        session.commit()

        rep = require_isolation(
            session,
            case_id="case-iso-1",
            actor="analyst",
            settings=cfg,
            verifier_path=good_script,
            use_sudo=False,
        )
        session.commit()
        assert rep.ok is True
        assert verify_chain(session).ok is True

    engine.dispose()


@pytest.mark.skipif(os.geteuid() != 0, reason="Requires root to inspect/test Linux netns")
def test_live_namespace_blocks_dns_tcp_udp_icmp_ipv4_and_ipv6() -> None:
    netns = "quarantix-test-ns"
    env = {
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "SANDBOX_NETNS": netns,
    }
    try:
        subprocess.run([str(ISOLATION_DIR / "setup_netns.sh")], env=env, check=True)
        subprocess.run([str(ISOLATION_DIR / "apply_firewall.sh")], env=env, check=True)
        subprocess.run([str(ISOLATION_DIR / "verify_isolation.sh")], env=env, check=True)

        # Outbound DNS, TCP, UDP (IPv4 & IPv6) must all fail
        probe_code = """
import socket, sys
targets = [
    (socket.AF_INET, socket.SOCK_DGRAM, ("1.1.1.1", 53)),
    (socket.AF_INET, socket.SOCK_STREAM, ("1.1.1.1", 80)),
    (socket.AF_INET, socket.SOCK_DGRAM, ("8.8.8.8", 443)),
    (socket.AF_INET6, socket.SOCK_DGRAM, ("2606:4700:4700::1111", 53)),
    (socket.AF_INET6, socket.SOCK_STREAM, ("2606:4700:4700::1111", 80)),
    (socket.AF_INET6, socket.SOCK_DGRAM, ("2001:4860:4860::8888", 443)),
]
for fam, stype, addr in targets:
    s = socket.socket(fam, stype)
    s.settimeout(1.0)
    try:
        s.connect(addr)
        if stype == socket.SOCK_DGRAM:
            s.send(b"probe")
    except OSError:
        continue
    finally:
        s.close()
    sys.exit(f"Egress unexpectedly succeeded for {addr}")
"""
        subprocess.run(
            ["ip", "netns", "exec", netns, "python3", "-c", probe_code],
            check=True,
        )

        # Outbound ICMP IPv4 and IPv6 must fail
        icmp4 = subprocess.run(
            ["ip", "netns", "exec", netns, "ping", "-4", "-c", "1", "-W", "1", "1.1.1.1"],
            capture_output=True,
            check=False,
        )
        assert icmp4.returncode != 0

        icmp6 = subprocess.run(
            [
                "ip",
                "netns",
                "exec",
                netns,
                "ping",
                "-6",
                "-c",
                "1",
                "-W",
                "1",
                "2606:4700:4700::1111",
            ],
            capture_output=True,
            check=False,
        )
        assert icmp6.returncode != 0

        # Fail-closed test: weakening OUTPUT policy must cause verify_isolation.sh to fail
        subprocess.run(
            ["ip", "netns", "exec", netns, "iptables", "-P", "OUTPUT", "ACCEPT"],
            check=True,
        )
        weak_check = subprocess.run(
            [str(ISOLATION_DIR / "verify_isolation.sh")],
            env=env,
            capture_output=True,
            check=False,
        )
        assert weak_check.returncode != 0
    finally:
        subprocess.run([str(ISOLATION_DIR / "teardown_netns.sh")], env=env, check=False)
