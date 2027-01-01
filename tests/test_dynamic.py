"""Unit tests for Phase 4 DNS sinkhole, HTTP catch-all, scapy PCAP parser, and dynamic runner."""

from __future__ import annotations

import io
import socket
import struct
import urllib.request
import zipfile
from pathlib import Path
from unittest.mock import patch

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP
from scapy.packet import Raw
from scapy.utils import wrpcap

from analysis.dynamic.emulator import EmulatorError
from analysis.dynamic.runner import run_dynamic_stage
from analysis.network.dns_sinkhole import DNSSinkhole
from analysis.network.http_catchall import HTTPCatchAll
from analysis.network.pcap_parser import parse_pcap
from core.cases import attach_apk_to_case, create_case
from core.config import Settings
from core.db import build_engine, build_session_factory, init_db


def _minimal_apk() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"manifest")
    return buf.getvalue()


def _dns_query_packet(domain: str) -> bytes:
    header = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    labels = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.split(".")) + b"\x00"
    return header + labels + struct.pack("!HH", 1, 1)


def test_dns_sinkhole_and_http_catchall_log_requests(tmp_path: Path) -> None:
    dns_log = tmp_path / "dns.jsonl"
    http_log = tmp_path / "http.jsonl"

    with DNSSinkhole(dns_log, port=0) as sinkhole:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(2.0)
        sock.sendto(_dns_query_packet("c2.example.test"), ("127.0.0.1", sinkhole.bound_port))
        resp, _ = sock.recvfrom(1024)
        sock.close()
        assert len(resp) > 12
        assert len(sinkhole.queries) == 1
        assert sinkhole.queries[0]["qname"] == "c2.example.test"

    assert dns_log.is_file()

    with HTTPCatchAll(http_log, port=0) as catchall:
        req = urllib.request.Request(
            f"http://127.0.0.1:{catchall.bound_port}/beacon?id=1",
            data=b"hello-c2",
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=2.0) as r:
            assert r.status == 200
            assert r.read() == b"{}"

        assert len(catchall.requests) == 1
        assert catchall.requests[0]["method"] == "POST"
        assert catchall.requests[0]["path"] == "/beacon?id=1"

    assert http_log.is_file()


def test_scapy_pcap_parser_extracts_dns_http_and_suspicious_ports(tmp_path: Path) -> None:
    pcap_path = tmp_path / "sample.pcap"
    pkts = [
        IP(src="10.0.2.15", dst="10.0.2.2")
        / UDP(sport=51000, dport=53)
        / DNS(rd=1, qd=DNSQR(qname="evil-c2.example.org")),
        IP(src="10.0.2.15", dst="198.51.100.10")
        / TCP(sport=51001, dport=4444)
        / Raw(load=b"GET /stage2 HTTP/1.1\r\nHost: evil-c2.example.org\r\n\r\n"),
    ]
    wrpcap(str(pcap_path), pkts)

    result = parse_pcap(pcap_path)
    assert result.total_packets == 2
    assert len(result.pcap_sha256) == 64
    assert result.dns_queries[0]["qname"] == "evil-c2.example.org"
    assert result.http_requests[0]["host"] == "evil-c2.example.org"
    assert result.suspicious_ports == [4444]
    assert len(result.findings) == 3


def test_dynamic_stage_fails_closed_on_isolation_and_snapshot_failure(tmp_path: Path) -> None:
    cfg = Settings(_env_file=None, data_dir=tmp_path)
    engine = build_engine(f"sqlite:///{tmp_path / 'dyn.db'}")
    init_db(engine)
    SessionLocal = build_session_factory(engine)

    fail_iso = tmp_path / "fail_iso.sh"
    fail_iso.write_text("#!/usr/bin/env bash\necho '[FAIL] leaked' >&2\nexit 1\n")
    fail_iso.chmod(0o755)

    pass_iso = tmp_path / "pass_iso.sh"
    pass_iso.write_text("#!/usr/bin/env bash\necho '[PASS] ok'\nexit 0\n")
    pass_iso.chmod(0o755)

    with SessionLocal() as session:
        case = create_case(session, name="Dyn Abort", notes="", actor="analyst")
        attach_apk_to_case(
            session,
            case_id=case.id,
            raw_filename="demo.apk",
            data=_minimal_apk(),
            actor="analyst",
            settings=cfg,
        )

        # 1. Isolation failure aborts immediately
        status, reason, _ = run_dynamic_stage(
            case,
            cfg,
            session,
            use_sudo_isolation=False,
            verifier_path=fail_iso,
        )
        assert status == "failed"
        assert "Isolation check failed" in reason

        # 2. Snapshot restore failure fails closed
        with patch(
            "analysis.dynamic.runner.EmulatorController.assert_ready",
            return_value=None,
        ), patch(
            "analysis.dynamic.runner.EmulatorController.restore_snapshot",
            side_effect=EmulatorError("snapshot clean missing"),
        ):
            status2, reason2, _ = run_dynamic_stage(
                case,
                cfg,
                session,
                use_sudo_isolation=False,
                verifier_path=pass_iso,
            )
        assert status2 == "failed"
        assert "snapshot clean missing" in reason2

    engine.dispose()
