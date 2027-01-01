"""Dynamic analysis stage orchestrator (fail-closed isolation + snapshot rollback)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from androguard.core.apk import APK
from loguru import logger as _loguru_logger
from sqlalchemy import delete
from sqlalchemy.orm import Session

from analysis.dynamic.adb_runner import run_adb_sample
from analysis.dynamic.emulator import (
    EmulatorController,
    EmulatorError,
    ensure_llm_unloaded,
    get_adb_version,
)
from analysis.dynamic.frida_monitor import run_frida_hooks
from analysis.network.dns_sinkhole import DNSSinkhole
from analysis.network.http_catchall import HTTPCatchAll
from analysis.network.pcap_capture import PcapCapture
from analysis.network.pcap_parser import parse_pcap
from core.config import Settings
from core.isolation import IsolationError, require_isolation
from core.models import Case, Finding

_loguru_logger.disable("androguard")


def _extract_package_name(sample_path: Path) -> str:
    try:
        return APK(str(sample_path)).get_package() or ""
    except Exception:  # noqa: BLE001
        return ""


def _persist_finding(
    session: Session,
    *,
    case_id: str,
    finding_id: str,
    source_tool: str,
    severity: str,
    category: str,
    title: str,
    evidence: dict[str, Any],
    untrusted_text: str = "",
) -> None:
    session.add(
        Finding(
            case_id=case_id,
            finding_id=finding_id,
            stage_name="dynamic",
            source_tool=source_tool,
            severity=severity,
            category=category,
            title=title[:255],
            evidence_json=json.dumps(evidence, sort_keys=True, ensure_ascii=True, default=str),
            untrusted_text=untrusted_text,
        )
    )


def run_dynamic_stage(
    case: Case,
    settings: Settings,
    session: Session,
    *,
    snapshot_name: str = "clean",
    emulator_serial: str = "emulator-5554",
    use_sudo_isolation: bool = True,
    verifier_path: Path | None = None,
) -> tuple[str, str, dict[str, Any]]:
    """Run isolated dynamic analysis with mandatory pre/post snapshot restore."""
    if not case.sample_path:
        return ("failed", "Case has no ingested sample_path", {})
    sample_path = Path(case.sample_path)
    if not sample_path.is_file():
        return ("failed", f"Sample file missing on disk: {sample_path}", {})

    # 1. Fail-closed isolation verification
    try:
        iso_report = require_isolation(
            session,
            case_id=case.id,
            actor="pipeline",
            settings=settings,
            verifier_path=verifier_path,
            use_sudo=use_sudo_isolation,
        )
    except IsolationError as exc:
        return ("failed", f"Isolation check failed (aborted): {exc}", {"isolated": False})

    # 2. Ensure Ollama LLM is unloaded before starting/using emulator (4 GB VRAM budget)
    ensure_llm_unloaded(settings.llm_base_url)

    # 3. Verify emulator and restore clean snapshot BEFORE running sample
    emu = EmulatorController(serial=emulator_serial, netns=settings.sandbox_netns)
    try:
        emu.assert_ready()
        emu.restore_snapshot(snapshot_name)
    except EmulatorError as exc:
        return ("failed", f"Emulator pre-flight failed: {exc}", {"isolated": True})

    dyn_dir = settings.cases_dir / case.id / "dynamic"
    dyn_dir.mkdir(parents=True, exist_ok=True)
    dns_log = dyn_dir / "dns_sinkhole.jsonl"
    http_log = dyn_dir / "http_catchall.jsonl"
    pcap_path = dyn_dir / "capture.pcap"

    package_name = _extract_package_name(sample_path)
    sinkhole = DNSSinkhole(dns_log, port=0)
    http_catch = HTTPCatchAll(http_log, port=0)
    pcap_cap = PcapCapture(pcap_path, netns=settings.sandbox_netns, use_netns=use_sudo_isolation)

    adb_res = None
    frida_res = None
    pcap_sha256 = ""
    restore_error = ""

    sinkhole.start()
    http_catch.start()
    try:
        try:
            pcap_cap.start()
        except FileNotFoundError:
            pcap_cap = None  # type: ignore[assignment]

        adb_res = run_adb_sample(
            serial=emulator_serial,
            sample_path=sample_path,
            package_name=package_name,
            timeout_seconds=min(settings.sandbox_timeout_seconds, 120),
        )
        frida_res = run_frida_hooks(
            device_serial=emulator_serial,
            package_name=package_name,
            duration_seconds=10,
        )
    finally:
        if pcap_cap is not None:
            pcap_sha256 = pcap_cap.stop()
        http_catch.stop()
        sinkhole.stop()
        try:
            emu.restore_snapshot(snapshot_name)
        except EmulatorError as exc:
            restore_error = str(exc)

    if restore_error:
        return (
            "failed",
            f"Post-run clean snapshot restore failed: {restore_error}",
            {"isolated": True, "snapshot_restored": False},
        )

    # Clear prior dynamic findings for idempotent re-runs
    session.execute(
        delete(Finding).where(Finding.case_id == case.id, Finding.stage_name == "dynamic")
    )

    dy_idx = 1
    nw_idx = 1

    if frida_res is not None and frida_res.events:
        for ev in frida_res.events[:50]:
            _persist_finding(
                session,
                case_id=case.id,
                finding_id=f"DY-{dy_idx:04d}",
                source_tool="frida",
                severity="medium",
                category=f"frida:{ev.get('category', 'api')}",
                title=f"Frida API hook: {ev.get('category', 'api')}",
                evidence=ev,
                untrusted_text=str(ev.get("detail", "")),
            )
            dy_idx += 1

    if sinkhole.queries:
        domains = sorted({q["qname"] for q in sinkhole.queries if q.get("qname")})
        _persist_finding(
            session,
            case_id=case.id,
            finding_id=f"NW-{nw_idx:04d}",
            source_tool="dns_sinkhole",
            severity="info",
            category="network:dns_sinkhole",
            title=f"DNS sinkhole logged {len(sinkhole.queries)} query(s)",
            evidence={"count": len(sinkhole.queries), "domains": domains[:25]},
            untrusted_text=", ".join(domains[:25]),
        )
        nw_idx += 1

    if http_catch.requests:
        _persist_finding(
            session,
            case_id=case.id,
            finding_id=f"NW-{nw_idx:04d}",
            source_tool="http_catchall",
            severity="low",
            category="network:http_catchall",
            title=f"HTTP catch-all logged {len(http_catch.requests)} request(s)",
            evidence={"count": len(http_catch.requests)},
        )
        nw_idx += 1

    pcap_summary: dict[str, Any] = {}
    if pcap_path.is_file() and pcap_path.stat().st_size > 24:
        parsed = parse_pcap(pcap_path)
        pcap_summary = {
            "scapy_version": parsed.scapy_version,
            "pcap_sha256": parsed.pcap_sha256,
            "total_packets": parsed.total_packets,
            "flow_count": len(parsed.flows),
            "dns_count": len(parsed.dns_queries),
            "http_count": len(parsed.http_requests),
            "suspicious_ports": parsed.suspicious_ports,
        }
        (dyn_dir / "pcap_parsed.json").write_text(
            json.dumps(
                {
                    "flows": parsed.flows,
                    "dns_queries": parsed.dns_queries,
                    "http_requests": parsed.http_requests,
                },
                indent=2,
                ensure_ascii=True,
            ),
            encoding="utf-8",
        )
        for nf in parsed.findings:
            _persist_finding(
                session,
                case_id=case.id,
                finding_id=f"NW-{nw_idx:04d}",
                source_tool=nf.source_tool,
                severity=nf.severity,
                category=nf.category,
                title=nf.title,
                evidence=nf.evidence,
                untrusted_text=nf.untrusted_text,
            )
            nw_idx += 1

    session.flush()

    output: dict[str, Any] = {
        "isolated": iso_report.ok,
        "snapshot_restored": True,
        "snapshot_name": snapshot_name,
        "package_name": package_name,
        "pcap_sha256": pcap_sha256,
        "pcap_summary": pcap_summary,
        "adb": {
            "ok": adb_res.ok if adb_res else False,
            "reason": adb_res.reason if adb_res else "not run",
            "version": get_adb_version(),
        },
        "frida": {
            "status": frida_res.status if frida_res else "skipped",
            "reason": frida_res.reason if frida_res else "not run",
            "version": frida_res.version if frida_res else "unknown",
        },
    }

    if adb_res is not None and not adb_res.ok:
        return ("failed", adb_res.reason, output)
    return ("success", "Dynamic analysis completed and snapshot restored", output)
