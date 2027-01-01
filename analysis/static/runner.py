"""Static analysis stage aggregator: runs all static engines and persists ST-XXXX findings."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
from sqlalchemy import delete
from sqlalchemy.orm import Session

from analysis.static.androguard_scan import run_androguard_scan
from analysis.static.apktool_scan import run_apktool_scan
from analysis.static.cert_check import run_cert_check
from analysis.static.hash_reputation import run_hash_reputation
from analysis.static.mobsf_client import run_mobsf_static
from analysis.static.types import StaticEngineResult
from analysis.static.yara_scan import DEFAULT_RULES_DIR, run_yara_scan
from core.config import Settings
from core.models import Case, Finding


def run_static_stage(
    case: Case,
    settings: Settings,
    session: Session,
    *,
    mobsf_transport: httpx.BaseTransport | None = None,
    rules_dir: Path = DEFAULT_RULES_DIR,
) -> tuple[str, str, dict[str, Any]]:
    """Run all static engines for a case, persist ST-XXXX findings, and return stage output."""
    if not case.sample_path:
        return ("failed", "Case has no ingested sample_path", {})
    sample_path = Path(case.sample_path)
    if not sample_path.is_file():
        return ("failed", f"Sample file missing on disk: {sample_path}", {})

    scratch_dir = settings.cases_dir / case.id / "scratch"
    reputation_db = settings.data_dir / "hash_reputation.db"

    androguard_res = run_androguard_scan(sample_path)
    apktool_res = run_apktool_scan(sample_path, scratch_dir, settings)
    cert_res = run_cert_check(sample_path)
    hash_res = run_hash_reputation(case.apk_sha256 or "", reputation_db)
    decoded_dir_raw = apktool_res.summary.get("out_dir")
    decoded_dir = Path(decoded_dir_raw) if isinstance(decoded_dir_raw, str) else None
    yara_res = run_yara_scan(sample_path, rules_dir=rules_dir, decoded_dir=decoded_dir)
    mobsf_res = run_mobsf_static(sample_path, settings, transport=mobsf_transport)

    engine_results: list[StaticEngineResult] = [
        mobsf_res,
        androguard_res,
        apktool_res,
        cert_res,
        hash_res,
        yara_res,
    ]

    # Replace prior static findings for idempotent re-runs
    session.execute(
        delete(Finding).where(Finding.case_id == case.id, Finding.stage_name == "static")
    )

    counter = 1
    for res in engine_results:
        for draft in res.findings:
            finding_id = f"ST-{counter:04d}"
            counter += 1
            session.add(
                Finding(
                    case_id=case.id,
                    finding_id=finding_id,
                    stage_name="static",
                    source_tool=draft.source_tool,
                    severity=draft.severity,
                    category=draft.category,
                    title=draft.title[:255],
                    evidence_json=json.dumps(
                        draft.evidence, sort_keys=True, ensure_ascii=True, default=str
                    ),
                    untrusted_text=draft.untrusted_text,
                )
            )

    session.flush()

    succeeded = [r.tool for r in engine_results if r.status == "success"]
    failed = [r.tool for r in engine_results if r.status == "failed"]

    versions = {r.tool: r.version for r in engine_results}
    if "ruleset_sha256" in yara_res.summary:
        versions["yara_ruleset_sha256"] = str(yara_res.summary["ruleset_sha256"])

    output = {
        "total_findings": counter - 1,
        "tool_versions": versions,
        "engines": {
            r.tool: {
                "status": r.status,
                "reason": r.reason,
                "version": r.version,
                "finding_count": len(r.findings),
                "summary": r.summary,
            }
            for r in engine_results
        },
    }

    if not succeeded:
        return ("failed", f"All static engines failed ({', '.join(failed)})", output)

    reason = f"Static analysis completed ({len(succeeded)}/{len(engine_results)} engines succeeded)"
    return ("success", reason, output)
