"""Deterministic pipeline orchestrator enforcing stage order and honest statuses."""

from __future__ import annotations

import json
import logging
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from core.audit import append_audit
from core.config import Settings
from core.models import Case, StageResult

logger = logging.getLogger(__name__)

STAGE_ORDER: tuple[str, ...] = ("intake", "static", "dynamic", "ml", "ai", "report")
VALID_STAGE_STATUSES = frozenset({"success", "failed", "skipped"})

StageCallable = Callable[[Case, Settings], tuple[str, str, dict[str, Any]]]


def _default_unimplemented_stage(
    _case: Case, _settings: Settings
) -> tuple[str, str, dict[str, Any]]:
    return ("skipped", "Stage not yet implemented in current roadmap phase", {})


def build_default_runners(session: Session) -> dict[str, StageCallable]:
    """Build default stage runners wired to the current DB session."""
    from analysis.dynamic.runner import run_dynamic_stage
    from analysis.static.runner import run_static_stage

    return {
        "static": lambda case, cfg: run_static_stage(case, cfg, session),
        "dynamic": lambda case, cfg: run_dynamic_stage(case, cfg, session),
    }


def record_stage_result(
    session: Session,
    *,
    case_id: str,
    stage_name: str,
    status: str,
    reason: str,
    output: dict[str, Any] | None = None,
    actor: str = "pipeline",
    settings: Settings | None = None,
) -> StageResult:
    """Persist structured stage outcome to DB, case JSON dir, and audit log."""
    if stage_name not in STAGE_ORDER:
        raise ValueError(f"Invalid stage name: {stage_name!r}")
    if status not in VALID_STAGE_STATUSES:
        raise ValueError(f"Invalid stage status: {status!r}")

    now = datetime.now(UTC)
    output_payload = output if output is not None else {}
    output_json = json.dumps(output_payload, sort_keys=True, ensure_ascii=True, default=str)

    existing = session.execute(
        select(StageResult).where(
            StageResult.case_id == case_id,
            StageResult.stage_name == stage_name,
        )
    ).scalar_one_or_none()

    if existing is None:
        record = StageResult(
            case_id=case_id,
            stage_name=stage_name,
            status=status,
            reason=reason,
            output_json=output_json,
            started_at=now,
            finished_at=now,
        )
        session.add(record)
    else:
        existing.status = status
        existing.reason = reason
        existing.output_json = output_json
        existing.finished_at = now
        record = existing

    session.flush()

    if settings is not None:
        stage_dir = settings.cases_dir / case_id / "stages"
        stage_dir.mkdir(parents=True, exist_ok=True)
        stage_file = stage_dir / f"{stage_name}.json"
        stage_file.write_text(
            json.dumps(
                {
                    "case_id": case_id,
                    "stage": stage_name,
                    "status": status,
                    "reason": reason,
                    "finished_at_utc": now.isoformat(),
                    "output": output_payload,
                },
                indent=2,
                sort_keys=True,
                ensure_ascii=True,
                default=str,
            )
            + "\n",
            encoding="utf-8",
        )

    append_audit(
        session,
        actor=actor,
        action=f"stage_{stage_name}_{status}",
        case_id=case_id,
        payload={"stage": stage_name, "status": status, "reason": reason},
    )
    return record


def run_pipeline(
    session: Session,
    *,
    case_id: str,
    actor: str,
    settings: Settings,
    runners: dict[str, StageCallable] | None = None,
) -> list[StageResult]:
    """Execute pipeline stages in strict order without fabricating results."""
    case = session.get(Case, case_id)
    if case is None:
        raise LookupError(f"Case not found: {case_id}")

    stage_runners = runners if runners is not None else build_default_runners(session)
    results: list[StageResult] = []
    upstream_failed_stage: str | None = None

    for stage_name in STAGE_ORDER:
        existing = session.execute(
            select(StageResult).where(
                StageResult.case_id == case_id,
                StageResult.stage_name == stage_name,
            )
        ).scalar_one_or_none()

        if stage_name == "intake":
            if existing is not None and existing.status == "success":
                results.append(existing)
                continue
            res = record_stage_result(
                session,
                case_id=case_id,
                stage_name="intake",
                status="failed",
                reason="APK sample has not been ingested",
                actor=actor,
                settings=settings,
            )
            results.append(res)
            upstream_failed_stage = "intake"
            continue

        if upstream_failed_stage is not None:
            res = record_stage_result(
                session,
                case_id=case_id,
                stage_name=stage_name,
                status="skipped",
                reason=f"Skipped because upstream stage '{upstream_failed_stage}' failed",
                actor=actor,
                settings=settings,
            )
            results.append(res)
            continue

        runner = stage_runners.get(stage_name, _default_unimplemented_stage)
        try:
            status, reason, output = runner(case, settings)
        except Exception as exc:  # noqa: BLE001
            logger.exception(
                "Pipeline stage failed",
                extra={"case_id": case_id, "stage": stage_name},
            )
            status = "failed"
            reason = str(exc) or exc.__class__.__name__
            output = {}

        res = record_stage_result(
            session,
            case_id=case_id,
            stage_name=stage_name,
            status=status,
            reason=reason,
            output=output,
            actor=actor,
            settings=settings,
        )
        results.append(res)
        if status == "failed":
            upstream_failed_stage = stage_name

    case.status = "failed" if upstream_failed_stage else "completed"
    session.flush()
    return results
