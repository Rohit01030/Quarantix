"""Case management service functions."""

from __future__ import annotations

import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from core.audit import append_audit
from core.config import Settings
from core.intake import IntakeValidationError, ingest_apk
from core.models import AuditEntry, Case, Finding, StageResult
from core.pipeline import record_stage_result


def create_case(
    session: Session,
    *,
    name: str,
    notes: str,
    actor: str,
) -> Case:
    """Create a new analysis case and record it in the audit log."""
    cleaned_name = name.strip()
    if not cleaned_name:
        raise ValueError("Case name cannot be empty")

    case_id = uuid.uuid4().hex[:16]
    case = Case(
        id=case_id,
        name=cleaned_name[:128],
        notes=notes.strip(),
        status="created",
        created_by=actor,
    )
    session.add(case)
    session.flush()

    append_audit(
        session,
        actor=actor,
        action="case_created",
        case_id=case.id,
        payload={"name": case.name},
    )
    return case


def get_case(session: Session, case_id: str) -> Case | None:
    """Fetch a single case by ID."""
    return session.get(Case, case_id)


def list_cases(session: Session, limit: int = 100) -> list[Case]:
    """List cases ordered newest first."""
    return list(
        session.execute(select(Case).order_by(Case.created_at.desc()).limit(limit)).scalars()
    )


def get_case_stages(session: Session, case_id: str) -> list[StageResult]:
    """Return recorded pipeline stage results for a case."""
    return list(
        session.execute(
            select(StageResult)
            .where(StageResult.case_id == case_id)
            .order_by(StageResult.id.asc())
        ).scalars()
    )


def get_case_findings(session: Session, case_id: str) -> list[Finding]:
    """Return recorded deterministic findings for a case."""
    return list(
        session.execute(
            select(Finding)
            .where(Finding.case_id == case_id)
            .order_by(Finding.finding_id.asc())
        ).scalars()
    )


def list_audit_entries(session: Session, limit: int = 200) -> list[AuditEntry]:
    """Return recent audit log entries newest first."""
    return list(
        session.execute(
            select(AuditEntry).order_by(AuditEntry.seq.desc()).limit(limit)
        ).scalars()
    )


def attach_apk_to_case(
    session: Session,
    *,
    case_id: str,
    raw_filename: str | None,
    data: bytes,
    actor: str,
    settings: Settings,
) -> Case:
    """Validate, hash, and store an APK for an existing case."""
    case = get_case(session, case_id)
    if case is None:
        raise LookupError(f"Case not found: {case_id}")
    if case.apk_sha256 is not None:
        raise IntakeValidationError("Case already has an immutable APK sample attached")

    try:
        artifact = ingest_apk(
            case_id=case.id,
            raw_filename=raw_filename,
            data=data,
            settings=settings,
        )
    except IntakeValidationError as exc:
        record_stage_result(
            session,
            case_id=case.id,
            stage_name="intake",
            status="failed",
            reason=str(exc),
            output={"original_filename": raw_filename or ""},
            actor=actor,
            settings=settings,
        )
        case.status = "failed"
        session.flush()
        raise

    case.original_filename = artifact.original_filename
    case.apk_sha256 = artifact.sha256
    case.apk_sha1 = artifact.sha1
    case.apk_md5 = artifact.md5
    case.apk_size_bytes = artifact.size_bytes
    case.sample_path = str(artifact.sample_path)
    case.status = "ingested"
    session.flush()

    record_stage_result(
        session,
        case_id=case.id,
        stage_name="intake",
        status="success",
        reason="APK validated, hashed, and stored read-only",
        output={
            "sha256": artifact.sha256,
            "sha1": artifact.sha1,
            "md5": artifact.md5,
            "size_bytes": artifact.size_bytes,
            "entry_count": artifact.entry_count,
            "uncompressed_bytes": artifact.uncompressed_bytes,
        },
        actor=actor,
        settings=settings,
    )
    return case
