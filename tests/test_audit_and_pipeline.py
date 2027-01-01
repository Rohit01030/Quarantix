"""Tests for hash-chained audit log, case management, and pipeline stage order."""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

from core.audit import append_audit, verify_chain
from core.cases import attach_apk_to_case, create_case
from core.config import Settings
from core.db import build_engine, build_session_factory, init_db
from core.models import AuditEntry, Case
from core.pipeline import STAGE_ORDER, run_pipeline


def _minimal_apk() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"manifest")
    return buf.getvalue()


def test_audit_chain_verifies_and_detects_tampering(tmp_path: Path) -> None:
    engine = build_engine(f"sqlite:///{tmp_path / 'audit.db'}")
    init_db(engine)
    SessionLocal = build_session_factory(engine)

    with SessionLocal() as session:
        append_audit(session, actor="analyst", action="login", payload={"ip": "127.0.0.1"})
        append_audit(
            session, actor="analyst", action="case_created", case_id="c1", payload={"x": 1}
        )
        session.commit()

        result = verify_chain(session)
        assert result.ok is True
        assert result.total_entries == 2

        # Tamper with first entry payload directly in DB
        first = session.get(AuditEntry, 1)
        assert first is not None
        first.payload_json = '{"ip":"tampered"}'
        session.commit()

        tampered = verify_chain(session)
        assert tampered.ok is False
        assert tampered.broken_seq == 1

    engine.dispose()


def test_pipeline_runs_in_exact_order_and_propagates_failure(tmp_path: Path) -> None:
    settings = Settings(data_dir=tmp_path)
    engine = build_engine(f"sqlite:///{tmp_path / 'pipe.db'}")
    init_db(engine)
    SessionLocal = build_session_factory(engine)

    with SessionLocal() as session:
        case = create_case(session, name="Smoke Case", notes="", actor="analyst")
        attach_apk_to_case(
            session,
            case_id=case.id,
            raw_filename="demo.apk",
            data=_minimal_apk(),
            actor="analyst",
            settings=settings,
        )

        def failing_static(_case: Case, _cfg: Settings) -> tuple[str, str, dict]:
            raise RuntimeError("MobSF unreachable")

        results = run_pipeline(
            session,
            case_id=case.id,
            actor="analyst",
            settings=settings,
            runners={"static": failing_static},
        )
        session.commit()

        assert tuple(r.stage_name for r in results) == STAGE_ORDER
        assert results[0].status == "success"
        assert results[1].status == "failed"
        assert "MobSF unreachable" in results[1].reason
        for downstream in results[2:]:
            assert downstream.status == "skipped"
            assert "static" in downstream.reason

        assert verify_chain(session).ok is True

    engine.dispose()
