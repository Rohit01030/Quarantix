"""Tests for configuration validation, structured logging, and SQLite WAL + Alembic."""

from __future__ import annotations

import json
import logging
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from pydantic import ValidationError
from sqlalchemy import inspect, text

from core.config import Settings
from core.db import build_engine
from core.logging import JsonFormatter


def test_settings_rejects_non_localhost_bind() -> None:
    with pytest.raises(ValidationError):
        Settings(app_host="0.0.0.0")


def test_settings_rejects_default_secrets() -> None:
    cfg = Settings(_env_file=None)
    with pytest.raises(ValueError, match="SECRET_KEY"):
        cfg.assert_runtime_secrets()

    cfg_weak_pw = Settings(
        _env_file=None, secret_key="x" * 40, admin_password="changeme-12345"
    )
    with pytest.raises(ValueError, match="ADMIN_PASSWORD"):
        cfg_weak_pw.assert_runtime_secrets()

    cfg_ok = Settings(
        _env_file=None, secret_key="x" * 40, admin_password="strong-analyst-password"
    )
    cfg_ok.assert_runtime_secrets()


def test_json_formatter_emits_valid_utc_json() -> None:
    formatter = JsonFormatter()
    record = logging.LogRecord(
        name="quarantix.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=10,
        msg="case_created",
        args=(),
        exc_info=None,
    )
    record.case_id = "case-123"
    parsed = json.loads(formatter.format(record))
    assert parsed["level"] == "INFO"
    assert parsed["message"] == "case_created"
    assert parsed["case_id"] == "case-123"
    assert parsed["timestamp"].endswith("+00:00")


def test_sqlite_wal_and_alembic_migrations(tmp_path: Path) -> None:
    db_file = tmp_path / "test_quarantix.db"
    db_url = f"sqlite:///{db_file}"

    alembic_cfg = Config("alembic.ini")
    alembic_cfg.set_main_option("sqlalchemy.url", db_url)
    command.upgrade(alembic_cfg, "head")

    engine = build_engine(db_url)
    with engine.connect() as conn:
        mode = conn.execute(text("PRAGMA journal_mode;")).scalar_one()
        fk = conn.execute(text("PRAGMA foreign_keys;")).scalar_one()
    assert str(mode).lower() == "wal"
    assert fk == 1

    tables = set(inspect(engine).get_table_names())
    assert {"users", "cases", "stage_results", "findings", "audit_log"}.issubset(tables)
    engine.dispose()
