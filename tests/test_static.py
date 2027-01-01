"""Tests for Phase 3 static analysis engines, YARA rules, and MobSF REST client."""

from __future__ import annotations

import io
import json
import sqlite3
import zipfile
from pathlib import Path

import httpx
from sqlalchemy import select

from analysis.static.hash_reputation import run_hash_reputation
from analysis.static.mobsf_client import MobSFError, run_mobsf_static
from analysis.static.runner import run_static_stage
from analysis.static.yara_scan import load_yara_ruleset, run_yara_scan
from core.cases import attach_apk_to_case, create_case
from core.config import Settings
from core.db import build_engine, build_session_factory, init_db
from core.models import Finding


def _minimal_apk(extra_files: dict[str, bytes] | None = None) -> bytes:
    buf = io.BytesIO()
    files = {
        "AndroidManifest.xml": b"manifest-placeholder",
        "classes.dex": b"dex\n035\x00" + b"\x00" * 32,
    }
    if extra_files:
        files.update(extra_files)
    with zipfile.ZipFile(buf, "w") as zf:
        for name, content in files.items():
            zf.writestr(name, content)
    return buf.getvalue()


def test_mobsf_client_rejects_non_local_and_handles_mock_api(tmp_path: Path) -> None:
    apk = tmp_path / "sample.apk"
    apk.write_bytes(_minimal_apk())

    # 1. Non-local URL rejected
    bad_cfg = Settings(_env_file=None, mobsf_url="http://evil.example:8000", mobsf_api_key="abc123")
    res_bad = run_mobsf_static(apk, bad_cfg)
    assert res_bad.status == "failed"
    assert isinstance(MobSFError("x"), RuntimeError)

    # 2. Unconfigured API key skipped honestly
    unconf = Settings(_env_file=None, mobsf_api_key="changeme")
    assert run_mobsf_static(apk, unconf).status == "skipped"

    # 3. Mocked MobSF REST API success
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/upload":
            return httpx.Response(200, json={"hash": "deadbeef", "file_name": "sample.apk"})
        if request.url.path == "/api/v1/scan":
            return httpx.Response(
                200,
                json={
                    "version": "4.7.2",
                    "package_name": "org.example.demo",
                    "app_name": "Demo",
                    "version_name": "1.0",
                    "target_sdk": "30",
                    "appsec": {
                        "high": [
                            {
                                "title": "Debuggable APK",
                                "section": "manifest",
                                "description": "android:debuggable=true",
                            }
                        ],
                        "warning": [],
                    },
                    "trackers": {"detected_trackers": 1},
                },
            )
        return httpx.Response(404, json={"error": "not found"})

    ok_cfg = Settings(_env_file=None, mobsf_url="http://127.0.0.1:8000", mobsf_api_key="real-key")
    res_ok = run_mobsf_static(apk, ok_cfg, transport=httpx.MockTransport(handler))
    assert res_ok.status == "success"
    assert res_ok.version == "4.7.2"
    assert len(res_ok.findings) == 2

    # 4. HTTP 500 fails honestly
    err_transport = httpx.MockTransport(lambda _req: httpx.Response(500, text="server error"))
    res_err = run_mobsf_static(apk, ok_cfg, transport=err_transport)
    assert res_err.status == "failed"


def test_yara_ruleset_compiles_and_matches_indicators(tmp_path: Path) -> None:
    _rules, digest, names = load_yara_ruleset()
    assert len(digest) == 64
    assert "android_malware.yar" in names

    clean_file = tmp_path / "clean.apk"
    clean_file.write_bytes(_minimal_apk())
    res_clean = run_yara_scan(clean_file)
    assert res_clean.status == "success"
    assert res_clean.findings == []

    suspicious_file = tmp_path / "suspicious.apk"
    suspicious_file.write_bytes(
        _minimal_apk(
            {
                "classes.dex": b"Ldalvik/system/DexClassLoader; SmsManager sendTextMessage",
            }
        )
    )
    res_hit = run_yara_scan(suspicious_file)
    assert res_hit.status == "success"
    matched_titles = {f.title for f in res_hit.findings}
    assert "YARA match: Android_Dynamic_Dex_Loader" in matched_titles
    assert "YARA match: Android_SMS_Interception" in matched_titles


def test_hash_reputation_offline_db(tmp_path: Path) -> None:
    db_path = tmp_path / "hash_reputation.db"
    assert run_hash_reputation("a" * 64, db_path).status == "skipped"

    conn = sqlite3.connect(db_path)
    conn.execute(
        "CREATE TABLE hash_reputation "
        "(sha256 TEXT PRIMARY KEY, verdict TEXT, family TEXT, source TEXT)"
    )
    conn.execute(
        "INSERT INTO hash_reputation VALUES (?, ?, ?, ?)",
        ("a" * 64, "malicious", "TestTrojan", "local-lab"),
    )
    conn.commit()
    conn.close()

    hit = run_hash_reputation("a" * 64, db_path)
    assert hit.status == "success"
    assert len(hit.findings) == 1
    assert hit.findings[0].severity == "critical"

    miss = run_hash_reputation("b" * 64, db_path)
    assert miss.status == "success"
    assert miss.findings == []


def test_static_runner_persists_findings_and_versions(tmp_path: Path) -> None:
    cfg = Settings(_env_file=None, data_dir=tmp_path, mobsf_api_key="changeme")
    engine = build_engine(f"sqlite:///{tmp_path / 'static.db'}")
    init_db(engine)
    SessionLocal = build_session_factory(engine)

    apk_bytes = _minimal_apk(
        {
            "classes.dex": b"Ldalvik/system/DexClassLoader; SmsManager sendTextMessage",
        }
    )

    with SessionLocal() as session:
        case = create_case(session, name="Static Test", notes="", actor="analyst")
        attach_apk_to_case(
            session,
            case_id=case.id,
            raw_filename="demo.apk",
            data=apk_bytes,
            actor="analyst",
            settings=cfg,
        )
        status, _reason, output = run_static_stage(case, cfg, session)
        session.commit()

        assert status == "success"
        assert "tool_versions" in output
        assert "yara_ruleset_sha256" in output["tool_versions"]
        assert output["engines"]["mobsf"]["status"] == "skipped"
        assert output["engines"]["yara"]["status"] == "success"

        rows = list(
            session.execute(select(Finding).where(Finding.case_id == case.id)).scalars()
        )
        assert len(rows) >= 2
        assert all(r.finding_id.startswith("ST-") for r in rows)
        assert json.loads(rows[0].evidence_json) is not None

    engine.dispose()
