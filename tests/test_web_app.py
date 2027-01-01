"""Integration tests for the authenticated localhost web app and API."""

from __future__ import annotations

import hashlib
import io
import re
import zipfile
from pathlib import Path

from fastapi.testclient import TestClient

from app.main import create_app
from core.config import Settings


def _make_apk() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"manifest-bytes")
        zf.writestr("classes.dex", b"dex\n035\x00")
    return buf.getvalue()


def _extract_csrf(html: str) -> str:
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    assert match is not None, "CSRF token hidden input not found"
    return match.group(1)


def _make_client(tmp_path: Path) -> TestClient:
    cfg = Settings(
        data_dir=tmp_path,
        database_url=f"sqlite:///{tmp_path / 'web.db'}",
        secret_key="s" * 48,
        admin_username="analyst",
        admin_password="strong-test-password-99",
    )
    app = create_app(cfg)
    return TestClient(app)


def test_requires_authentication_for_ui_and_api(tmp_path: Path) -> None:
    client = _make_client(tmp_path)

    assert client.get("/api/cases").status_code == 401
    assert client.get("/api/audit/verify").status_code == 401

    ui_resp = client.get("/cases", follow_redirects=False)
    assert ui_resp.status_code == 303
    assert ui_resp.headers["location"] == "/login"


def test_login_case_upload_pipeline_xss_escaping_and_audit(tmp_path: Path) -> None:
    client = _make_client(tmp_path)

    # 1. Fetch login page and CSRF token
    login_page = client.get("/login")
    assert login_page.status_code == 200
    csrf = _extract_csrf(login_page.text)

    # 2. Bad password fails
    bad_login = client.post(
        "/login",
        data={"username": "analyst", "password": "wrong-password", "csrf_token": csrf},
    )
    assert bad_login.status_code == 401

    # 3. Valid login succeeds
    ok_login = client.post(
        "/login",
        data={
            "username": "analyst",
            "password": "strong-test-password-99",
            "csrf_token": csrf,
        },
        follow_redirects=False,
    )
    assert ok_login.status_code == 303
    assert ok_login.headers["location"] == "/cases"

    # 4. CSRF mismatch rejected
    cases_page = client.get("/cases")
    assert cases_page.status_code == 200
    csrf2 = _extract_csrf(cases_page.text)
    bad_csrf = client.post(
        "/cases",
        data={"name": "CaseX", "notes": "", "csrf_token": "tampered"},
    )
    assert bad_csrf.status_code == 403

    # 5. Create case with XSS payload — must be escaped in HTML
    xss_name = '<script>alert("xss")</script>'
    created = client.post(
        "/cases",
        data={"name": xss_name, "notes": "<img src=x onerror=alert(1)>", "csrf_token": csrf2},
        follow_redirects=False,
    )
    assert created.status_code == 303
    case_url = created.headers["location"]
    case_id = case_url.rsplit("/", 1)[-1]

    detail = client.get(case_url)
    assert detail.status_code == 200
    assert "<script>alert" not in detail.text
    assert "&lt;script&gt;alert" in detail.text
    assert "<img src=x" not in detail.text

    # 6. Upload valid APK
    apk_bytes = _make_apk()
    expected_sha256 = hashlib.sha256(apk_bytes).hexdigest()
    csrf3 = _extract_csrf(detail.text)
    up_resp = client.post(
        f"/cases/{case_id}/upload",
        data={"csrf_token": csrf3},
        files={"apk_file": ("harmless.apk", apk_bytes, "application/vnd.android.package-archive")},
        follow_redirects=False,
    )
    assert up_resp.status_code == 303

    # 7. Run pipeline and verify honest stage statuses via API
    detail_after = client.get(case_url)
    assert expected_sha256 in detail_after.text
    csrf4 = _extract_csrf(detail_after.text)
    run_resp = client.post(
        f"/cases/{case_id}/run",
        data={"csrf_token": csrf4},
        follow_redirects=False,
    )
    assert run_resp.status_code == 303

    api_case = client.get(f"/api/cases/{case_id}")
    assert api_case.status_code == 200
    payload = api_case.json()
    assert payload["apk_sha256"] == expected_sha256
    stages = {s["stage_name"]: s["status"] for s in payload["stages"]}
    assert stages["intake"] == "success"
    assert stages["static"] == "success"
    assert stages["dynamic"] == "skipped"
    assert stages["report"] == "skipped"

    # 8. Verify audit chain
    audit_api = client.get("/api/audit/verify")
    assert audit_api.status_code == 200
    assert audit_api.json()["ok"] is True
    assert audit_api.json()["total_entries"] >= 5
