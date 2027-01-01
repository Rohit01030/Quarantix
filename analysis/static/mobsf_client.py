"""MobSF REST API client (no MobSF source modifications)."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx

from analysis.static.types import StaticEngineResult, StaticFindingDraft
from core.config import Settings

logger = logging.getLogger(__name__)

_LOCALHOST_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


class MobSFError(RuntimeError):
    """Raised when MobSF REST API communication fails."""


def _assert_local_mobsf_url(url: str) -> str:
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or parsed.hostname not in _LOCALHOST_HOSTS:
        raise MobSFError(f"Refusing non-local MobSF URL: {url!r}")
    return url.rstrip("/")


class MobSFClient:
    """Thin REST API client for a local MobSF instance."""

    def __init__(
        self,
        *,
        base_url: str,
        api_key: str,
        timeout_seconds: float = 120.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.base_url = _assert_local_mobsf_url(base_url)
        if not api_key or api_key.startswith("changeme"):
            raise MobSFError("MOBSF_API_KEY is not configured")
        self._headers = {"Authorization": api_key}
        self._client = httpx.Client(
            base_url=self.base_url,
            headers=self._headers,
            timeout=timeout_seconds,
            transport=transport,
        )

    def close(self) -> None:
        """Close the underlying HTTP client."""
        self._client.close()

    def __enter__(self) -> MobSFClient:
        return self

    def __exit__(self, *_args: object) -> None:
        self.close()

    def upload_apk(self, sample_path: Path, filename: str = "sample.apk") -> dict[str, Any]:
        """Upload an APK to MobSF via /api/v1/upload."""
        with sample_path.open("rb") as fh:
            resp = self._client.post(
                "/api/v1/upload",
                files={"file": (filename, fh, "application/vnd.android.package-archive")},
            )
        if resp.status_code != 200:
            raise MobSFError(f"MobSF upload failed ({resp.status_code}): {resp.text[:200]}")
        return dict(resp.json())

    def scan_hash(self, file_hash: str) -> dict[str, Any]:
        """Trigger static scan via /api/v1/scan."""
        resp = self._client.post("/api/v1/scan", data={"hash": file_hash})
        if resp.status_code != 200:
            raise MobSFError(f"MobSF scan failed ({resp.status_code}): {resp.text[:200]}")
        return dict(resp.json())

    def report_json(self, file_hash: str) -> dict[str, Any]:
        """Fetch JSON report via /api/v1/report_json."""
        resp = self._client.post("/api/v1/report_json", data={"hash": file_hash})
        if resp.status_code != 200:
            raise MobSFError(f"MobSF report_json failed ({resp.status_code}): {resp.text[:200]}")
        return dict(resp.json())

    def delete_scan(self, file_hash: str) -> None:
        """Delete a scan from MobSF via /api/v1/delete_scan."""
        resp = self._client.post("/api/v1/delete_scan", data={"hash": file_hash})
        if resp.status_code not in {200, 404}:
            raise MobSFError(f"MobSF delete_scan failed ({resp.status_code}): {resp.text[:200]}")


def _extract_mobsf_findings(report: dict[str, Any]) -> list[StaticFindingDraft]:
    findings: list[StaticFindingDraft] = []

    appsec = report.get("appsec") or {}
    for sev_key, sev_label in (("high", "high"), ("warning", "medium")):
        items = appsec.get(sev_key) or []
        if isinstance(items, list):
            for item in items[:50]:
                if not isinstance(item, dict):
                    continue
                title = str(item.get("title") or "MobSF finding")[:200]
                section = str(item.get("section") or "appsec")[:64]
                desc = str(item.get("description") or "")[:500]
                findings.append(
                    StaticFindingDraft(
                        source_tool="mobsf",
                        severity=sev_label,
                        category=f"mobsf:{section}",
                        title=title,
                        evidence={"section": section},
                        untrusted_text=desc,
                    )
                )

    trackers = report.get("trackers") or {}
    if isinstance(trackers, dict) and trackers.get("detected_trackers"):
        findings.append(
            StaticFindingDraft(
                source_tool="mobsf",
                severity="info",
                category="trackers",
                title=f"MobSF detected {trackers.get('detected_trackers')} tracker(s)",
                evidence={"detected_trackers": trackers.get("detected_trackers")},
            )
        )

    return findings


def run_mobsf_static(
    sample_path: Path,
    settings: Settings,
    *,
    transport: httpx.BaseTransport | None = None,
) -> StaticEngineResult:
    """Run MobSF static analysis via REST API, failing/skipping honestly on error."""
    if not settings.mobsf_api_key or settings.mobsf_api_key.startswith("changeme"):
        return StaticEngineResult(
            tool="mobsf",
            status="skipped",
            reason="MOBSF_API_KEY is not configured in .env",
            version="unconfigured",
        )

    try:
        with MobSFClient(
            base_url=settings.mobsf_url,
            api_key=settings.mobsf_api_key,
            transport=transport,
        ) as client:
            up = client.upload_apk(sample_path)
            file_hash = str(up.get("hash") or "")
            if not file_hash:
                raise MobSFError("MobSF upload response missing 'hash'")
            scan_rep = client.scan_hash(file_hash)
            report = scan_rep if scan_rep.get("package_name") else client.report_json(file_hash)
    except (MobSFError, httpx.HTTPError, OSError) as exc:
        logger.warning("MobSF static scan failed: %s", exc)
        return StaticEngineResult(
            tool="mobsf",
            status="failed",
            reason=str(exc),
            version="unknown",
        )

    version = str(report.get("version") or "mobsf-rest")
    findings = _extract_mobsf_findings(report)
    summary = {
        "package_name": report.get("package_name"),
        "app_name": report.get("app_name"),
        "version_name": report.get("version_name"),
        "target_sdk": report.get("target_sdk"),
        "mobsf_hash": report.get("md5") or up.get("hash"),
    }
    return StaticEngineResult(
        tool="mobsf",
        status="success",
        reason="MobSF static scan completed",
        version=version,
        findings=findings,
        summary=summary,
    )
