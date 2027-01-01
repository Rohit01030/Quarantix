"""APK signing certificate inspection."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import cryptography
from androguard.core.apk import APK
from cryptography import x509

from analysis.static.types import StaticEngineResult, StaticFindingDraft


def run_cert_check(sample_path: Path) -> StaticEngineResult:
    """Inspect v1/v2/v3 APK signing certificates."""
    version = f"cryptography-{cryptography.__version__}"
    try:
        apk = APK(str(sample_path))
        ders: list[bytes] = []
        for getter in (
            apk.get_certificates_der_v3,
            apk.get_certificates_der_v2,
            apk.get_certificates_der_v1,
        ):
            found = getter() or []
            for blob in found:
                if blob not in ders:
                    ders.append(blob)
    except Exception as exc:  # noqa: BLE001
        return StaticEngineResult(
            tool="cert_check",
            status="failed",
            reason=f"Certificate extraction failed: {exc}",
            version=version,
        )

    if not ders:
        return StaticEngineResult(
            tool="cert_check",
            status="success",
            reason="APK is unsigned (no v1/v2/v3 certificates found)",
            version=version,
            findings=[
                StaticFindingDraft(
                    source_tool="cert_check",
                    severity="high",
                    category="certificate",
                    title="Unsigned APK: no signing certificate found",
                    evidence={"signed": False},
                )
            ],
            summary={"signed": False, "cert_count": 0},
        )

    now = datetime.now(UTC)
    findings: list[StaticFindingDraft] = []
    cert_summaries: list[dict[str, Any]] = []

    for der in ders:
        cert = x509.load_der_x509_certificate(der)
        fp = hashlib.sha256(der).hexdigest()
        subject = cert.subject.rfc4514_string()
        issuer = cert.issuer.rfc4514_string()
        not_before = cert.not_valid_before_utc
        not_after = cert.not_valid_after_utc
        is_self_signed = subject == issuer
        is_expired = now > not_after
        is_debug = "Android Debug" in subject

        cert_summaries.append(
            {
                "sha256": fp,
                "subject": subject,
                "issuer": issuer,
                "not_before_utc": not_before.isoformat(),
                "not_after_utc": not_after.isoformat(),
                "self_signed": is_self_signed,
                "expired": is_expired,
                "debug_cert": is_debug,
            }
        )

        if is_debug:
            findings.append(
                StaticFindingDraft(
                    source_tool="cert_check",
                    severity="medium",
                    category="certificate",
                    title="APK signed with Android Debug certificate",
                    evidence={"sha256": fp},
                    untrusted_text=subject,
                )
            )
        if is_expired:
            findings.append(
                StaticFindingDraft(
                    source_tool="cert_check",
                    severity="low",
                    category="certificate",
                    title="Signing certificate is expired",
                    evidence={"sha256": fp, "not_after_utc": not_after.isoformat()},
                    untrusted_text=subject,
                )
            )

        findings.append(
            StaticFindingDraft(
                source_tool="cert_check",
                severity="info",
                category="certificate",
                title=f"Signing certificate SHA-256: {fp[:16]}...",
                evidence={"sha256": fp, "self_signed": is_self_signed},
                untrusted_text=f"Subject: {subject} | Issuer: {issuer}",
            )
        )

    return StaticEngineResult(
        tool="cert_check",
        status="success",
        reason=f"Inspected {len(ders)} signing certificate(s)",
        version=version,
        findings=findings,
        summary={"signed": True, "cert_count": len(ders), "certificates": cert_summaries},
    )
