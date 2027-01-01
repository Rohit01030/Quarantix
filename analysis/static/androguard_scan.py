"""Androguard-based static analysis for Android manifests, permissions, and DEX APIs."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import androguard
from androguard.core.apk import APK
from androguard.core.dex import DEX
from loguru import logger as _loguru_logger

from analysis.static.types import StaticEngineResult, StaticFindingDraft

_loguru_logger.disable("androguard")

logger = logging.getLogger(__name__)

_HIGH_RISK_PERMISSIONS = frozenset(
    {
        "android.permission.BIND_ACCESSIBILITY_SERVICE",
        "android.permission.READ_SMS",
        "android.permission.RECEIVE_SMS",
        "android.permission.SEND_SMS",
        "android.permission.SYSTEM_ALERT_WINDOW",
        "android.permission.REQUEST_INSTALL_PACKAGES",
        "android.permission.READ_CALL_LOG",
        "android.permission.PROCESS_OUTGOING_CALLS",
        "android.permission.BIND_DEVICE_ADMIN",
    }
)

_SENSITIVE_APIS: dict[str, tuple[str, str]] = {
    "Ldalvik/system/DexClassLoader;": ("high", "Dynamic DEX loading (DexClassLoader)"),
    "Ldalvik/system/InMemoryDexClassLoader;": (
        "high",
        "In-memory DEX loading (InMemoryDexClassLoader)",
    ),
    "Ljava/lang/Runtime;->exec": ("medium", "Shell command execution (Runtime.exec)"),
    "Landroid/telephony/SmsManager;": ("high", "SMS sending API (SmsManager)"),
    "Landroid/accessibilityservice/AccessibilityService;": (
        "medium",
        "AccessibilityService interaction",
    ),
    "Ljava/lang/reflect/Method;->invoke": ("low", "Java reflection invocation"),
}


def run_androguard_scan(sample_path: Path) -> StaticEngineResult:
    """Inspect APK manifest, components, permissions, and DEX API references."""
    version = getattr(androguard, "__version__", "unknown")
    try:
        apk = APK(str(sample_path))
    except Exception as exc:  # noqa: BLE001
        logger.warning("Androguard failed to parse APK: %s", exc)
        return StaticEngineResult(
            tool="androguard",
            status="failed",
            reason=f"Androguard parse error: {exc}",
            version=version,
        )

    findings: list[StaticFindingDraft] = []
    package_name = apk.get_package() or ""
    permissions = sorted(set(apk.get_permissions() or []))
    flagged_perms = [p for p in permissions if p in _HIGH_RISK_PERMISSIONS]

    for perm in flagged_perms:
        findings.append(
            StaticFindingDraft(
                source_tool="androguard",
                severity="medium",
                category="permission",
                title=f"High-risk permission requested: {perm.rsplit('.', 1)[-1]}",
                evidence={"permission": perm},
                untrusted_text=perm,
            )
        )

    # Check exported components
    exported_components: list[str] = []
    manifest_xml = apk.get_android_manifest_xml()
    if manifest_xml is not None:
        ns_android = "{http://schemas.android.com/apk/res/android}"
        for tag in ("activity", "service", "receiver", "provider"):
            for elem in manifest_xml.findall(f".//{tag}"):
                exported = elem.attrib.get(f"{ns_android}exported")
                name = elem.attrib.get(f"{ns_android}name", "")
                if exported == "true" and name:
                    exported_components.append(f"{tag}:{name}")

    if exported_components:
        findings.append(
            StaticFindingDraft(
                source_tool="androguard",
                severity="info",
                category="manifest",
                title=f"{len(exported_components)} exported component(s) in manifest",
                evidence={"count": len(exported_components), "sample": exported_components[:10]},
                untrusted_text=", ".join(exported_components[:10]),
            )
        )

    # Scan DEX strings/types for sensitive APIs
    matched_apis: dict[str, int] = {}
    dex_blobs = list(apk.get_all_dex() or [])
    for dex_bytes in dex_blobs:
        try:
            dex = DEX(dex_bytes)
            for s in dex.get_strings():
                for sig in _SENSITIVE_APIS:
                    if sig in s:
                        matched_apis[sig] = matched_apis.get(sig, 0) + 1
        except Exception as exc:  # noqa: BLE001
            logger.debug("Skipping malformed DEX blob: %s", exc)

    for sig, count in sorted(matched_apis.items()):
        sev, title = _SENSITIVE_APIS[sig]
        findings.append(
            StaticFindingDraft(
                source_tool="androguard",
                severity=sev,
                category="api_pattern",
                title=title,
                evidence={"api_signature": sig, "occurrences": count},
            )
        )

    androidversion = getattr(apk, "androidversion", {}) or {}
    summary: dict[str, Any] = {
        "package_name": package_name,
        "version_name": androidversion.get("Name"),
        "version_code": androidversion.get("Code"),
        "min_sdk": apk.get_min_sdk_version(),
        "target_sdk": apk.get_target_sdk_version(),
        "permission_count": len(permissions),
        "flagged_permission_count": len(flagged_perms),
        "exported_component_count": len(exported_components),
        "dex_count": len(dex_blobs),
    }
    return StaticEngineResult(
        tool="androguard",
        status="success",
        reason="Androguard static inspection completed",
        version=version,
        findings=findings,
        summary=summary,
    )
