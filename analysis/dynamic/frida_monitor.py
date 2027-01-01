"""Frida API monitoring hooks for dynamic APK behavioral telemetry."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from typing import Any

import frida

FRIDA_HOOK_SCRIPT = """
Java.perform(function () {
    function emit(category, detail) {
        send({ category: category, detail: String(detail).slice(0, 300) });
    }
    try {
        var DexClassLoader = Java.use("dalvik.system.DexClassLoader");
        DexClassLoader.$init.implementation = function (dexPath, optDir, libPath, parent) {
            emit("dynamic_dex_load", dexPath);
            return this.$init(dexPath, optDir, libPath, parent);
        };
    } catch (e) {}
    try {
        var Runtime = Java.use("java.lang.Runtime");
        Runtime.exec.overload("java.lang.String").implementation = function (cmd) {
            emit("runtime_exec", cmd);
            return this.exec(cmd);
        };
    } catch (e) {}
    try {
        var URL = Java.use("java.net.URL");
        URL.openConnection.overload().implementation = function () {
            emit("network_url", this.toString());
            return this.openConnection();
        };
    } catch (e) {}
    try {
        var SmsManager = Java.use("android.telephony.SmsManager");
        SmsManager.sendTextMessage.overload(
            "java.lang.String", "java.lang.String", "java.lang.String",
            "android.app.PendingIntent", "android.app.PendingIntent"
        ).implementation = function (dest, sc, text, si, di) {
            emit("sms_send", dest);
            return this.sendTextMessage(dest, sc, text, si, di);
        };
    } catch (e) {}
});
"""


@dataclass(frozen=True)
class FridaRunResult:
    """Captured Frida API call events and status."""

    status: str  # success | failed | skipped
    reason: str
    version: str
    events: list[dict[str, Any]] = field(default_factory=list)


def run_frida_hooks(
    *,
    device_serial: str,
    package_name: str,
    duration_seconds: int = 15,
) -> FridaRunResult:
    """Attach Frida hooks to package_name on device_serial for duration_seconds."""
    version = getattr(frida, "__version__", "unknown")
    if not package_name:
        return FridaRunResult(
            status="skipped",
            reason="Package name unknown; skipped Frida attachment",
            version=version,
        )

    events: list[dict[str, Any]] = []
    session: Any = None
    script: Any = None
    try:
        device = frida.get_device(device_serial, timeout=5)
        pid = device.spawn([package_name])
        session = device.attach(pid)
        script = session.create_script(FRIDA_HOOK_SCRIPT)

        def _on_message(message: dict[str, Any], _data: Any) -> None:
            if message.get("type") == "send" and len(events) < 200:
                payload = message.get("payload")
                if isinstance(payload, dict):
                    events.append(payload)
                else:
                    events.append({"category": "frida", "detail": json.dumps(payload)[:300]})

        script.on("message", _on_message)
        script.load()
        device.resume(pid)
        time.sleep(min(max(duration_seconds, 1), 60))
        return FridaRunResult(
            status="success",
            reason=f"Frida hooks captured {len(events)} event(s)",
            version=version,
            events=events,
        )
    except Exception as exc:  # noqa: BLE001
        return FridaRunResult(
            status="failed",
            reason=f"Frida attachment failed: {exc}",
            version=version,
            events=events,
        )
    finally:
        for obj in (script, session):
            if obj is not None:
                try:
                    obj.unload() if hasattr(obj, "unload") else obj.detach()
                except Exception:  # noqa: BLE001
                    pass
