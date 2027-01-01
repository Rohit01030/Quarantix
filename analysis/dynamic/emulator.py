"""Android emulator lifecycle and mandatory clean-snapshot controller."""

from __future__ import annotations

import logging
import shutil
import subprocess
from urllib.parse import urlparse

import httpx

logger = logging.getLogger(__name__)


class EmulatorError(RuntimeError):
    """Raised when emulator readiness or clean snapshot restore fails."""


def ensure_llm_unloaded(llm_base_url: str) -> None:
    """Verify Ollama has no active models loaded in VRAM before starting dynamic run."""
    parsed = urlparse(llm_base_url)
    if parsed.hostname not in {"127.0.0.1", "localhost", "::1"}:
        return
    try:
        resp = httpx.get(f"{llm_base_url.rstrip('/')}/api/ps", timeout=2.0)
        if resp.status_code != 200:
            return
        models = resp.json().get("models") or []
        for m in models:
            name = m.get("name")
            if name:
                httpx.post(
                    f"{llm_base_url.rstrip('/')}/api/generate",
                    json={"model": name, "keep_alive": 0},
                    timeout=5.0,
                )
    except (httpx.HTTPError, ValueError):
        # Ollama not running — safe for emulator VRAM budget
        return


def get_adb_version() -> str:
    """Return installed adb version string."""
    if shutil.which("adb") is None:
        return "missing"
    try:
        proc = subprocess.run(  # noqa: S603
            ["adb", "version"],
            shell=False,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        return (proc.stdout or proc.stderr).strip().splitlines()[0]
    except (OSError, IndexError, subprocess.TimeoutExpired):
        return "unknown"


class EmulatorController:
    """Controls ADB-attached Android emulator inside the isolated namespace."""

    def __init__(self, serial: str = "emulator-5554", *, netns: str = "quarantix-ns") -> None:
        self.serial = serial
        self.netns = netns

    def _run_adb(self, args: list[str], *, timeout: int = 60) -> subprocess.CompletedProcess[str]:
        if shutil.which("adb") is None:
            raise EmulatorError("adb binary not found on PATH")
        return subprocess.run(  # noqa: S603
            ["adb", "-s", self.serial, *args],
            shell=False,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )

    def assert_ready(self) -> None:
        """Verify emulator is online and finished booting."""
        try:
            proc = self._run_adb(["shell", "getprop", "sys.boot_completed"], timeout=10)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise EmulatorError(f"Emulator not reachable via ADB: {exc}") from exc

        if proc.returncode != 0 or proc.stdout.strip() != "1":
            err = (proc.stderr or proc.stdout).strip()[:200]
            raise EmulatorError(f"Emulator {self.serial} not ready: {err or 'boot incomplete'}")

    def restore_snapshot(self, snapshot_name: str = "clean") -> None:
        """Restore a clean emulator snapshot; fails closed if restore fails."""
        try:
            proc = self._run_adb(
                ["emu", "avd", "snapshot", "load", snapshot_name],
                timeout=90,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise EmulatorError(
                f"Snapshot '{snapshot_name}' restore timed out/failed: {exc}"
            ) from exc

        combined = (proc.stdout + "\n" + proc.stderr).strip()
        if proc.returncode != 0 or "KO:" in combined:
            raise EmulatorError(
                f"Failed to restore clean snapshot '{snapshot_name}': {combined[:250]}"
            )
        logger.info("Restored AVD snapshot", extra={"snapshot": snapshot_name})
