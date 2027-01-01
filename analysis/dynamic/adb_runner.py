"""ADB sample installation, bounded execution, and artifact collection."""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path


@dataclass(frozen=True)
class AdbRunResult:
    """Artifacts collected from running an APK inside the emulator."""

    ok: bool
    reason: str
    package_name: str
    logcat_lines: list[str] = field(default_factory=list)
    processes: list[str] = field(default_factory=list)


def _run_adb(
    serial: str, args: list[str], *, timeout: int = 60
) -> subprocess.CompletedProcess[str]:
    if shutil.which("adb") is None:
        raise FileNotFoundError("adb binary not found on PATH")
    return subprocess.run(  # noqa: S603
        ["adb", "-s", serial, *args],
        shell=False,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def run_adb_sample(
    *,
    serial: str,
    sample_path: Path,
    package_name: str,
    exercise_events: int = 120,
    timeout_seconds: int = 90,
) -> AdbRunResult:
    """Install an APK, exercise it via bounded monkey events, and collect logcat/ps."""
    if not package_name:
        return AdbRunResult(
            ok=False,
            reason="Package name unknown; cannot launch sample via ADB",
            package_name="",
        )

    try:
        _run_adb(serial, ["logcat", "-c"], timeout=10)
        install_proc = _run_adb(
            serial,
            ["install", "-r", "-d", str(sample_path)],
            timeout=timeout_seconds,
        )
        if install_proc.returncode != 0:
            err = (install_proc.stderr or install_proc.stdout).strip()[:250]
            return AdbRunResult(
                ok=False,
                reason=f"ADB install failed: {err}",
                package_name=package_name,
            )

        _run_adb(
            serial,
            [
                "shell",
                "monkey",
                "-p",
                package_name,
                "--throttle",
                "200",
                "-v",
                str(exercise_events),
            ],
            timeout=timeout_seconds,
        )

        logcat_proc = _run_adb(serial, ["logcat", "-d", "-t", "300"], timeout=15)
        ps_proc = _run_adb(serial, ["shell", "ps", "-A"], timeout=15)

        logcat_lines = [ln for ln in logcat_proc.stdout.splitlines() if ln.strip()][-300:]
        processes = [ln for ln in ps_proc.stdout.splitlines() if package_name in ln][:50]

        return AdbRunResult(
            ok=True,
            reason="ADB install, bounded exercise, and logcat collection completed",
            package_name=package_name,
            logcat_lines=logcat_lines,
            processes=processes,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return AdbRunResult(
            ok=False,
            reason=f"ADB execution error: {exc}",
            package_name=package_name,
        )
