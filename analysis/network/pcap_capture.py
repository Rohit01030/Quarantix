"""tcpdump PCAP capture wrapper scoped to the isolated network namespace."""

from __future__ import annotations

import hashlib
import shutil
import subprocess
from pathlib import Path


class PcapCapture:
    """Manage a bounded tcpdump capture inside a network namespace."""

    def __init__(
        self,
        pcap_path: Path,
        *,
        netns: str = "quarantix-ns",
        interface: str = "lo",
        max_packets: int = 50000,
        use_netns: bool = True,
    ) -> None:
        self.pcap_path = pcap_path
        self.netns = netns
        self.interface = interface
        self.max_packets = max_packets
        self.use_netns = use_netns
        self._proc: subprocess.Popen[bytes] | None = None

    def start(self) -> None:
        """Start tcpdump capture (no shell=True)."""
        if shutil.which("tcpdump") is None:
            raise FileNotFoundError("tcpdump binary not found on PATH")
        self.pcap_path.parent.mkdir(parents=True, exist_ok=True)
        cmd = [
            "tcpdump",
            "-i",
            self.interface,
            "-U",
            "-n",
            "-c",
            str(self.max_packets),
            "-w",
            str(self.pcap_path),
        ]
        if self.use_netns:
            cmd = ["sudo", "-n", "ip", "netns", "exec", self.netns, *cmd]
        self._proc = subprocess.Popen(  # noqa: S603
            cmd,
            shell=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )

    def stop(self) -> str:
        """Stop tcpdump capture and return SHA-256 of the pcap file if present."""
        if self._proc is not None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self._proc.kill()
                self._proc.wait(timeout=2)
            self._proc = None

        if not self.pcap_path.is_file():
            return ""
        return hashlib.sha256(self.pcap_path.read_bytes()).hexdigest()
