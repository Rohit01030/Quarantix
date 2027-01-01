"""Intra-namespace UDP DNS sinkhole logging all sample DNS queries."""

from __future__ import annotations

import json
import socket
import struct
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


def _parse_qname(packet: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    pos = offset
    while pos < len(packet):
        length = packet[pos]
        pos += 1
        if length == 0:
            break
        if length >= 0xC0 or pos + length > len(packet):
            break
        labels.append(packet[pos : pos + length].decode("ascii", errors="replace"))
        pos += length
    return ".".join(labels), pos


def _build_sinkhole_response(
    query: bytes, sinkhole_ip: str = "127.0.0.1"
) -> tuple[bytes, str, int]:
    if len(query) < 12:
        return b"", "", 0
    txid = query[:2]
    flags = b"\x81\x80"  # Standard response, no error
    qdcount = struct.unpack("!H", query[4:6])[0]
    qname, end_pos = _parse_qname(query, 12)
    qtype = 1
    if end_pos + 4 <= len(query):
        qtype = struct.unpack("!H", query[end_pos : end_pos + 2])[0]
        question = query[12 : end_pos + 4]
    else:
        question = query[12:]

    if qdcount < 1 or qtype != 1:
        header = txid + flags + struct.pack("!HHHH", 1, 0, 0, 0)
        return header + question, qname, qtype

    header = txid + flags + struct.pack("!HHHH", 1, 1, 0, 0)
    answer = (
        b"\xc0\x0c"  # Pointer to QNAME
        + struct.pack("!HHIH", 1, 1, 60, 4)
        + socket.inet_aton(sinkhole_ip)
    )
    return header + question + answer, qname, qtype


class DNSSinkhole:
    """Thread-backed UDP DNS sinkhole writing queries to a JSONL file."""

    def __init__(
        self,
        log_path: Path,
        *,
        host: str = "127.0.0.1",
        port: int = 5353,
        sinkhole_ip: str = "127.0.0.1",
    ) -> None:
        self.log_path = log_path
        self.host = host
        self.port = port
        self.sinkhole_ip = sinkhole_ip
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self.queries: list[dict[str, Any]] = []

    @property
    def bound_port(self) -> int:
        if self._sock is None:
            return self.port
        return int(self._sock.getsockname()[1])

    def start(self) -> None:
        """Bind UDP socket and begin logging DNS queries."""
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.bind((self.host, self.port))
        self._sock.settimeout(0.25)
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        assert self._sock is not None
        while not self._stop_event.is_set():
            try:
                data, addr = self._sock.recvfrom(4096)
            except TimeoutError:
                continue
            except OSError:
                break

            resp, qname, qtype = _build_sinkhole_response(data, self.sinkhole_ip)
            record = {
                "timestamp_utc": datetime.now(UTC).isoformat(),
                "src_ip": addr[0],
                "qname": qname[:255],
                "qtype": qtype,
            }
            self.queries.append(record)
            with self.log_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, ensure_ascii=True) + "\n")
            if resp:
                try:
                    self._sock.sendto(resp, addr)
                except OSError:
                    pass

    def stop(self) -> None:
        """Stop the sinkhole and close its socket."""
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
        if self._sock is not None:
            self._sock.close()
            self._sock = None

    def __enter__(self) -> DNSSinkhole:
        self.start()
        return self

    def __exit__(self, *_args: object) -> None:
        self.stop()
