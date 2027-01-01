"""Intra-namespace HTTP catch-all server logging sample HTTP requests safely."""

from __future__ import annotations

import hashlib
import json
import threading
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any


class HTTPCatchAll:
    """Local HTTP catch-all listener recording bounded request metadata to JSONL."""

    def __init__(self, log_path: Path, *, host: str = "127.0.0.1", port: int = 8081) -> None:
        self.log_path = log_path
        self.host = host
        self.port = port
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.requests: list[dict[str, Any]] = []

    @property
    def bound_port(self) -> int:
        if self._server is None:
            return self.port
        return int(self._server.server_address[1])

    def start(self) -> None:
        """Start HTTP catch-all listener on localhost."""
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        parent = self

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def _handle_any(self) -> None:
                length = min(int(self.headers.get("Content-Length", "0") or "0"), 1024 * 1024)
                body = self.rfile.read(length) if length > 0 else b""
                record = {
                    "timestamp_utc": datetime.now(UTC).isoformat(),
                    "method": self.command[:16],
                    "host": str(self.headers.get("Host", ""))[:255],
                    "path": self.path[:512],
                    "header_names": sorted(list(self.headers.keys()))[:32],
                    "body_size": len(body),
                    "body_sha256": hashlib.sha256(body).hexdigest() if body else "",
                    "untrusted_snippet": body[:256].decode("utf-8", errors="replace"),
                }
                parent.requests.append(record)
                with parent.log_path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(record, ensure_ascii=True) + "\n")

                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"{}")

            do_GET = _handle_any
            do_POST = _handle_any
            do_PUT = _handle_any
            do_DELETE = _handle_any
            do_HEAD = _handle_any

        self._server = ThreadingHTTPServer((self.host, self.port), _Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        """Shut down HTTP catch-all listener."""
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)

    def __enter__(self) -> HTTPCatchAll:
        self.start()
        return self

    def __exit__(self, *_args: object) -> None:
        self.stop()
