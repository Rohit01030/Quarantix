"""Hardened APK intake: upload validation, hashing, and read-only storage."""

from __future__ import annotations

import hashlib
import io
import os
import posixpath
import stat
import zipfile
from dataclasses import dataclass
from pathlib import Path

from core.config import Settings


class IntakeValidationError(ValueError):
    """Raised when an uploaded APK fails security or format validation."""


@dataclass(frozen=True)
class IntakeArtifact:
    """Metadata for a validated, immutable APK stored on disk."""

    original_filename: str
    sample_path: Path
    size_bytes: int
    sha256: str
    sha1: str
    md5: str
    entry_count: int
    uncompressed_bytes: int


def sanitize_filename(raw_name: str | None) -> str:
    """Extract a safe single-segment filename for display metadata only."""
    if not raw_name:
        return "sample.apk"
    base = raw_name.replace("\\", "/").split("/")[-1].strip()
    cleaned = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in base)
    cleaned = cleaned.lstrip(".")
    return cleaned[:200] or "sample.apk"


_RATIO_CHECK_MIN_BYTES = 64 * 1024


def _validate_archive_entry(info: zipfile.ZipInfo, max_ratio: int) -> None:
    name = info.filename
    if not name or "\x00" in name or "\\" in name:
        raise IntakeValidationError(f"Invalid archive entry name: {name!r}")
    if name.startswith("/"):
        raise IntakeValidationError(f"Absolute path in archive: {name!r}")

    normalized = posixpath.normpath(name)
    if normalized == ".." or normalized.startswith("../") or "/../" in normalized:
        raise IntakeValidationError(f"Archive path traversal detected: {name!r}")

    unix_mode = (info.external_attr >> 16) & 0o170000
    if unix_mode == stat.S_IFLNK:
        raise IntakeValidationError(f"Symlink entry not allowed in APK: {name!r}")

    if info.file_size < 0 or info.compress_size < 0:
        raise IntakeValidationError(f"Negative entry size in archive: {name!r}")

    if info.file_size > 0 and info.compress_size == 0:
        raise IntakeValidationError(f"Suspicious zero compressed size for {name!r}")

    if info.file_size >= _RATIO_CHECK_MIN_BYTES:
        ratio = info.file_size / info.compress_size
        if ratio > max_ratio:
            raise IntakeValidationError(
                f"Zip-bomb ratio exceeded for {name!r}: {ratio:.1f}x > {max_ratio}x"
            )


def validate_apk_bytes(data: bytes, settings: Settings) -> tuple[int, int]:
    """Validate APK magic/structure, traversal, and zip-bomb limits.

    Returns (entry_count, total_uncompressed_bytes).
    """
    if not data:
        raise IntakeValidationError("Uploaded file is empty")
    if len(data) > settings.max_upload_bytes:
        raise IntakeValidationError(
            f"Upload exceeds MAX_UPLOAD_MB ({settings.max_upload_mb} MiB)"
        )
    if not data.startswith(b"PK\x03\x04"):
        raise IntakeValidationError("Invalid file type: missing ZIP/APK header")

    try:
        zf = zipfile.ZipFile(io.BytesIO(data), mode="r")
    except zipfile.BadZipFile as exc:
        raise IntakeValidationError("Invalid APK: corrupted ZIP archive") from exc

    with zf:
        infos = zf.infolist()
        if not infos:
            raise IntakeValidationError("Invalid APK: archive has no entries")
        if len(infos) > settings.max_apk_entries:
            raise IntakeValidationError(
                f"Archive entry count {len(infos)} exceeds limit {settings.max_apk_entries}"
            )

        total_uncompressed = 0
        has_manifest = False
        for info in infos:
            _validate_archive_entry(info, settings.max_apk_compression_ratio)
            total_uncompressed += info.file_size
            if total_uncompressed > settings.max_apk_uncompressed_bytes:
                raise IntakeValidationError(
                    "Uncompressed APK size exceeds MAX_APK_UNCOMPRESSED_MB "
                    f"({settings.max_apk_uncompressed_mb} MiB)"
                )
            if info.filename == "AndroidManifest.xml":
                has_manifest = True

        if not has_manifest:
            raise IntakeValidationError("Invalid APK: missing AndroidManifest.xml")

        # Verify manifest is readable and not misrepresented by header metadata.
        manifest_info = zf.getinfo("AndroidManifest.xml")
        max_manifest_bytes = min(16 * 1024 * 1024, settings.max_apk_uncompressed_bytes)
        with zf.open(manifest_info, "r") as mf:
            manifest_bytes = mf.read(max_manifest_bytes + 1)
        if len(manifest_bytes) > max_manifest_bytes:
            raise IntakeValidationError("AndroidManifest.xml exceeds safe size limit")

    return len(infos), total_uncompressed


def ingest_apk(
    *,
    case_id: str,
    raw_filename: str | None,
    data: bytes,
    settings: Settings,
) -> IntakeArtifact:
    """Validate, hash, and store an APK sample read-only under the case directory."""
    entry_count, uncompressed_bytes = validate_apk_bytes(data, settings)

    safe_display_name = sanitize_filename(raw_name=raw_filename)
    case_original_dir = settings.cases_dir / case_id / "original"
    case_original_dir.mkdir(parents=True, exist_ok=True)
    sample_path = case_original_dir / "sample.apk"

    if sample_path.exists():
        raise IntakeValidationError(f"Sample already exists and is immutable: {sample_path}")

    sha256 = hashlib.sha256(data).hexdigest()
    sha1 = hashlib.sha1(data).hexdigest()
    md5 = hashlib.md5(data).hexdigest()

    fd = os.open(sample_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o444)
    try:
        view = memoryview(data)
        written = 0
        while written < len(data):
            written += os.write(fd, view[written:])
    finally:
        os.close(fd)

    os.chmod(sample_path, 0o444)

    return IntakeArtifact(
        original_filename=safe_display_name,
        sample_path=sample_path,
        size_bytes=len(data),
        sha256=sha256,
        sha1=sha1,
        md5=md5,
        entry_count=entry_count,
        uncompressed_bytes=uncompressed_bytes,
    )
