"""Tests for hardened APK intake validation, hashing, and immutability."""

from __future__ import annotations

import hashlib
import io
import stat
import zipfile
from pathlib import Path

import pytest

from core.config import Settings
from core.intake import IntakeValidationError, ingest_apk, sanitize_filename


def _build_minimal_apk(
    entries: dict[str, bytes] | None = None,
    *,
    compress_type: int = zipfile.ZIP_DEFLATED,
) -> bytes:
    buf = io.BytesIO()
    files = entries if entries is not None else {
        "AndroidManifest.xml": b"binary-manifest-placeholder",
        "classes.dex": b"dex\n035\x00" + b"\x00" * 32,
    }
    with zipfile.ZipFile(buf, "w", compression=compress_type) as zf:
        for name, content in files.items():
            zf.writestr(name, content)
    return buf.getvalue()


def test_ingest_valid_apk_hashes_and_sets_readonly(tmp_path: Path) -> None:
    settings = Settings(data_dir=tmp_path)
    apk_bytes = _build_minimal_apk()

    artifact = ingest_apk(
        case_id="case-001",
        raw_filename="../../evil/test<script>.apk",
        data=apk_bytes,
        settings=settings,
    )

    assert artifact.sha256 == hashlib.sha256(apk_bytes).hexdigest()
    assert artifact.size_bytes == len(apk_bytes)
    assert artifact.sample_path.exists()
    assert artifact.sample_path.name == "sample.apk"
    assert stat.S_IMODE(artifact.sample_path.stat().st_mode) == 0o444
    assert "/" not in artifact.original_filename
    assert "<" not in artifact.original_filename

    with pytest.raises(IntakeValidationError, match="immutable"):
        ingest_apk(
            case_id="case-001",
            raw_filename="second.apk",
            data=apk_bytes,
            settings=settings,
        )


def test_rejects_non_apk_and_missing_manifest(tmp_path: Path) -> None:
    settings = Settings(data_dir=tmp_path)

    with pytest.raises(IntakeValidationError, match="missing ZIP/APK header"):
        ingest_apk(case_id="c1", raw_filename="bad.apk", data=b"not-a-zip", settings=settings)

    no_manifest = _build_minimal_apk({"README.txt": b"hello"})
    with pytest.raises(IntakeValidationError, match="missing AndroidManifest.xml"):
        ingest_apk(case_id="c2", raw_filename="nomanifest.apk", data=no_manifest, settings=settings)


def test_rejects_oversize_upload(tmp_path: Path) -> None:
    settings = Settings(data_dir=tmp_path, max_upload_mb=1)
    big_data = b"PK\x03\x04" + b"\x00" * (1024 * 1024 + 1)
    with pytest.raises(IntakeValidationError, match="MAX_UPLOAD_MB"):
        ingest_apk(case_id="c3", raw_filename="big.apk", data=big_data, settings=settings)


def test_rejects_archive_traversal_and_symlinks(tmp_path: Path) -> None:
    settings = Settings(data_dir=tmp_path)

    traversal_apk = _build_minimal_apk(
        {
            "AndroidManifest.xml": b"ok",
            "../../etc/passwd": b"pwn",
        }
    )
    with pytest.raises(IntakeValidationError, match="traversal"):
        ingest_apk(case_id="c4", raw_filename="trav.apk", data=traversal_apk, settings=settings)

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"ok")
        sym = zipfile.ZipInfo("link.so")
        sym.create_system = 3
        sym.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(sym, b"/etc/shadow")
    with pytest.raises(IntakeValidationError, match="Symlink"):
        ingest_apk(case_id="c5", raw_filename="sym.apk", data=buf.getvalue(), settings=settings)


def test_rejects_zip_bomb_ratio_and_allows_tiny_repetitive_entries(tmp_path: Path) -> None:
    settings = Settings(data_dir=tmp_path, max_apk_compression_ratio=20)
    tiny_ok = _build_minimal_apk(
        {
            "AndroidManifest.xml": b"ok",
            "assets/tiny_rep.txt": b"A" * 4096,
        },
        compress_type=zipfile.ZIP_DEFLATED,
    )
    artifact = ingest_apk(case_id="c6-ok", raw_filename="tiny.apk", data=tiny_ok, settings=settings)
    assert artifact.size_bytes > 0

    bomb_apk = _build_minimal_apk(
        {
            "AndroidManifest.xml": b"ok",
            "assets/zeros.bin": b"\x00" * (512 * 1024),
        },
        compress_type=zipfile.ZIP_DEFLATED,
    )
    with pytest.raises(IntakeValidationError, match="Zip-bomb ratio"):
        ingest_apk(case_id="c6", raw_filename="bomb.apk", data=bomb_apk, settings=settings)


def test_sanitize_filename_handles_edge_cases() -> None:
    assert sanitize_filename(None) == "sample.apk"
    assert sanitize_filename("..\\..\\foo.apk") == "foo.apk"
    assert sanitize_filename("...hidden.apk") == "hidden.apk"
