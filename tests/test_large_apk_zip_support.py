"""
Regression & integration tests for Large APK & ZIP File Support (up to 2 GB).

Covers all 12 required scenarios:
1. Small APK (<100 MB)
2. APK larger than 100 MB
3. APK between 500 MB and 1 GB
4. APK approaching 2 GB
5. ZIP archive larger than 100 MB
6. Corrupted APK
7. Corrupted ZIP
8. Unsupported file format
9. File larger than 2 GB
10. Insufficient disk space
11. Cancelled analysis (hash + scan)
12. Memory usage during large-file processing
"""

from __future__ import annotations

import os
import shutil
import struct
import time
import zipfile
from collections import namedtuple
from pathlib import Path
from unittest.mock import patch

import psutil
import pytest
from PySide6.QtCore import QSettings
from PySide6.QtWidgets import QApplication

from app.core.apk_loader import calculate_sha256
from app.core.file_utils import (
    MAX_UPLOAD_SIZE,
    validate_apk,
    validate_project_archive,
    validate_upload,
)
from app.core.resource_manager import load_resource_budget, save_resource_budget
from app.gui.main_window import MainWindow

_ROOT = Path(__file__).resolve().parent.parent


def _app() -> QApplication:
    return QApplication.instance() or QApplication([])


def _temp_settings(tmp_path: Path) -> QSettings:
    return QSettings(str(tmp_path / "test_settings.ini"), QSettings.Format.IniFormat)


def _wait_until(app: QApplication, predicate, timeout_s: float = 20.0) -> int:
    deadline = time.monotonic() + timeout_s
    ticks = 0
    while time.monotonic() < deadline:
        app.processEvents()
        ticks += 1
        if predicate():
            return ticks
        time.sleep(0.02)
    raise AssertionError("Timed out waiting for async worker condition")


def _write_stored_zip_with_payload(
    dest_path: Path,
    payload_bytes: int,
    inner_name: str = "assets/large_blob.bin",
    extra_entries: dict[str, bytes] | None = None,
) -> Path:
    """Create a valid ZIP/APK on disk of ~payload_bytes using chunked streaming writes."""
    chunk = b"\x00" * (4 * 1024 * 1024)  # 4 MB zero chunk
    with zipfile.ZipFile(dest_path, "w", compression=zipfile.ZIP_STORED) as zf:
        if extra_entries:
            for name, data in extra_entries.items():
                zf.writestr(name, data)
        if payload_bytes > 0:
            with zf.open(inner_name, "w", force_zip64=True) as member:
                remaining = payload_bytes
                while remaining > 0:
                    take = min(remaining, len(chunk))
                    member.write(chunk[:take] if take < len(chunk) else chunk)
                    remaining -= take
    return dest_path


def _create_sparse_large_zip(dest_path: Path, target_size_bytes: int) -> Path:
    """Create a valid ZIP archive whose file size approaches target_size_bytes using seek."""
    with open(dest_path, "wb") as f:
        # Write a valid empty/small ZIP header at offset 0 and append a valid ZIP at the end
        # Wait: standard zipfile reads EOCD from end, so writing PK\x03\x04 at offset 0
        # and appending a valid ZipFile at offset (target_size_bytes - 256) creates a valid ZIP
        # whose os.path.getsize() is ~target_size_bytes without writing 1.9 GB of zeros.
        f.write(b"PK\x03\x04" + b"\x00" * 60)
        f.seek(max(0, target_size_bytes - 256))
        with zipfile.ZipFile(f, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("AndroidManifest.xml", b"<?xml version='1.0' encoding='utf-8'?><manifest/>")
            zf.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 32)
    return dest_path


# ---------------------------------------------------------------------------
# 1. Small APK (<100 MB)
# ---------------------------------------------------------------------------

def test_small_apk_below_100mb(tmp_path: Path):
    apk_path = tmp_path / "small_app.apk"
    _write_stored_zip_with_payload(
        apk_path,
        payload_bytes=512 * 1024,
        extra_entries={"AndroidManifest.xml": b"<manifest/>"},
    )
    ok, msg, ftype = validate_upload(apk_path)
    assert ok, msg
    assert ftype == "apk"

    ok_apk, msg_apk = validate_apk(apk_path)
    assert ok_apk, msg_apk


# ---------------------------------------------------------------------------
# 2. APK larger than 100 MB
# ---------------------------------------------------------------------------

def test_apk_larger_than_100mb(tmp_path: Path):
    assert MAX_UPLOAD_SIZE == 2 * 1024 * 1024 * 1024
    assert load_resource_budget().allow_large_uploads is True

    apk_path = tmp_path / "large_110mb.apk"
    _write_stored_zip_with_payload(
        apk_path,
        payload_bytes=110 * 1024 * 1024,
        extra_entries={"AndroidManifest.xml": b"<manifest/>"},
    )
    assert os.path.getsize(apk_path) > 100 * 1024 * 1024

    ok, msg, ftype = validate_upload(apk_path, adaptive=True)
    assert ok, msg
    assert ftype == "apk"

    ok_def, msg_def, ftype_def = validate_upload(apk_path, adaptive=False)
    assert ok_def, msg_def
    assert ftype_def == "apk"


# ---------------------------------------------------------------------------
# 3. APK between 500 MB and 1 GB
# ---------------------------------------------------------------------------

def test_apk_between_500mb_and_1gb(tmp_path: Path):
    apk_path = tmp_path / "large_520mb.apk"
    _write_stored_zip_with_payload(
        apk_path,
        payload_bytes=520 * 1024 * 1024,
        extra_entries={"AndroidManifest.xml": b"<manifest/>"},
    )
    size = os.path.getsize(apk_path)
    assert 500 * 1024 * 1024 <= size <= 1024 * 1024 * 1024

    ok, msg, ftype = validate_upload(apk_path, adaptive=True)
    assert ok, msg
    assert ftype == "apk"

    digest = calculate_sha256(str(apk_path))
    assert len(digest) == 64


# ---------------------------------------------------------------------------
# 4. APK approaching 2 GB
# ---------------------------------------------------------------------------

def test_apk_approaching_2gb(tmp_path: Path):
    # ~1.90 GB sparse-padded valid ZIP APK (fast on NTFS without exhausting SSD/time)
    target_bytes = 1900 * 1024 * 1024
    apk_path = _create_sparse_large_zip(tmp_path / "approaching_2gb.apk", target_bytes)
    actual_size = os.path.getsize(apk_path)
    assert actual_size >= target_bytes - 1024
    assert actual_size < 2 * 1024 * 1024 * 1024

    ok, msg, ftype = validate_upload(apk_path, adaptive=True)
    assert ok, msg
    assert ftype == "apk"

    ok_apk, msg_apk = validate_apk(apk_path, adaptive=True)
    assert ok_apk, msg_apk


# ---------------------------------------------------------------------------
# 5. ZIP archive larger than 100 MB
# ---------------------------------------------------------------------------

def test_zip_archive_larger_than_100mb(tmp_path: Path):
    zip_path = tmp_path / "large_project_110mb.zip"
    _write_stored_zip_with_payload(
        zip_path,
        payload_bytes=110 * 1024 * 1024,
        inner_name="assets/dataset.bin",
        extra_entries={
            "src/app.py": b"def hello():\n    return 'ok'\n",
            "package.json": b'{"name": "demo", "version": "1.0.0"}',
        },
    )
    assert os.path.getsize(zip_path) > 100 * 1024 * 1024

    ok, msg, ftype = validate_upload(zip_path, adaptive=True)
    assert ok, msg
    assert ftype == "project_archive"

    ok_z, msg_z = validate_project_archive(zip_path, adaptive=True)
    assert ok_z, msg_z


# ---------------------------------------------------------------------------
# 6. Corrupted APK
# ---------------------------------------------------------------------------

def test_corrupted_apk_rejected(tmp_path: Path):
    # Invalid magic bytes
    bad_magic = tmp_path / "bad_magic.apk"
    bad_magic.write_bytes(b"NOTAZIP" * 100)
    ok, msg, _ = validate_upload(bad_magic)
    assert not ok
    assert "signature" in msg.lower() or "invalid" in msg.lower()

    # Valid PK\x03\x04 header but truncated central directory
    trunc_apk = tmp_path / "truncated.apk"
    trunc_apk.write_bytes(b"PK\x03\x04" + b"\x14\x00" * 50)
    ok2, msg2, _ = validate_upload(trunc_apk)
    assert not ok2
    assert "corrupt" in msg2.lower() or "invalid" in msg2.lower()

    # Empty APK
    empty_apk = tmp_path / "empty.apk"
    empty_apk.write_bytes(b"")
    ok3, msg3, _ = validate_upload(empty_apk)
    assert not ok3
    assert "empty" in msg3.lower()


# ---------------------------------------------------------------------------
# 7. Corrupted ZIP
# ---------------------------------------------------------------------------

def test_corrupted_zip_rejected(tmp_path: Path):
    bad_zip = tmp_path / "corrupt_project.zip"
    bad_zip.write_bytes(b"PK\x03\x04corrupted_central_directory_missing")
    ok, msg, _ = validate_upload(bad_zip)
    assert not ok
    assert "invalid" in msg.lower() or "zip" in msg.lower()

    empty_zip = tmp_path / "empty_project.zip"
    empty_zip.write_bytes(b"")
    ok2, msg2, _ = validate_upload(empty_zip)
    assert not ok2
    assert "empty" in msg2.lower()


# ---------------------------------------------------------------------------
# 8. Unsupported file format
# ---------------------------------------------------------------------------

def test_unsupported_file_format_rejected(tmp_path: Path):
    exe_file = tmp_path / "malware.exe"
    exe_file.write_bytes(b"MZ" + b"\x00" * 64)
    ok, msg, ftype = validate_upload(exe_file)
    assert not ok
    assert ftype is None
    assert "unsupported" in msg.lower()

    app = _app()
    win = MainWindow(settings=_temp_settings(tmp_path))
    try:
        txt_file = tmp_path / "notes.txt"
        txt_file.write_text("hello", encoding="utf-8")
        assert not win._validate_and_load_file(str(txt_file), from_drop=False)
        assert any(t.level == "error" for t in win._toast.toasts)
    finally:
        win.close()


# ---------------------------------------------------------------------------
# 9. File larger than 2 GB
# ---------------------------------------------------------------------------

def test_file_larger_than_2gb_rejected(tmp_path: Path):
    oversized_apk = tmp_path / "too_big.apk"
    oversized_apk.write_bytes(b"PK\x03\x04" + b"\x00" * 64)

    oversized_zip = tmp_path / "too_big.zip"
    with zipfile.ZipFile(oversized_zip, "w") as zf:
        zf.writestr("main.py", "print(1)\n")

    over_2gb = (2 * 1024 * 1024 * 1024) + 1024
    with patch("os.path.getsize", return_value=over_2gb):
        ok_a, msg_a, _ = validate_upload(oversized_apk, adaptive=True)
        assert not ok_a
        assert "2 gb" in msg_a.lower()

        ok_z, msg_z, _ = validate_upload(oversized_zip, adaptive=True)
        assert not ok_z
        assert "2 gb" in msg_z.lower()

        app = _app()
        win = MainWindow(settings=_temp_settings(tmp_path))
        try:
            assert not win._validate_and_load_file(str(oversized_apk), from_drop=False)
            assert any("2 gb" in t.message.lower() for t in win._toast.toasts)
        finally:
            win.close()


# ---------------------------------------------------------------------------
# 10. Insufficient disk space
# ---------------------------------------------------------------------------

def test_insufficient_disk_space_rejected(tmp_path: Path):
    apk_path = tmp_path / "valid.apk"
    with zipfile.ZipFile(apk_path, "w") as zf:
        zf.writestr("AndroidManifest.xml", "<manifest/>")

    zip_path = tmp_path / "valid.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("app.py", "print('hi')\n")

    DiskUsage = namedtuple("DiskUsage", ["total", "used", "free"])
    tiny_disk = DiskUsage(total=10 * 1024**3, used=10 * 1024**3 - 5 * 1024**2, free=5 * 1024**2)

    with patch("shutil.disk_usage", return_value=tiny_disk):
        ok_a, msg_a = validate_apk(apk_path, adaptive=True)
        assert not ok_a
        assert "insufficient disk space" in msg_a.lower()

        ok_z, msg_z = validate_project_archive(zip_path, adaptive=True)
        assert not ok_z
        assert "insufficient disk space" in msg_z.lower()


# ---------------------------------------------------------------------------
# 11. Cancelled analysis (HashWorker + MainWindow UI)
# ---------------------------------------------------------------------------

def test_cancelled_hash_and_ui_recovery(tmp_path: Path):
    apk_path = tmp_path / "cancel_target.apk"
    _write_stored_zip_with_payload(
        apk_path,
        payload_bytes=120 * 1024 * 1024,
        extra_entries={"AndroidManifest.xml": b"<manifest/>"},
    )

    app = _app()
    win = MainWindow(settings=_temp_settings(tmp_path))
    try:
        assert win._validate_and_load_file(str(apk_path), from_drop=False)
        assert win._lbl_name.text() == "cancel_target.apk"
        assert "MB" in win._lbl_size.text()
        assert win._ws_hash_row.isVisibleTo(win) or not win._ws_hash_row.isHidden()

        win._cancel_hash_worker()
        assert win._ws_hash_row.isHidden()
        assert win._lbl_hash.text() == "Cancelled"

        _wait_until(app, lambda: win._hash_thread is None, timeout_s=15.0)
    finally:
        win.close()


# ---------------------------------------------------------------------------
# 12. Memory usage during large-file processing
# ---------------------------------------------------------------------------

def test_memory_usage_bounded_for_large_apk(tmp_path: Path):
    apk_path = tmp_path / "mem_test_520mb.apk"
    _write_stored_zip_with_payload(
        apk_path,
        payload_bytes=520 * 1024 * 1024,
        extra_entries={"AndroidManifest.xml": b"<manifest/>"},
    )

    proc = psutil.Process(os.getpid())
    rss_before = proc.memory_info().rss

    ok, msg, ftype = validate_upload(apk_path, adaptive=True)
    assert ok, msg
    assert ftype == "apk"

    digest = calculate_sha256(str(apk_path))
    assert len(digest) == 64

    rss_after = proc.memory_info().rss
    delta_mb = (rss_after - rss_before) / (1024 * 1024)
    # Streaming validation + SHA-256 of a 520 MB APK must stay well under 150 MB RSS growth
    assert delta_mb < 150.0, f"Unexpected RSS growth during 520 MB processing: {delta_mb:.1f} MB"
