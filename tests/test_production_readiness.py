"""Production-readiness tests for filename sanitization, DB backup/restore, observability, and build integrity."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.core import file_utils as fu
from app.core import findings_db as fdb
from app.core import observability as obs
from scripts.verify_build_integrity import generate_manifest, verify_manifest


def test_sanitize_filename_blocks_traversal_and_reserved_names():
    assert fu.sanitize_filename("../../evil<script>.apk") == "evil_script_.apk"
    assert fu.sanitize_filename("CON.txt").startswith("_CON")
    assert fu.sanitize_filename("nul").startswith("_nul")
    assert fu.sanitize_filename("   ...   ", fallback="safe") == "safe"
    assert "\x00" not in fu.sanitize_filename("a\x00b\\c/d.zip")


def test_findings_db_backup_verify_and_restore(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(fdb, "_CUSTOM_DB_DIR", tmp_path / "db")

    fdb.store_scan_findings(
        "SCAN-BAK-1",
        target="demo.apk",
        project_identity="apk:com.demo",
        scan_mode="Quick Scan",
        findings=[{"id": "F-1", "title": "Issue 1", "severity": "High", "affected_file": "AndroidManifest.xml"}],
    )

    ok_init, msg_init = fdb.verify_database_integrity()
    assert ok_init, msg_init

    bak_info = fdb.backup_database(tmp_path / "backups")
    assert bak_info["verified"] is True
    assert Path(bak_info["backup_path"]).is_file()

    # Overwrite DB with another scan, then restore from backup
    fdb.store_scan_findings(
        "SCAN-BAK-2",
        target="other.apk",
        project_identity="apk:com.other",
        scan_mode="Quick Scan",
        findings=[{"id": "F-2", "title": "Issue 2", "severity": "Low", "affected_file": "a.py"}],
    )
    assert fdb.count_findings("SCAN-BAK-2") == 1

    res = fdb.restore_database(Path(bak_info["backup_path"]), expected_sha256=bak_info["sha256"])
    assert res["restored"] is True
    assert fdb.count_findings("SCAN-BAK-1") == 1
    assert fdb.count_findings("SCAN-BAK-2") == 0

    # Tampered checksum must abort restore
    with pytest.raises(ValueError, match="SHA-256 verification failed"):
        fdb.restore_database(Path(bak_info["backup_path"]), expected_sha256="0" * 64)


def test_observability_redacts_secrets_and_reports_health(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(obs, "_CUSTOM_LOG_DIR", tmp_path / "logs")
    monkeypatch.setattr(fdb, "_CUSTOM_DB_DIR", tmp_path / "db")

    rec = obs.log_app_event(
        "scan_error",
        level="ERROR",
        details={"token": "AIzaSyDummySecretToken1234567890abcdefg", "stage": "dex"},
    )
    assert "AIzaSyDummySecretToken1234567890abcdefg" not in json.dumps(rec)

    log_file = tmp_path / "logs" / "apk_hunter.log.jsonl"
    assert log_file.is_file()
    assert "AIzaSyDummySecretToken1234567890abcdefg" not in log_file.read_text(encoding="utf-8")

    health = obs.check_system_health()
    assert health["healthy"] is True
    assert health["status"] == "ready"
    assert health["database"]["ok"] is True


def test_build_integrity_manifest_detects_tampering(tmp_path: Path):
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    (bundle / "app.exe").write_bytes(b"MZ-binary")
    (bundle / "data.txt").write_text("ok", encoding="utf-8")

    manifest_path = bundle / "SHA256SUMS.json"
    entries = generate_manifest(bundle, manifest_path)
    assert len(entries) == 2

    ok, errs = verify_manifest(bundle, manifest_path)
    assert ok and not errs

    (bundle / "data.txt").write_text("tampered", encoding="utf-8")
    ok2, errs2 = verify_manifest(bundle, manifest_path)
    assert not ok2
    assert any("Checksum mismatch: data.txt" in e for e in errs2)
