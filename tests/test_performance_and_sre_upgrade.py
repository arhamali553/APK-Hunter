"""Performance, caching, encrypted backup/restore, temp retention, and SRE observability tests."""

from __future__ import annotations

import os
import sqlite3
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from app.core import file_utils as fu
from app.core import findings_db as fdb
from app.core import observability as obs
from app.core import scan_cache as sc


def test_cache_stampede_prevention_and_hit_ratio(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(sc, "_cache_dir", lambda: tmp_path)
    calls = 0
    calls_lock = threading.Lock()

    def _expensive():
        nonlocal calls
        with calls_lock:
            calls += 1
        time.sleep(0.05)
        return {"success": True, "findings": [{"id": "F-1"}], "summary": {"total_findings": 1}}

    sha = "a" * 64
    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(lambda _: sc.get_or_compute_cached_result(sha, "quick", _expensive), range(6)))

    assert calls == 1
    assert all(r["success"] is True for r in results)
    stats = sc.get_cache_stats()
    assert stats["writes"] >= 1
    assert stats["hits"] >= 5 or stats["coalesced"] >= 1
    assert stats["hit_ratio"] > 0.0


def test_encrypted_backup_restore_and_daily_retention(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(fdb, "_CUSTOM_DB_DIR", tmp_path / "db")
    bak_dir = tmp_path / "backups"

    fdb.store_scan_findings(
        "SCAN-ENC-1",
        target="secret.apk",
        project_identity="apk:com.secret",
        scan_mode="Standard Scan",
        findings=[{"id": "F-ENC-1", "title": "Encrypted Test", "severity": "Critical", "affected_file": "a.java"}],
    )

    info = fdb.backup_database(bak_dir, encryption_passphrase="correct-horse-battery-staple")
    assert info["encrypted"] is True
    assert info["verified"] is True
    enc_path = Path(info["backup_path"])
    assert enc_path.suffix == ".enc"
    # Raw file must not contain plaintext SQLite magic
    assert not enc_path.read_bytes().startswith(b"SQLite format 3\x00")

    # Wrong passphrase fails closed
    with pytest.raises(Exception):
        fdb.restore_database(enc_path, encryption_passphrase="wrong-passphrase")

    # Overwrite DB then restore from encrypted backup
    fdb.store_scan_findings(
        "SCAN-ENC-2",
        target="other.apk",
        project_identity="apk:com.other",
        scan_mode="Quick Scan",
        findings=[{"id": "F-ENC-2", "title": "Other", "severity": "Low", "affected_file": "b.java"}],
    )
    assert fdb.count_findings("SCAN-ENC-2") == 1

    res = fdb.restore_database(
        enc_path,
        expected_sha256=info["sha256"],
        encryption_passphrase="correct-horse-battery-staple",
    )
    assert res["restored"] is True
    assert fdb.count_findings("SCAN-ENC-1") == 1
    assert fdb.count_findings("SCAN-ENC-2") == 0

    # Daily backup + retention pruning (create 3 dummy old backups, keep max_backups=2)
    for i in range(3):
        old_bak = bak_dir / f"findings_backup_2020010{i}_000000_{i}.sqlite"
        old_bak.write_bytes(b"dummy")
        os.utime(old_bak, (1577836800 + i, 1577836800 + i))

    daily = fdb.ensure_daily_backup(bak_dir, retention_days=7, max_backups=2)
    assert daily["pruned"] >= 2


def test_expired_temp_dir_cleanup(tmp_path: Path):
    old_dir = tmp_path / "apk_hunter_project_old"
    fresh_dir = tmp_path / "apk_hunter_project_fresh"
    other_dir = tmp_path / "unrelated_dir"
    for d in (old_dir, fresh_dir, other_dir):
        d.mkdir()
        (d / "file.txt").write_text("x", encoding="utf-8")

    old_ts = time.time() - 7200
    os.utime(old_dir, (old_ts, old_ts))

    removed = fu.cleanup_expired_temp_dirs(prefix="apk_hunter_project_", max_age_seconds=3600, temp_root=str(tmp_path))
    assert removed == 1
    assert not old_dir.exists()
    assert fresh_dir.exists()
    assert other_dir.exists()


def test_sqlite_indexed_query_performance_and_observability(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(fdb, "_CUSTOM_DB_DIR", tmp_path / "db")
    monkeypatch.setattr(obs, "_CUSTOM_LOG_DIR", tmp_path / "logs")

    findings = [
        {
            "id": f"F-{i:05d}",
            "rule_id": f"RULE-{i % 20}",
            "title": f"Synthetic Finding {i}",
            "severity": ("Critical", "High", "Medium", "Low", "Informational")[i % 5],
            "confidence": ("High", "Medium", "Low")[i % 3],
            "affected_file": f"src/module_{i % 50}.py",
            "line_number": (i % 200) + 1,
        }
        for i in range(5000)
    ]
    fdb.store_scan_findings(
        "SCAN-PERF-5K",
        target="perf.zip",
        project_identity="project:zip:perf.zip",
        scan_mode="Standard Scan",
        findings=findings,
    )

    # Verify query plan uses our covering index
    db_file = (tmp_path / "db" / "findings.sqlite")
    conn = sqlite3.connect(str(db_file))
    try:
        plan = conn.execute(
            "EXPLAIN QUERY PLAN SELECT payload_json FROM findings WHERE scan_id = ? "
            "ORDER BY severity_rank ASC, row_id ASC LIMIT 250 OFFSET 0",
            ("SCAN-PERF-5K",),
        ).fetchall()
        plan_text = " ".join(str(r) for r in plan)
        assert "idx_findings_scan_sev" in plan_text
    finally:
        conn.close()

    # Measure p50 / p95 / p99 paginated query latency across 25 queries
    for i in range(25):
        t0 = time.perf_counter()
        rows, total = fdb.query_findings_page("SCAN-PERF-5K", offset=(i % 10) * 250, limit=250)
        ms = (time.perf_counter() - t0) * 1000.0
        obs.record_latency("findings_query_page", ms)
        assert total == 5000
        assert len(rows) == 250

    rec = obs.log_app_event("perf_benchmark_done", correlation_id="corr-12345")
    assert rec["correlation_id"] == "corr-12345"

    snap = obs.get_observability_snapshot()
    lat = snap["latencies"]["findings_query_page"]
    print(f"5k_query_latency p50={lat['p50_ms']}ms p95={lat['p95_ms']}ms p99={lat['p99_ms']}ms")
    assert lat["p95_ms"] < 250.0
