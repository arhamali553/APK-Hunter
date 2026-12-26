"""Phase 7 tests: Performance profiling, memory bounds, incremental scanning, cache reliability, and error recovery."""

from __future__ import annotations

import gc
import os
import pathlib
import sys
import time
import zipfile
from unittest.mock import patch

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

_ROOT = pathlib.Path(__file__).parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from PySide6.QtCore import QSettings
from PySide6.QtWidgets import QApplication

from app.analyzers.source_analyzer import analyze_source_file
from app.core import incremental_cache, scan_cache
from app.core.false_positive_store import _invalidate_cache
from app.core.performance import PerformanceTracker
from app.core.project_loader import extract_project_archive
from app.core.scan_history import load_scan_history
from app.gui.main_window import MainWindow
from app.gui.project_worker import ProjectScanWorker


def _app() -> QApplication:
    return QApplication.instance() or QApplication(sys.argv)


@pytest.fixture(autouse=True)
def _isolate_dirs(tmp_path, monkeypatch):
    cache_dir = tmp_path / "cache"
    inc_dir = cache_dir / "incremental"
    hist_dir = tmp_path / "history"
    fp_dir = tmp_path / "fp"
    for d in (cache_dir, inc_dir, hist_dir, fp_dir):
        d.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr("app.core.scan_cache._cache_dir", lambda: cache_dir)
    monkeypatch.setattr("app.core.incremental_cache._inc_dir", lambda: inc_dir)
    monkeypatch.setattr("app.core.scan_history._history_dir", lambda: hist_dir)
    monkeypatch.setattr("app.core.false_positive_store._store_dir", lambda: fp_dir)
    _invalidate_cache()
    yield
    app = QApplication.instance()
    if app is not None:
        app.sendPostedEvents()
        app.processEvents()
    gc.collect()


def _run_project_worker(zip_path: pathlib.Path) -> tuple[list[dict], list[str]]:
    worker = ProjectScanWorker(str(zip_path), mode="Standard Scan")
    completed: list[dict] = []
    failed: list[str] = []
    worker.scan_completed.connect(completed.append)
    worker.scan_failed.connect(failed.append)
    worker.run()
    return completed, failed


def test_performance_tracker_metrics_and_disabled_mode():
    t_off = PerformanceTracker(enabled=False)
    t_off.start("stage_a")
    t_off.stop("stage_a")
    assert t_off.all_timings() == {}

    t_on = PerformanceTracker(enabled=True)
    t_on.start("stage_a")
    time.sleep(0.01)
    dur = t_on.stop("stage_a")
    assert dur >= 0.0
    t_on.increment("cache_hits", 2)
    t_on.set_metric("files_processed", 10)
    m = t_on.all_metrics()
    assert m["cache_hits"] == 2
    assert m["files_processed"] == 10
    assert "PEAK MEM" in t_on.summary()


def test_large_archive_and_large_individual_file(tmp_path):
    # 1. Large 3.5 MB individual source file streamed cleanly
    big_file = tmp_path / "big_module.py"
    padding = "# benign comment line for streaming memory test\n" * 60000  # ~2.9 MB
    big_file.write_text(padding + 'API_KEY = "sk-largefile123456"\n', encoding="utf-8")
    findings = analyze_source_file({"path": str(big_file), "name": "big_module.py"})
    assert any(f["rule_id"] == "SECRET001" for f in findings)

    # > 5 MB file safely skipped without OOM
    oversized = tmp_path / "huge.py"
    oversized.write_bytes(b"a" * (5 * 1024 * 1024 + 100))
    assert analyze_source_file({"path": str(oversized), "name": "huge.py"}) == []

    # 2. Large 300-file project archive
    zp = tmp_path / "large_proj.zip"
    with zipfile.ZipFile(zp, "w") as zf:
        for i in range(299):
            zf.writestr(f"pkg/mod_{i}.py", f"def fn_{i}():\n    return {i}\n")
        zf.writestr("pkg/vuln.py", 'DEBUG = True\n')

    completed, failed = _run_project_worker(zp)
    assert not failed and len(completed) == 1
    res = completed[0]
    assert res["summary"]["files_analyzed"] == 300
    assert res["summary"]["cache_misses"] == 300
    assert any(f["rule_id"] == "DEBUG001" for f in res["findings"])


def test_incremental_scanning_modify_delete_rename_and_cache_hit(tmp_path):
    zp = tmp_path / "inc_proj.zip"
    with zipfile.ZipFile(zp, "w") as zf:
        for i in range(20):
            zf.writestr(f"src/file_{i}.py", f"x = {i}\n")
        zf.writestr("src/keep_vuln.py", 'DEBUG = True\n')
        zf.writestr("src/delete_me.py", 'API_KEY = "sk-deleted999999"\n')

    # Scan 1: cold cache
    c1, _ = _run_project_worker(zp)
    r1 = c1[0]
    assert r1["cache_hit"] is False
    assert r1["summary"]["cache_misses"] == 22
    keep_id_1 = next(f["id"] for f in r1["findings"] if f["affected_file"] == "src/keep_vuln.py")

    # Scan 2: identical ZIP -> whole-archive cache hit
    c2, _ = _run_project_worker(zp)
    assert c2[0]["cache_hit"] is True

    # Scan 3: modify 1 file, delete 1 file, rename 1 file -> incremental cache hits on unchanged files
    with zipfile.ZipFile(zp, "w") as zf:
        for i in range(19):
            zf.writestr(f"src/file_{i}.py", f"x = {i}\n")
        zf.writestr("src/file_19_renamed.py", "x = 19\n")
        zf.writestr("src/keep_vuln.py", 'DEBUG = True\n')
        zf.writestr("src/new_vuln.py", 'import requests\nrequests.get("http://a.test", verify=False)\n')

    c3, _ = _run_project_worker(zp)
    r3 = c3[0]
    assert r3["cache_hit"] is False
    assert r3["summary"]["cache_hits"] == 20   # 19 unchanged + keep_vuln.py
    assert r3["summary"]["cache_misses"] == 2   # file_19_renamed.py + new_vuln.py
    keep_id_3 = next(f["id"] for f in r3["findings"] if f["affected_file"] == "src/keep_vuln.py")
    assert keep_id_3 == keep_id_1
    assert not any(f["affected_file"] == "src/delete_me.py" for f in r3["findings"])
    assert any(f["affected_file"] == "src/new_vuln.py" for f in r3["findings"])


def test_cache_invalidation_corruption_recovery_and_bounds(tmp_path):
    # Corrupt whole-archive cache file recovers cleanly
    bad_cache = scan_cache._cache_path("deadbeef" * 8, "quick")
    bad_cache.write_text("{corrupt json", encoding="utf-8")
    assert scan_cache.load_cached_result("deadbeef" * 8, "quick") is None
    assert not bad_cache.exists()

    # Corrupt incremental index recovers cleanly
    bad_inc = incremental_cache._inc_dir() / incremental_cache._project_key("demo.zip")
    bad_inc.write_text("not-json", encoding="utf-8")
    assert incremental_cache.load_project_index("demo.zip") == {}

    # Version bump invalidates cache
    assert scan_cache.save_cached_result("a" * 64, "quick", {"success": True, "findings": []}) is True
    assert scan_cache.load_cached_result("a" * 64, "quick") is not None
    with patch.object(scan_cache, "RULE_VERSION", "2.0.0"):
        assert scan_cache.load_cached_result("a" * 64, "quick") is None

    # Cache bounds eviction
    with patch.object(scan_cache, "MAX_CACHE_ENTRIES", 3):
        for i in range(5):
            scan_cache.save_cached_result(f"{i:064x}", "quick", {"success": True, "findings": [], "n": i})
        files = list(scan_cache._cache_dir().glob("*.json"))
        assert len(files) <= 3


def test_cancellation_analyzer_exception_and_history_integrity(tmp_path):
    # 1. Cancellation during archive extraction cleans up and does not cache/record history
    zp = tmp_path / "cancel_proj.zip"
    with zipfile.ZipFile(zp, "w") as zf:
        for i in range(10):
            zf.writestr(f"f_{i}.py", "DEBUG = True\n")

    ext_res = extract_project_archive(str(zp), cancel_check=lambda: True)
    assert ext_res["success"] is False
    assert "cancelled" in ext_res["error"].lower()

    worker = ProjectScanWorker(str(zp), mode="Standard Scan")
    completed: list[dict] = []
    failed: list[str] = []
    worker.scan_completed.connect(completed.append)
    worker.scan_failed.connect(failed.append)
    worker.request_cancel()
    worker.run()
    assert completed == []
    assert len(failed) == 1
    assert load_scan_history() == []

    # 2. One bad file exception in source analyzer does not crash entire project scan
    call_count = 0
    orig_analyze = analyze_source_file

    def _flaky_analyze(file_info):
        nonlocal call_count
        call_count += 1
        if call_count == 1:
            raise OSError("Simulated read fault")
        return orig_analyze(file_info)

    with patch("app.analyzers.source_analyzer.analyze_source_file", side_effect=_flaky_analyze):
        comp2, fail2 = _run_project_worker(zp)
    assert not fail2 and len(comp2) == 1
    assert comp2[0]["summary"]["files_failed"] >= 1
    assert len(comp2[0]["findings"]) > 0


def test_different_projects_same_basename_never_share_incremental_cache(tmp_path):
    dir_a = tmp_path / "client_a"
    dir_b = tmp_path / "client_b"
    dir_a.mkdir()
    dir_b.mkdir()
    zip_a = dir_a / "app.zip"
    zip_b = dir_b / "app.zip"

    with zipfile.ZipFile(zip_a, "w") as zf:
        zf.writestr("shared.py", 'DEBUG = True\n')
    with zipfile.ZipFile(zip_b, "w") as zf:
        zf.writestr("shared.py", 'DEBUG = True\n')
        zf.writestr("extra.py", 'x = 1\n')

    comp_a, _ = _run_project_worker(zip_a)
    assert comp_a[0]["summary"]["cache_misses"] == 1

    # Different directory, same basename "app.zip" -> must NOT reuse client_a's incremental cache
    comp_b, _ = _run_project_worker(zip_b)
    assert comp_b[0]["summary"]["cache_hits"] == 0
    assert comp_b[0]["summary"]["cache_misses"] == 2


def test_concurrent_cache_writes_and_restart_persistence():
    import hashlib
    import threading

    errors: list[Exception] = []

    def _writer(idx: int) -> None:
        try:
            digest = hashlib.sha256(f"item-{idx}".encode()).hexdigest()
            scan_cache.save_cached_result(digest, "quick", {"success": True, "findings": [], "idx": idx})
            incremental_cache.save_project_index(f"proj_{idx}.zip", {
                "a.py": {"sha256": digest, "size": 10, "source_findings": [], "backend_findings": []}
            })
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=_writer, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=5)

    assert errors == []
    d3 = hashlib.sha256(b"item-3").hexdigest()
    assert scan_cache.load_cached_result(d3, "quick")["idx"] == 3
    idx_data = incremental_cache.load_project_index("proj_3.zip")
    assert "a.py" in idx_data


def test_mid_scan_cancellation_and_window_close_during_project_scan(tmp_path):
    from PySide6.QtCore import QThread

    zp = tmp_path / "mid_cancel.zip"
    with zipfile.ZipFile(zp, "w") as zf:
        for i in range(15):
            zf.writestr(f"m_{i}.py", "DEBUG = True\n")

    # 1. Cancel mid-loop after 2 files -> stops processing remaining files
    worker = ProjectScanWorker(str(zp), mode="Standard Scan")
    processed = 0
    orig_analyze = analyze_source_file

    def _cancel_after_two(file_info):
        nonlocal processed
        processed += 1
        if processed >= 2:
            worker.request_cancel()
        return orig_analyze(file_info)

    completed: list[dict] = []
    failed: list[str] = []
    worker.scan_completed.connect(completed.append)
    worker.scan_failed.connect(failed.append)
    with patch("app.analyzers.source_analyzer.analyze_source_file", side_effect=_cancel_after_two):
        worker.run()

    assert processed == 2
    assert completed == []
    assert len(failed) == 1
    assert load_scan_history() == []

    # 2. Window close while ProjectScanWorker is running on QThread
    _app()
    s = QSettings(str(tmp_path / "p7_close.ini"), QSettings.Format.IniFormat)
    win = MainWindow(settings=s)
    win.show()

    t = QThread()
    w = ProjectScanWorker(str(zp), mode="Standard Scan")
    w.moveToThread(t)
    t.started.connect(w.run)
    w.finished.connect(t.quit)
    w.finished.connect(w.deleteLater)
    t.finished.connect(win._on_scan_thread_done)
    t.finished.connect(t.deleteLater)
    win._scan_thread = t
    win._scan_worker = w
    t.start()

    assert win.close() is True
    assert win._scan_thread is None


