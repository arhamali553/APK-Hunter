"""Extreme-scale, adaptive resource management, streaming, SQLite pagination,
resumable checkpoint, and throughput stress tests for APK Hunter.
"""

from __future__ import annotations

import csv
import io
import json
import os
import time
import zipfile
from pathlib import Path

import psutil
import pytest
from PySide6.QtCore import QModelIndex, QSettings
from PySide6.QtWidgets import QApplication

from app.analyzers.backend_analyzer import analyze_backend_file
from app.analyzers.source_analyzer import analyze_project_files, analyze_source_file
from app.core.file_utils import validate_project_archive, validate_upload
from app.core.findings_db import (
    clear_checkpoint,
    count_findings,
    get_scan_summary,
    iter_findings_stream,
    load_checkpoint_map,
    query_findings_page,
    save_checkpoint_batch,
    store_scan_findings,
)
from app.core.project_loader import discover_project_files, extract_project_archive
from app.core.reporting import ReportConfig, export_report
from app.core.resource_manager import (
    AdaptiveResourceManager,
    ResourceBudget,
    load_resource_budget,
    save_resource_budget,
)
from app.core import audit as _audit_mod
from app.core import findings_db as _fdb_mod
from app.core import resource_manager as _rm_mod
from app.gui.findings_view import FindingsTableModel
from app.gui.main_window import MainWindow
from app.gui.project_worker import ProjectScanWorker


@pytest.fixture(autouse=True)
def _isolated_scale_env(tmp_path: Path, monkeypatch):
    """Redirect QSettings and data-root storage to tmp_path so tests never touch real user config."""
    data_root = tmp_path / "data_root"
    budget_dir = tmp_path / "budget_cfg"
    db_dir = tmp_path / "db_cfg"
    qs_dir = tmp_path / "qsettings"
    for p in (data_root, budget_dir, db_dir, qs_dir):
        p.mkdir(parents=True, exist_ok=True)

    monkeypatch.setattr(_rm_mod, "_CUSTOM_BUDGET_DIR", budget_dir)
    monkeypatch.setattr(_fdb_mod, "_CUSTOM_DB_DIR", db_dir)
    _fdb_mod._INITIALIZED_PATHS.clear()
    audit_dir = data_root / "audit"
    audit_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(_audit_mod, "AUDIT_DIR", audit_dir)
    monkeypatch.setattr(_audit_mod, "_LOCK_FILE", audit_dir / ".audit.lock")

    for mod_name in (
        "app.core.app_paths",
        "app.core.findings_db",
        "app.core.resource_manager",
        "app.core.scan_history",
        "app.core.audit",
        "app.core.remediation",
        "app.core.incremental_cache",
        "app.core.false_positive_store",
        "app.core.scan_cache",
    ):
        try:
            mod = __import__(mod_name, fromlist=["get_data_root"])
            if hasattr(mod, "get_data_root"):
                monkeypatch.setattr(mod, "get_data_root", lambda dr=data_root: dr)
        except Exception:
            pass

    prev_fmt = QSettings.defaultFormat()
    QSettings.setDefaultFormat(QSettings.Format.IniFormat)
    QSettings.setPath(QSettings.Format.IniFormat, QSettings.Scope.UserScope, str(qs_dir))
    yield
    QSettings.setDefaultFormat(prev_fmt)


def test_adaptive_resource_manager_scaling_and_budgets(tmp_path: Path, monkeypatch):
    # Constrained system profile -> 1 worker & 256 KB chunks
    rm_low = AdaptiveResourceManager(ResourceBudget(memory_limit_mb=512, min_free_disk_mb=512))
    monkeypatch.setattr(
        rm_low,
        "snapshot",
        lambda: {
            "rss_mb": 140.0,
            "total_ram_mb": 4096.0,
            "avail_ram_mb": 350.0,
            "ram_percent": 91.0,
            "cpu_percent": 88.0,
            "cpu_count": 4,
            "free_disk_mb": 1024.0,
        },
    )
    assert rm_low.recommended_workers() == 1
    assert rm_low.recommended_chunk_bytes() == 256 * 1024
    assert rm_low.should_throttle() is True
    assert rm_low.check_budget()[0] is True

    # Low free disk triggers clean budget failure
    monkeypatch.setattr(
        rm_low,
        "snapshot",
        lambda: {
            "rss_mb": 140.0,
            "total_ram_mb": 4096.0,
            "avail_ram_mb": 1500.0,
            "ram_percent": 60.0,
            "cpu_percent": 20.0,
            "cpu_count": 4,
            "free_disk_mb": 120.0,
        },
    )
    ok, msg = rm_low.check_budget()
    assert ok is False and "disk space" in msg.lower()

    # Budget persistence roundtrip
    saved = save_resource_budget({"allow_large_uploads": True, "memory_limit_mb": 2048, "max_workers": 3})
    assert saved.allow_large_uploads is True
    reloaded = load_resource_budget()
    assert reloaded.allow_large_uploads is True
    assert reloaded.memory_limit_mb == 2048
    assert reloaded.max_workers == 3


def test_million_line_streaming_source_and_backend_files(tmp_path: Path):
    """Stream >1,000,000 synthetic lines (>30 MB) with bounded O(1) RAM overhead."""
    proc = psutil.Process(os.getpid())
    huge_py = tmp_path / "massive_api.py"
    line_unit = "val_item = 12345  # benign code line\n"
    line_count = 1_050_000
    with open(huge_py, "w", encoding="utf-8") as fh:
        # Write in 10k-line batches so test setup itself stays fast and O(1) RAM
        block = line_unit * 10_000
        for _ in range(line_count // 10_000):
            fh.write(block)
        fh.write('API_KEY = "sk_test_stream_million_line_secret"\n')
        fh.write('cursor.execute(f"SELECT * FROM accounts WHERE id={user_id}")\n')

    file_size = huge_py.stat().st_size
    assert file_size > 25 * 1024 * 1024

    # Default fixed 5 MB cap skips for backward compatibility, while adaptive/unlimited streams it
    assert analyze_source_file({"path": str(huge_py), "name": "massive_api.py"}) == []

    rss_before = proc.memory_info().rss / (1024 * 1024)
    t0 = time.perf_counter()
    src_f = analyze_source_file({"path": str(huge_py), "name": "massive_api.py"}, max_file_bytes=None)
    bak_f = analyze_backend_file({"path": str(huge_py), "name": "massive_api.py"}, max_file_bytes=None)
    dt = time.perf_counter() - t0
    rss_after = proc.memory_info().rss / (1024 * 1024)

    assert any(f["rule_id"] in ("SECRET001", "SQL001") for f in src_f)
    assert any(f["rule_id"] == "BSQL001" for f in bak_f)
    # Streaming should not spike RSS by more than the file size (O(1) memory)
    assert (rss_after - rss_before) < 60.0
    print(f"\n[BENCH 1M lines / {file_size / (1024 * 1024):.1f} MB] {dt:.2f}s | RSS delta={rss_after - rss_before:.2f} MB")


def test_nested_archives_directory_traversal_and_adaptive_large_archive(tmp_path: Path):
    # 1. Deeply nested project directory with bounded traversal + symlinks + skip dirs
    deep_root = tmp_path / "deep_project"
    cur = deep_root
    for d in range(10):
        cur = cur / f"layer_{d}"
    cur.mkdir(parents=True)
    (cur / "endpoint.py").write_text('DEBUG = True\n', encoding="utf-8")
    (deep_root / "node_modules").mkdir()
    (deep_root / "node_modules" / "ignored.js").write_text('eval(userInput)\n', encoding="utf-8")

    stats_ok: dict = {}
    discovered = discover_project_files(deep_root, max_depth=15, stats_out=stats_ok)
    assert len(discovered) == 1
    assert discovered[0]["name"].endswith("endpoint.py")

    stats_shallow: dict = {}
    shallow = discover_project_files(deep_root, max_depth=3, stats_out=stats_shallow)
    assert shallow == [] and stats_shallow["skipped_depth"] >= 1

    # 2. Nested ZIP bomb inside an outer valid ZIP must be rejected
    inner_buf = io.BytesIO()
    with zipfile.ZipFile(inner_buf, "w", compression=zipfile.ZIP_DEFLATED) as izf:
        izf.writestr("boom.txt", b"\x00" * (2 * 1024 * 1024))
    outer_bomb = tmp_path / "nested_bomb.zip"
    with zipfile.ZipFile(outer_bomb, "w") as ozf:
        ozf.writestr("nested.zip", inner_buf.getvalue())
    ok_bomb, msg_bomb = validate_project_archive(str(outer_bomb), adaptive=True)
    assert ok_bomb is False
    assert "ratio" in msg_bomb.lower() or "nested" in msg_bomb.lower()


def test_sqlite_findings_pagination_model_and_checkpoint_resume(tmp_path: Path):
    app = QApplication.instance()
    # Generate 1,600 synthetic findings -> verify SQLite pagination & QAbstractTableModel fetchMore
    many_findings = [
        {
            "id": f"SCALE-{i:05d}",
            "rule_id": "SQL001" if i % 2 == 0 else "SECRET001",
            "severity": "High" if i % 3 == 0 else "Medium",
            "title": f"Synthetic Finding #{i}",
            "affected_file": f"src/module_{i % 40}.py",
            "line_number": i + 1,
            "confidence": "Medium",
            "status": "Potential",
            "evidence": f"Evidence sample {i}",
        }
        for i in range(1600)
    ]

    sid = "DB-SCALE-TEST"
    stored = store_scan_findings(
        sid,
        many_findings,
        target="scale_proj",
        scan_mode="Standard Scan",
        total_files=40,
        processed_files=40,
    )
    assert stored["stored_findings"] == 1600
    assert count_findings(sid, search="Finding #123") >= 1
    assert get_scan_summary(sid)["total_findings"] == 1600

    rows_page, total_rows = query_findings_page(sid, offset=0, limit=250)
    assert total_rows == 1600 and len(rows_page) == 250

    model = FindingsTableModel()
    model.load_from_db(sid, page_size=250)
    assert model.is_virtual_db_mode() is True
    assert model.rowCount() == 250
    assert model.total_db_count() == 1600
    assert model.canFetchMore(QModelIndex()) is True

    while model.canFetchMore(QModelIndex()):
        model.fetchMore(QModelIndex())
        app.processEvents()
    assert model.rowCount() == 1600

    # Verify DB-backed checkpoint resume in ProjectScanWorker
    proj_zip = tmp_path / "resume_proj.zip"
    with zipfile.ZipFile(proj_zip, "w") as zf:
        for i in range(20):
            zf.writestr(f"pkg/file_{i}.py", f"DEBUG = True\nval = {i}\n")

    # Simulate partial checkpoint saved for the first 10 files before interruption
    inc_id = os.path.normcase(os.path.abspath(str(proj_zip)))
    # Run once to compute exact hashes, then test checkpoint reuse
    ext = extract_project_archive(str(proj_zip))
    assert ext["success"]
    from app.core.incremental_cache import compute_file_sha256

    cp_entries = []
    for f in ext["files"][:10]:
        cp_entries.append({
            "rel_path": f["name"],
            "sha256": compute_file_sha256(f["path"]),
            "file_size": f["size"],
            "source_findings": [{"id": f"CP-{f['name']}", "rule_id": "DEBUG001", "title": "Debug Mode Enabled", "severity": "Medium", "affected_file": f["name"], "line_number": 1}],
            "backend_findings": [],
        })
    import shutil
    shutil.rmtree(ext["project_dir"], ignore_errors=True)
    save_checkpoint_batch(inc_id, "project_standard_scan", cp_entries)
    assert len(load_checkpoint_map(inc_id, "project_standard_scan")) == 10

    worker = ProjectScanWorker(str(proj_zip), mode="Standard Scan")
    completed: list[dict] = []
    worker.scan_completed.connect(completed.append)
    worker.run()
    assert len(completed) == 1
    assert completed[0]["summary"]["resumed_checkpoint_hits"] == 10
    assert load_checkpoint_map(inc_id, "project_standard_scan") == {}
    clear_checkpoint(inc_id)


def test_parallel_project_benchmark_and_streaming_exports(tmp_path: Path):
    """Benchmark 400-file parallel directory scan + streaming 2,000-finding JSON/CSV/SARIF/PDF exports."""
    proc = psutil.Process(os.getpid())
    proj_dir = tmp_path / "big_repo"
    proj_dir.mkdir()
    for i in range(400):
        sub = proj_dir / f"svc_{i % 10}"
        sub.mkdir(exist_ok=True)
        (sub / f"handler_{i}.py").write_text(
            "def f(x):\n    return x\n" * 40 + 'cursor.execute(f"SELECT * FROM t WHERE id={x}")\n',
            encoding="utf-8",
        )

    files = discover_project_files(proj_dir)
    assert len(files) == 400

    t0 = time.perf_counter()
    res = analyze_project_files(files, parallel=True)
    dt_scan = time.perf_counter() - t0
    assert res["summary"]["files_analyzed"] == 400
    assert len(res["findings"]) >= 400

    # Expand to 2,000 findings in SQLite & export via streaming writers (empty in-memory list + db_scan_id)
    big_findings = list(res["findings"])
    idx = 0
    while len(big_findings) < 2000:
        src = dict(res["findings"][idx % len(res["findings"])])
        src["id"] = f"STRM-{len(big_findings):05d}"
        big_findings.append(src)
        idx += 1

    db_sid = "DB-EXPORT-BENCH"
    store_scan_findings(db_sid, big_findings, target="big_repo", scan_mode="Standard Scan")
    assert sum(1 for _ in iter_findings_stream(db_sid, batch_size=400)) == 2000

    sparse_result = {
        "success": True,
        "db_scan_id": db_sid,
        "findings": [],  # Force DB streaming iterator
        "summary": {"total_findings": 2000, "scan_duration": dt_scan},
        "metadata": {"file_name": "big_repo", "app_name": "Big Repo"},
    }

    rss_pre = proc.memory_info().rss / (1024 * 1024)
    t_exp0 = time.perf_counter()
    out_csv = export_report(sparse_result, tmp_path / "big.csv", ReportConfig(format="csv"))
    out_json = export_report(sparse_result, tmp_path / "big.json", ReportConfig(format="json"))
    out_sarif = export_report(sparse_result, tmp_path / "big.sarif", ReportConfig(format="sarif"))
    out_pdf = export_report(
        {**sparse_result, "findings": big_findings[:600]},
        tmp_path / "big.pdf",
        ReportConfig(format="pdf"),
    )
    dt_exp = time.perf_counter() - t_exp0
    rss_post = proc.memory_info().rss / (1024 * 1024)

    with open(out_csv, "r", encoding="utf-8-sig") as fh:
        csv_rows = list(csv.reader(fh))
    assert len(csv_rows) == 2001  # header + 2,000 findings

    parsed_json = json.loads(out_json.read_text(encoding="utf-8"))
    assert len(parsed_json["findings"]) == 2000
    assert parsed_json["summary"]["total_findings"] == 2000

    parsed_sarif = json.loads(out_sarif.read_text(encoding="utf-8"))
    assert len(parsed_sarif["runs"][0]["results"]) == 2000
    assert out_pdf.exists() and out_pdf.stat().st_size > 5000

    print(
        f"\n[BENCH 400-file parallel + 2000 streaming exports] scan={dt_scan:.2f}s | "
        f"exports={dt_exp:.2f}s | RSS={rss_post:.1f} MB (delta={rss_post - rss_pre:+.1f} MB)"
    )


def test_mainwindow_directory_load_adaptive_uploads_and_db_pagination(tmp_path: Path):
    app = QApplication.instance()
    proj_dir = tmp_path / "gui_dir_proj"
    proj_dir.mkdir()
    (proj_dir / "api.py").write_text('DEBUG = True\n', encoding="utf-8")

    # Enable adaptive large uploads via resource budget
    save_resource_budget({"allow_large_uploads": True, "memory_limit_mb": 2048})

    win = MainWindow(settings=QSettings(str(tmp_path / "scale_gui.ini"), QSettings.Format.IniFormat))
    try:
        assert win._validate_and_load_sb_dir(str(proj_dir)) is True
        assert win._sb_project_path == str(proj_dir.resolve())

        # Large finding batch (>500) activates paginated SQLite model in MainWindow
        db_sid = "DB-GUI-PAGED"
        rows = [
            {
                "id": f"GP-{i:04d}",
                "rule_id": "DEBUG001",
                "severity": "Medium",
                "title": f"Paged Finding {i}",
                "affected_file": "api.py",
                "line_number": i + 1,
                "confidence": "Medium",
                "status": "Potential",
            }
            for i in range(650)
        ]
        store_scan_findings(db_sid, rows, target="api.py", scan_mode="Standard Scan")
        win._on_sb_scan_completed({
            "success": True,
            "canceled": False,
            "db_scan_id": db_sid,
            "findings": rows,
            "summary": {"total_findings": 650, "severity_counts": {"Medium": 650}, "scan_duration": 0.5},
            "metadata": {"file_name": "api.py", "app_name": "Source / Backend Analysis", "input_type": "project_directory"},
            "input_type": "project_directory",
        })
        app.processEvents()
        assert win._sb_findings_model.is_virtual_db_mode() is True
        assert win._sb_findings_model.rowCount() == 250
        assert win._sb_findings_model.total_db_count() == 650
    finally:
        win.close()
