"""Regression test suite for all P0, P1, and P3 Extreme-Scale Audit findings."""

from __future__ import annotations

import csv
import io
import json
import os
import sqlite3
import stat
import struct
import sys
import threading
import time
import types
import zipfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from PySide6.QtCore import QModelIndex, QSettings, Qt
from PySide6.QtWidgets import QApplication

from app.analyzers import source_analyzer as sa_mod
from app.analyzers.source_analyzer import analyze_project_files
from app.core import audit as audit_mod
from app.core import findings_db as fdb_mod
from app.core import resource_manager as rm_mod
from app.core.audit import get_recent_events
from app.core.file_utils import validate_project_archive
from app.core.malware_scanner import run_protection_scan, scan_file_for_malware
from app.core.project_loader import extract_project_archive
from app.core.remediation import load_remediation_store, upsert_remediation_status
from app.core.reporting import ReportConfig, export_report
from app.core.resource_manager import AdaptiveResourceManager, ResourceBudget
from app.core.scan_history import load_scan_history
from app.engine.deep_scan import run_deep_scan
from app.gui.findings_view import FindingsFilterProxyModel, FindingsTableModel
from app.gui.main_window import MainWindow
from app.gui.project_worker import ProjectScanWorker
from app.gui.workers import ExportWorker, ScanWorker


@pytest.fixture(autouse=True)
def _isolated_remediation_env(tmp_path: Path, monkeypatch):
    """Isolate all data roots, DB dirs, budget dirs, and QSettings to tmp_path."""
    data_root = tmp_path / "data_root"
    budget_dir = tmp_path / "budget_cfg"
    db_dir = tmp_path / "db_cfg"
    qs_dir = tmp_path / "qsettings"
    for d in (data_root, budget_dir, db_dir, qs_dir):
        d.mkdir(parents=True, exist_ok=True)

    monkeypatch.setattr(rm_mod, "_CUSTOM_BUDGET_DIR", budget_dir)
    monkeypatch.setattr(fdb_mod, "_CUSTOM_DB_DIR", db_dir)
    fdb_mod._INITIALIZED_PATHS.clear()
    audit_dir = data_root / "audit"
    audit_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(audit_mod, "AUDIT_DIR", audit_dir)
    monkeypatch.setattr(audit_mod, "_LOCK_FILE", audit_dir / ".audit.lock")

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
        "app.core.malware_protection",
        "app.core.workspace",
        "app.core.policy",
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


def _qt_app() -> QApplication:
    return QApplication.instance() or QApplication([])


# ---------------------------------------------------------------------------
# P0-1: Partial / Failed / Skipped scans must never mark Complete or Verified Fixed
# ---------------------------------------------------------------------------

def test_p0_1_partial_failed_scan_history_audit_and_verification(tmp_path: Path):
    app = _qt_app()
    proj_id = "project:dir:demo_proj"
    # Seed open finding in remediation store
    finding_seed = {
        "id": "F-REM-001",
        "rule_id": "SECRET001",
        "title": "Hardcoded Secret",
        "severity": "High",
        "affected_file": "config.py",
        "line_number": 5,
        "evidence": "SECRET = 'xxxx'",
    }
    upsert_remediation_status(
        finding_seed,
        "Open",
        project_identity=proj_id,
    )

    win = MainWindow(settings=QSettings(str(tmp_path / "p01.ini"), QSettings.Format.IniFormat))
    try:
        win._project_path = str(tmp_path / "demo_proj")
        win._scan_mode = "Standard Scan"
        win._audit_logging_enabled = True

        partial_res = {
            "success": True,
            "canceled": False,
            "partial": True,
            "scan_mode": "Standard Scan",
            "project_identity": proj_id,
            "project_path": str(tmp_path / "demo_proj"),
            "input_type": "project_directory",
            "findings": [],  # Pretend finding disappeared because files were skipped
            "summary": {
                "total_findings": 0,
                "severity_counts": {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Informational": 0},
                "scan_duration": 0.4,
                "files_analyzed": 1,
                "files_failed": 1,
                "files_skipped": 5,
                "partial": True,
                "warnings": ["Memory budget exceeded"],
            },
            "metadata": {"package_name": "demo_proj", "file_name": "demo_proj", "input_type": "project_directory"},
        }
        win._on_scan_completed(partial_res)
        app.processEvents()

        # _scan_history & persistent scan history must record "Partial", NOT "Complete"/"Completed"
        assert win._scan_history and win._scan_history[0][4] == "Partial"
        hist = load_scan_history()
        assert hist and hist[0]["status"] == "Partial"

        # Audit log must record Partial status
        audit_rows = get_recent_events(limit=20)
        scan_events = [e for e in audit_rows if e.get("event") == "scan_completed"]
        assert scan_events and scan_events[0].get("status") == "Partial"
        assert scan_events[0].get("partial") is True

        # Remediation store must NOT falsely mark F-REM-001 as Verified Fixed
        rec = load_remediation_store()["records"]["F-REM-001"]
        assert rec.get("verification_state") == "Unable to Verify"

        # Same guard in _on_sb_scan_completed
        win._sb_project_path = str(tmp_path / "demo_proj")
        win._on_sb_scan_completed(dict(partial_res))
        app.processEvents()
        hist2 = load_scan_history()
        assert hist2[0]["status"] == "Partial"
        rec2 = load_remediation_store()["records"]["F-REM-001"]
        assert rec2.get("verification_state") == "Unable to Verify"
    finally:
        win.close()


# ---------------------------------------------------------------------------
# P0-2: Failed files must never be cached/checkpointed as clean
# ---------------------------------------------------------------------------

def test_p0_2_failed_file_never_cached_or_checkpointed_clean(tmp_path: Path, monkeypatch):
    _qt_app()
    proj = tmp_path / "proj_fail"
    proj.mkdir()
    for i in range(4):
        (proj / f"f{i}.py").write_text('API_KEY = "sk_test_1234567890abcdef"\n', encoding="utf-8")

    monkeypatch.setattr(rm_mod, "load_resource_budget", lambda: ResourceBudget(max_workers=1))

    orig_analyze = sa_mod.analyze_source_file

    def flaky_analyze(finfo, *a, **kw):
        if Path(finfo["path"]).name == "f1.py":
            raise OSError("transient read lock")
        return orig_analyze(finfo, *a, **kw)

    with patch("app.analyzers.source_analyzer.analyze_source_file", side_effect=flaky_analyze):
        w1 = ProjectScanWorker(str(proj), mode="Standard Scan", resume_checkpoint=True)
        out1: list[dict] = []
        w1.scan_completed.connect(out1.append)
        w1.run()

    r1 = out1[0]
    assert r1["partial"] is True
    assert r1["summary"]["files_failed"] == 1
    assert len(r1["findings"]) == 7  # 3 Source + 4 Backend (f1 source failed)

    # Second run without fault injection: f1.py must be retried (only 3 cache hits) and yield missing finding
    w2 = ProjectScanWorker(str(proj), mode="Standard Scan", resume_checkpoint=True)
    out2: list[dict] = []
    w2.scan_completed.connect(out2.append)
    w2.run()

    r2 = out2[0]
    assert r2["partial"] is False
    assert r2["summary"]["files_failed"] == 0
    assert r2["summary"]["cache_hits"] == 3
    assert len(r2["findings"]) == 8  # 4 Source + 4 Backend (f1 source recovered)


# ---------------------------------------------------------------------------
# P0-3: Nested ZIP >16MB, symlinks, encrypted entries, cumulative extraction limits
# ---------------------------------------------------------------------------

def test_p0_3_archive_security_nested_over_16mb_symlink_encrypted_and_limits(tmp_path: Path):
    # 1. Nested >16 MB ZIP containing unsafe traversal "../evil.py" must be rejected
    inner_buf = io.BytesIO()
    with zipfile.ZipFile(inner_buf, "w", compression=zipfile.ZIP_STORED) as izf:
        izf.writestr("../evil.py", b"SECRET = '12345'\n")
        izf.writestr("pad.bin", os.urandom(17 * 1024 * 1024))
    outer_zip = tmp_path / "nested17mb.zip"
    with zipfile.ZipFile(outer_zip, "w", compression=zipfile.ZIP_STORED) as ozf:
        ozf.writestr("inner.zip", inner_buf.getvalue())

    ok_17, err_17 = validate_project_archive(outer_zip, max_nesting_depth=3, max_archive_bytes=64 * 1024 * 1024)
    assert ok_17 is False and "traversal" in err_17.lower()

    # 2. Nested >9 MB archive exceeding max_nesting_depth=2 must be rejected
    d3 = io.BytesIO()
    with zipfile.ZipFile(d3, "w", compression=zipfile.ZIP_STORED) as z3:
        z3.writestr("a.py", b"x = 1\n")
    d2 = io.BytesIO()
    with zipfile.ZipFile(d2, "w", compression=zipfile.ZIP_STORED) as z2:
        z2.writestr("deep.zip", d3.getvalue())
        z2.writestr("pad.bin", os.urandom(9 * 1024 * 1024))
    d1_zip = tmp_path / "nested_depth.zip"
    with zipfile.ZipFile(d1_zip, "w", compression=zipfile.ZIP_STORED) as z1:
        z1.writestr("mid.zip", d2.getvalue())
    ok_d, err_d = validate_project_archive(d1_zip, max_nesting_depth=2, max_archive_bytes=64 * 1024 * 1024)
    assert ok_d is False and "nesting" in err_d.lower()

    # 3. Encrypted ZIP entry (real ZIP flag_bits |= 0x1 in local & central headers) is rejected cleanly
    enc_zip = tmp_path / "enc.zip"
    ebuf = io.BytesIO()
    with zipfile.ZipFile(ebuf, "w") as ezf:
        ezf.writestr("app.py", b"dummy")
    edata = bytearray(ebuf.getvalue())
    lfh_pos = edata.find(b"PK\x03\x04")
    cd_pos = edata.find(b"PK\x01\x02")
    struct.pack_into("<H", edata, lfh_pos + 6, struct.unpack_from("<H", edata, lfh_pos + 6)[0] | 0x1)
    struct.pack_into("<H", edata, cd_pos + 8, struct.unpack_from("<H", edata, cd_pos + 8)[0] | 0x1)
    enc_zip.write_bytes(bytes(edata))
    ok_e, err_e = validate_project_archive(enc_zip)
    assert ok_e is False and "encrypted" in err_e.lower()
    ext_enc = extract_project_archive(enc_zip, tmp_path / "ext_enc")
    assert ext_enc["success"] is False and "encrypted" in ext_enc["error"].lower()

    # 4. Symlinks are skipped safely and never created on disk
    sym_zip = tmp_path / "sym.zip"
    with zipfile.ZipFile(sym_zip, "w") as szf:
        zi = zipfile.ZipInfo("evil_link.py")
        zi.create_system = 3
        zi.external_attr = (stat.S_IFLNK | 0o777) << 16
        szf.writestr(zi, "../../outside.py")
        szf.writestr("safe.py", b"x = 1\n")
    ext_dir = tmp_path / "ext_sym"
    res_sym = extract_project_archive(sym_zip, ext_dir)
    assert res_sym["success"] is True
    assert len(res_sym["files"]) == 1
    assert not (ext_dir / "evil_link.py").exists()

    # 5. Multi-entry cumulative extraction exceeding max_archive_bytes fails cleanly without leaving files
    over_zip = tmp_path / "over_limit.zip"
    with zipfile.ZipFile(over_zip, "w", compression=zipfile.ZIP_STORED) as ozf:
        for i in range(6):
            ozf.writestr(f"src/m{i}.py", b"# " + (b"X" * (250 * 1024)))
    dest_over = tmp_path / "dest_over"
    res_over = extract_project_archive(
        over_zip,
        dest_over,
        max_archive_bytes=1024 * 1024,
        max_source_file_size=512 * 1024,
    )
    assert res_over["success"] is False
    assert "size limit" in res_over["error"].lower() or "1 mb limit" in res_over["error"].lower()
    assert not (dest_over / "src" / "m5.py").exists()


# ---------------------------------------------------------------------------
# P0-4: DB-backed search, sorting, pagination & counts across 1,200+ rows
# ---------------------------------------------------------------------------

def test_p0_4_db_backed_search_sorting_pagination_and_counts_1200_rows(tmp_path: Path):
    app = _qt_app()
    big_findings = [
        {
            "id": f"F-{i:04d}",
            "rule_id": "SQL001",
            "title": ("ZZZ Priority Alert" if i == 1199 else f"Finding {i:04d}") + (" NEEDLE_TARGET" if i == 400 else ""),
            "severity": "High" if i % 2 == 0 else "Low",
            "confidence": "High",
            "affected_file": f"src/mod_{i:04d}.py",
            "line_number": i + 1,
            "evidence": f"EVIDENCE_MARKER_{i}",
            "status": "Potential",
        }
        for i in range(1200)
    ]
    sid = "DB-P04-1200"
    fdb_mod.store_scan_findings(sid, big_findings, target="repo", scan_mode="Standard Scan")

    model = FindingsTableModel()
    model.load_from_db(sid, page_size=250)
    proxy = FindingsFilterProxyModel()
    proxy.setSourceModel(model)

    assert model.total_unfiltered_db_count() == 1200
    assert model.rowCount() == 250

    # Locate finding #400 outside initial 250-row page
    proxy.set_search_text("NEEDLE_TARGET")
    assert proxy.rowCount() == 1
    assert model.total_db_count() == 1
    assert model.total_unfiltered_db_count() == 1200
    found_item = model.finding_at(0)
    assert found_item is not None and found_item["id"] == "F-0400"

    # Search evidence text from payload_json
    proxy.set_search_text("EVIDENCE_MARKER_1150")
    assert proxy.rowCount() == 1
    assert model.finding_at(0)["id"] == "F-1150"

    # Clear filter and sort descending by Finding title (column 2) -> F-1199 "ZZZ Priority Alert" first
    proxy.set_search_text("")
    assert model.total_db_count() == 1200
    assert model.rowCount() == 250
    proxy.sort(2, Qt.SortOrder.DescendingOrder)
    assert model.finding_at(0)["id"] == "F-1199"

    # Pagination still works after sort change
    while model.canFetchMore(QModelIndex()):
        model.fetchMore(QModelIndex())
    assert model.rowCount() == 1200

    # Verify MainWindow shows full DB counts cleanly
    win = MainWindow(settings=QSettings(str(tmp_path / "p04_mw.ini"), QSettings.Format.IniFormat))
    try:
        win._on_sb_scan_completed({
            "success": True,
            "canceled": False,
            "db_scan_id": sid,
            "findings_in_db": True,
            "findings": [],
            "summary": {"total_findings": 1200, "severity_counts": {"High": 600, "Low": 600}, "scan_duration": 0.2},
            "metadata": {"file_name": "repo", "app_name": "Source / Backend Analysis"},
        })
        app.processEvents()
        assert "1200 findings detected" in win._sb_findings_count.text()
        win._sb_findings_search.setText("NEEDLE_TARGET")
        app.processEvents()
        assert "1 of 1200 findings shown" in win._sb_findings_count.text()
        assert win._sb_findings_proxy.rowCount() == 1
    finally:
        win.close()


# ---------------------------------------------------------------------------
# P0-5: Sparse DB-backed HTML/PDF/JSON/CSV/SARIF exports with 1,200+ rows
# ---------------------------------------------------------------------------

def test_p0_5_sparse_db_exports_all_5_formats_1200_findings(tmp_path: Path):
    big_findings = [
        {
            "id": f"F-{i:04d}",
            "rule_id": "SECRET001" if i % 2 == 0 else "BENV001",
            "title": f"Finding {i:04d}" + (" NEEDLE_REPORT" if i == 400 else ""),
            "severity": "High",
            "confidence": "High",
            "affected_file": f"src/file_{i // 2}.py",
            "line_number": (i // 2) + 1,
            "status": "False Positive" if i == 0 else "Potential",
            "false_positive": i == 0,
            "analyzer": "Source Analyzer" if i % 2 == 0 else "Backend Analyzer",
        }
        for i in range(1200)
    ]
    sid = "DB-P05-EXP"
    fdb_mod.store_scan_findings(sid, big_findings, target="repo", scan_mode="Standard Scan")

    sparse_res = {
        "input_type": "project_directory",
        "project_path": str(tmp_path),
        "db_scan_id": sid,
        "findings": [],
        "summary": {"total_findings": 1200, "scan_duration": 1.2},
        "metadata": {"app_name": "SparseTest", "file_name": "repo"},
    }

    out_csv = export_report(sparse_res, tmp_path / "r.csv", ReportConfig(format="csv"))
    out_json = export_report(sparse_res, tmp_path / "r.json", ReportConfig(format="json"))
    out_sarif = export_report(sparse_res, tmp_path / "r.sarif", ReportConfig(format="sarif"))
    out_html = export_report(sparse_res, tmp_path / "r.html", ReportConfig(format="html"))
    out_pdf = export_report(sparse_res, tmp_path / "r.pdf", ReportConfig(format="pdf"))

    with open(out_csv, "r", encoding="utf-8-sig") as fh:
        assert len(list(csv.reader(fh))) == 1200  # header + 1199 non-FP rows

    jdata = json.loads(out_json.read_text(encoding="utf-8"))
    assert len(jdata["findings"]) == 1199
    assert jdata["correlation"]["duplicate_detections"] > 0
    assert jdata["summary"]["false_positive_count"] == 1
    assert jdata["summary"]["remaining_risks_count"] == 1199
    assert "verification_counts" in jdata["summary"]

    sdata = json.loads(out_sarif.read_text(encoding="utf-8"))
    assert len(sdata["runs"][0]["results"]) == 1199

    html_txt = out_html.read_text(encoding="utf-8")
    assert "F-0400" in html_txt and "NEEDLE_REPORT" in html_txt
    assert "F-1199" in html_txt

    assert out_pdf.stat().st_size > 15_000
    assert out_pdf.read_bytes().startswith(b"%PDF-")


# ---------------------------------------------------------------------------
# P1-1: Corrupt SQLite internal-page recovery & sidecar preservation
# ---------------------------------------------------------------------------

def test_p1_1_sqlite_internal_page_corruption_recovery_preserves_sidecars():
    sid = "DB-CORRUPT-TEST"
    rows = [{"id": f"C-{i}", "rule_id": "SQL001", "severity": "High", "title": f"Row {i}"} for i in range(40)]
    fdb_mod.store_scan_findings(sid, rows)

    db_file = fdb_mod._db_path()
    # Close initialized marker & corrupt internal B-tree pages while keeping valid 16-byte SQLite header
    fdb_mod._INITIALIZED_PATHS.clear()
    raw = bytearray(db_file.read_bytes())
    assert raw[:16] == b"SQLite format 3\x00"
    for idx in range(4096, len(raw)):
        raw[idx] = 0xAA
    db_file.write_bytes(bytes(raw))

    # Querying must recover cleanly from mid-file B-tree corruption instead of raising DatabaseError
    res_rows, total = fdb_mod.query_findings_page(sid)
    assert res_rows == [] and total == 0

    corrupt_dbs = list(db_file.parent.glob("*.corrupt.*.sqlite"))
    assert len(corrupt_dbs) == 1

    # Also verify _quarantine_corrupt_db preserves active -wal and -shm sidecars before recovery
    fdb_mod._INITIALIZED_PATHS.clear()
    db_file.write_bytes(b"CORRUPT HEADER DATA " * 4)
    Path(str(db_file) + "-wal").write_bytes(b"wal-sidecar")
    Path(str(db_file) + "-shm").write_bytes(b"shm-sidecar")
    assert fdb_mod.count_findings("DB-AFTER") == 0
    assert len(list(db_file.parent.glob("*.corrupt.*.sqlite-wal"))) == 1
    assert len(list(db_file.parent.glob("*.corrupt.*.sqlite-shm"))) == 1

    # Fresh DB must immediately accept new writes
    fdb_mod.store_scan_findings("DB-AFTER", [{"id": "OK-1", "title": "Recovered", "severity": "Low"}])
    assert fdb_mod.count_findings("DB-AFTER") == 1


# ---------------------------------------------------------------------------
# P1-2: DeepScan single AnalyzeAPK & APK/Malware adaptive resource budgets
# ---------------------------------------------------------------------------

def test_p1_2_deep_scan_single_analyzeapk_and_resource_budgets(tmp_path: Path, monkeypatch):
    _qt_app()
    fake_apk = tmp_path / "sample.apk"
    with zipfile.ZipFile(fake_apk, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"dummy")
        zf.writestr("assets/secret.pem", b"CERT")

    analyze_calls = {"count": 0}

    class _FakeMethod:
        def get_class_name(self):
            return "Lcom/example/Main;"

        def get_name(self):
            return "setJavaScriptEnabled"

    class _FakeMethodAnalysis:
        def get_method(self):
            return _FakeMethod()

    class _FakeDex:
        def get_strings(self):
            return ["java.util.Random", "DexClassLoader"]

    class _FakeAnalysis:
        def get_methods(self):
            return [_FakeMethodAnalysis()]

    def _fake_analyze_apk(path):
        analyze_calls["count"] += 1
        return (MagicMock(), [_FakeDex()], _FakeAnalysis())

    fake_androguard_misc = types.ModuleType("androguard.misc")
    fake_androguard_misc.AnalyzeAPK = _fake_analyze_apk
    monkeypatch.setitem(sys.modules, "androguard", types.ModuleType("androguard"))
    monkeypatch.setitem(sys.modules, "androguard.misc", fake_androguard_misc)

    fake_apk_obj = MagicMock()
    fake_apk_obj.get_activities.return_value = []
    fake_apk_obj.get_services.return_value = []
    fake_apk_obj.get_receivers.return_value = []
    fake_apk_obj.get_providers.return_value = []
    fake_apk_obj.get_permissions.return_value = []
    fake_apk_obj.get_androidversion_name.return_value = "1.0"
    fake_apk_obj.get_androidversion_code.return_value = "1"
    fake_apk_obj.get_min_sdk_version.return_value = "23"
    fake_apk_obj.get_target_sdk_version.return_value = "34"
    fake_apk_obj.get_android_manifest_axml.return_value = MagicMock(get_xml=MagicMock(return_value="<manifest/>"))

    res = run_deep_scan(
        str(fake_apk),
        {
            "package_name": "com.example",
            "app_name": "SampleApp",
            "version_name": "1.0",
            "version_code": "1",
            "min_sdk": "23",
            "target_sdk": "34",
            "max_sdk": "—",
            "file_size": fake_apk.stat().st_size,
            "file_name": fake_apk.name,
            "permissions": [],
            "activities": [],
            "services": [],
            "receivers": [],
            "providers": [],
            "apk_object": fake_apk_obj,
        },
        "abc123",
    )
    assert analyze_calls["count"] == 1
    assert any(f.get("rule_id") == "APK-ASSET-KEY" for f in res["findings"])

    # ScanWorker enforces budget before scanning
    monkeypatch.setattr(rm_mod, "load_resource_budget", lambda: ResourceBudget(min_free_disk_mb=999_999_999))
    sw = ScanWorker(str(fake_apk), {"package_name": "com.example"}, "abc123", "Deep Scan")
    sw_errors: list[str] = []
    sw.scan_failed.connect(sw_errors.append)
    sw.run()
    assert sw_errors and "disk space" in sw_errors[0].lower()

    # Malware scanner enforces budget and returns Inconclusive (never Clean)
    benign = tmp_path / "clean.txt"
    benign.write_text("hello world\n", encoding="utf-8")
    rm_tiny = AdaptiveResourceManager(ResourceBudget(memory_limit_mb=1))
    m_res = scan_file_for_malware(benign, resource_manager=rm_tiny, use_clamav=False, use_yara=False, record_audit=False)
    assert m_res.verdict == "Inconclusive"

    folder = tmp_path / "scan_folder"
    folder.mkdir()
    (folder / "a.txt").write_text("safe", encoding="utf-8")
    f_res = run_protection_scan(folder, scan_mode="Folder Scan", settings={"use_clamav": False, "use_yara": False}, record_history=False, record_audit=False)
    assert f_res.verdict == "Inconclusive"  # memory_limit_mb=1 from monkeypatch above is active


# ---------------------------------------------------------------------------
# P1-3 & P1-4: source_analyzer cancellation, polling, backend forwarding & sparse signal
# ---------------------------------------------------------------------------

def test_p1_3_p1_4_source_analyzer_cancellation_budget_and_sparse_signal(tmp_path: Path, monkeypatch):
    _qt_app()
    proj = tmp_path / "src_proj"
    proj.mkdir()
    files_info = []
    for i in range(18):
        fp = proj / f"m{i}.py"
        fp.write_text('API_KEY = "sk_test_abcdef123456"\n', encoding="utf-8")
        files_info.append({"name": fp.name, "path": str(fp), "size": fp.stat().st_size, "extension": ".py"})

    calls = {"n": 0}
    rm = AdaptiveResourceManager(ResourceBudget(max_workers=4))
    monkeypatch.setattr(rm, "check_budget", lambda: (calls.__setitem__("n", calls["n"] + 1) or (calls["n"] <= 1), "Simulated mid-scan cap"))

    res = analyze_project_files(files_info, parallel=True, resource_manager=rm)
    assert res["summary"]["partial"] is True
    assert res["summary"]["files_skipped"] > 0

    # Sequential path forwards cancel_check, max_file_bytes & resource_manager to backend analyzer
    backend_file = proj / ".env"
    backend_file.write_text('API_KEY="sk_test_backend_123456"\n', encoding="utf-8")
    files_info_seq = [{"name": ".env", "path": str(backend_file), "size": backend_file.stat().st_size, "extension": ".env"}]
    seq_rm = AdaptiveResourceManager(ResourceBudget(max_workers=1))
    seq_res = analyze_project_files(files_info_seq, parallel=False, max_file_bytes=None, resource_manager=seq_rm)
    assert any(f.get("rule_id") == "BENV001" for f in seq_res["findings"])

    # ProjectScanWorker emits sparse findings list when >500 findings exist in SQLite
    big_proj = tmp_path / "big_sig"
    big_proj.mkdir()
    for i in range(30):
        (big_proj / f"f{i}.py").write_text(('API_KEY = "sk_test_123456"\n' * 20), encoding="utf-8")
    monkeypatch.setattr(rm_mod, "load_resource_budget", lambda: ResourceBudget(max_workers=2))
    pw = ProjectScanWorker(str(big_proj), mode="Standard Scan", resume_checkpoint=False)
    pw_out: list[dict] = []
    pw.scan_completed.connect(pw_out.append)
    pw.run()
    assert pw_out[0]["summary"]["total_findings"] >= 600
    assert pw_out[0]["findings"] == []
    assert pw_out[0]["findings_in_db"] is True
    assert fdb_mod.count_findings(pw_out[0]["db_scan_id"]) == pw_out[0]["summary"]["total_findings"]


# ---------------------------------------------------------------------------
# P3: Thread-unique export temp filenames & mid-stream cancellation cleanup
# ---------------------------------------------------------------------------

def test_p3_export_cancellation_cleanup_and_concurrent_exports(tmp_path: Path):
    findings = [
        {"id": f"X-{i}", "rule_id": "SQL001", "title": f"Issue {i}", "severity": "High", "confidence": "High", "affected_file": "a.py", "line_number": i + 1}
        for i in range(1100)
    ]
    res = {"findings": findings, "summary": {"total_findings": 1100}, "metadata": {"app_name": "CancelTest"}}

    # Cancel mid-stream during JSON export -> raises RuntimeError and leaves zero temp or output files
    call_cnt = {"n": 0}

    def _cancel_after_few():
        call_cnt["n"] += 1
        return call_cnt["n"] >= 3

    cancelled_path = tmp_path / "cancelled.json"
    with pytest.raises(RuntimeError, match="cancelled"):
        export_report(res, cancelled_path, ReportConfig(format="json"), cancel_check=_cancel_after_few)
    assert not cancelled_path.exists()
    assert list(tmp_path.glob(".*.tmp")) == []

    # Concurrent exports to distinct targets succeed cleanly without colliding
    errors: list[str] = []

    def _run_exp(idx: int):
        try:
            export_report(res, tmp_path / f"t_{idx}.csv", ReportConfig(format="csv"))
        except Exception as exc:
            errors.append(repr(exc))

    threads = [threading.Thread(target=_run_exp, args=(i,)) for i in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []
    assert all((tmp_path / f"t_{i}.csv").exists() for i in range(4))
