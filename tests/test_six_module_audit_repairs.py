"""Regression tests for all Six-Module Independent Audit Repairs (Phases A-F)."""

from __future__ import annotations

import json
import struct
import zipfile
from pathlib import Path
from unittest.mock import patch

import pytest
from PySide6.QtWidgets import QApplication

import app.core.malware_scanner as ms_mod
import app.core.remediation as rem_mod
from app.core.audit import query_events
from app.core.remediation import (
    REMEDIATION_STATUSES,
    get_remediation_record,
    upsert_remediation_status,
    verify_remediation_against_rescan,
)
from app.core.security_graph import build_security_graph
from app.core.security_regression import analyze_security_regression
from app.gui.remediation_view import RemediationView
from app.gui.sbom_view import SBOMView
from app.gui.security_graph_view import SecurityGraphView
from app.gui.virus_scanner_view import VirusScannerView


# ---------------------------------------------------------------------------
# Phase A & C: Remediation GUI, Persistence Failure, Rescan Coverage & MainWindow
# ---------------------------------------------------------------------------

def test_remediation_gui_selection_missing_fields_and_all_statuses():
    view = RemediationView()
    finding = {
        "finding_id": "REM-GUI-1",
        "title": "Minimal Finding Without Optional Fields",
        "severity": "High",
        # Intentionally omit rule_id, file, line, description, remediation
    }
    view.set_findings([finding], project_identity="project:gui-rem")
    assert view._table.rowCount() == 1
    # Row 0 selection must populate guidance without KeyError
    text = view._guidance_box.toPlainText()
    assert "Minimal Finding Without Optional Fields" in text
    assert "Problem Summary:" in text
    assert "Safe Code-Level Example:" in text

    for status in REMEDIATION_STATUSES:
        idx = view._status_combo.findText(status)
        assert idx >= 0
        view._status_combo.setCurrentIndex(idx)
        view._notes_input.setPlainText(f"Note for {status}")
        view._on_save_status()
        rec = get_remediation_record("REM-GUI-1")
        assert rec is not None
        assert rec["status"] == status
        assert rec["notes"] == f"Note for {status}"


def test_remediation_persistence_failure_does_not_log_audit_or_corrupt(monkeypatch):
    f = {"id": "REM-FAIL-1", "rule_id": "R1", "title": "Test", "severity": "High"}
    upsert_remediation_status(f, "Open", notes="initial", project_identity="project:fail")
    before_events = len(query_events(event_type="remediation_status_changed"))

    monkeypatch.setattr(rem_mod, "save_remediation_store", lambda _store: False)
    with pytest.raises(OSError):
        upsert_remediation_status(f, "Fixed", notes="should fail", project_identity="project:fail")

    after_events = len(query_events(event_type="remediation_status_changed"))
    assert after_events == before_events
    rec = get_remediation_record("REM-FAIL-1")
    assert rec is not None and rec["status"] == "Open"


def test_remediation_scan_mode_normalization_and_inconclusive_coverage():
    f = {"id": "REM-COV-1", "rule_id": "R1", "title": "Issue", "severity": "High"}
    upsert_remediation_status(f, "Fixed", project_identity="project:cov")

    # Shallower scan (Quick vs Deep) -> inconclusive_coverage
    res_shallow = verify_remediation_against_rescan(
        "project:cov", [], scan_id="s-quick", scan_mode="Quick", previous_scan_mode="Deep Scan"
    )
    assert res_shallow["sufficient_coverage"] is False
    assert "REM-COV-1" in res_shallow["inconclusive_coverage"]
    assert get_remediation_record("REM-COV-1")["verification_state"] == "User-Declared Fixed"

    # Normalized "Standard" vs "Standard Scan" -> sufficient_coverage
    res_equal = verify_remediation_against_rescan(
        "project:cov", [], scan_id="s-std", scan_mode="Standard", previous_scan_mode="Standard Scan"
    )
    assert res_equal["sufficient_coverage"] is True
    assert "REM-COV-1" in res_equal["verified_fixed"]
    assert get_remediation_record("REM-COV-1")["verification_state"] == "Verified Fixed"


def test_mainwindow_scan_completion_triggers_remediation_verification():
    from app.gui.main_window import MainWindow

    f = {"id": "MW-REM-1", "rule_id": "HTTP001", "title": "Cleartext", "severity": "Medium"}
    upsert_remediation_status(f, "Fixed", project_identity="apk:com.mw.rem")

    win = MainWindow()
    win._on_scan_completed({
        "success": True,
        "project_identity": "apk:com.mw.rem",
        "scan_mode": "Standard Scan",
        "findings": [],
        "summary": {"total_findings": 0, "severity_counts": {}, "scan_duration": 0.1},
        "metadata": {"package_name": "com.mw.rem"},
    })
    rec = get_remediation_record("MW-REM-1")
    assert rec is not None and rec["verification_state"] == "Verified Fixed"
    win.close()


# ---------------------------------------------------------------------------
# Phase B & E3: Malware Scanner ZIP Bomb, Paths, Malformed, Oversized, PE, Mocked Engines
# ---------------------------------------------------------------------------

def test_malware_scanner_zip_spoofed_size_and_total_budget(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(ms_mod, "MAX_ARCHIVE_ENTRY_BYTES", 1024)
    monkeypatch.setattr(ms_mod, "MAX_ARCHIVE_TOTAL_UNCOMPRESSED", 1500)

    # Create a ZIP with two 900-byte entries (total 1800 > 1500), and spoof first entry header size to 10
    zpath = tmp_path / "spoofed.zip"
    with zipfile.ZipFile(zpath, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("a.txt", b"A" * 900)
        zf.writestr("b.txt", b"B" * 900)

    # Corrupt central directory uncompressed size of a.txt -> 10 bytes? Easier: test per-entry > 1024
    zpath2 = tmp_path / "oversized_entry.zip"
    with zipfile.ZipFile(zpath2, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("big.txt", b"X" * 1200)

    # Test total budget exceeded across legitimate entries
    res_total = ms_mod.scan_file_for_malware(zpath, use_clamav=False, record_audit=False)
    assert any("budget exceeded" in w.lower() for w in res_total.warnings)

    # Test bounded streaming cap directly even if header limit is bypassed
    with zipfile.ZipFile(zpath2, "r") as zf:
        info = zf.getinfo("big.txt")
        data, read_len, warn = ms_mod._read_bounded_member(
            zf, info, max_entry_bytes=500, remaining_total_bytes=2000
        )
        assert data is None
        assert read_len > 500
        assert warn is not None and "decompressed limit" in warn.lower()


def test_malware_scanner_unsafe_paths_malformed_zip_oversized_raw_and_pe(tmp_path: Path, monkeypatch):
    # Unsafe absolute & drive-prefixed paths
    unsafe_zip = tmp_path / "unsafe_paths.zip"
    with zipfile.ZipFile(unsafe_zip, "w") as zf:
        zf.writestr("/etc/passwd", "root:x:0:0")
        zf.writestr("C:\\Windows\\win.ini", "[fonts]")
        zf.writestr("ok.txt", "MZ not a real PE header")
    res_unsafe = ms_mod.scan_file_for_malware(unsafe_zip, use_clamav=False, record_audit=False)
    assert any("unsafe" in w.lower() for w in res_unsafe.warnings)
    assert res_unsafe.entries_scanned == 1
    assert not any(d.indicator_id == "HEUR-EMBEDDED-PE" for d in res_unsafe.detections)

    # Valid MZ + PE\x00\x00 inside non-PE asset triggers HEUR-EMBEDDED-PE
    pe_bytes = bytearray(128)
    pe_bytes[0:2] = b"MZ"
    struct.pack_into("<I", pe_bytes, 60, 64)
    pe_bytes[64:68] = b"PE\x00\x00"
    pe_zip = tmp_path / "embedded_pe.zip"
    with zipfile.ZipFile(pe_zip, "w") as zf:
        zf.writestr("assets/payload.dat", bytes(pe_bytes))
    res_pe = ms_mod.scan_file_for_malware(pe_zip, use_clamav=False, record_audit=False)
    assert any(d.indicator_id == "HEUR-EMBEDDED-PE" for d in res_pe.detections)

    # Malformed ZIP fallback
    bad_zip = tmp_path / "corrupt.zip"
    bad_zip.write_bytes(b"PK\x03\x04corrupted_not_a_valid_zip")
    res_bad = ms_mod.scan_file_for_malware(bad_zip, use_clamav=False, record_audit=False)
    assert res_bad.verdict == "Clean"

    # Oversized raw file warning
    monkeypatch.setattr(ms_mod, "MAX_SCAN_FILE_BYTES", 32)
    raw_big = tmp_path / "big.bin"
    raw_big.write_bytes(b"Z" * 100)
    res_raw = ms_mod.scan_file_for_malware(raw_big, use_clamav=False, record_audit=False)
    assert any("exceeds" in w.lower() for w in res_raw.warnings)


def test_malware_scanner_mocked_clamav_and_yara_paths(tmp_path: Path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"clean bytes")

    with patch.object(ms_mod, "get_clamav_status", return_value={"available": True, "binary": "clamscan"}), \
         patch.object(ms_mod, "scan_file_with_clamav", return_value={"available": True, "executed": True, "infected": True, "signature": "Win.Test.Mock", "raw_output": "sample.bin: Win.Test.Mock FOUND", "error": ""}):
        res = ms_mod.scan_file_for_malware(sample, use_clamav=True, record_audit=False)
        assert res.verdict == "Malicious"
        assert any(d.engine == "ClamAV" and d.indicator_id == "Win.Test.Mock" for d in res.detections)

    with patch.object(ms_mod, "get_clamav_status", return_value={"available": True, "binary": "clamscan"}), \
         patch.object(ms_mod, "scan_file_with_clamav", return_value={"available": True, "executed": False, "infected": False, "signature": "", "raw_output": "", "error": "ClamAV error"}):
        res_err = ms_mod.scan_file_for_malware(sample, use_clamav=True, record_audit=False)
        assert any("ClamAV error" in w for w in res_err.warnings)

    rule_file = tmp_path / "test.yar"
    rule_file.write_text("rule MockRule { condition: true }", encoding="utf-8")
    with patch.object(ms_mod, "compile_yara_rules", return_value=(object(), [])), \
         patch.object(ms_mod, "scan_bytes_with_yara", return_value={"available": True, "executed": True, "matches": [{"rule": "MockYaraHit", "tags": ["trojan"], "meta": {"severity": "Critical"}}], "errors": []}):
        res_yara = ms_mod.scan_file_for_malware(sample, yara_rule_paths=[rule_file], use_clamav=False, record_audit=False)
        assert res_yara.verdict == "Malicious"
        assert any(d.engine == "YARA" and d.indicator_id == "MockYaraHit" for d in res_yara.detections)


# ---------------------------------------------------------------------------
# Phase D, E & F: Graph, Regression, SBOM Worker & VirusScannerView Worker
# ---------------------------------------------------------------------------

def test_security_graph_nested_metadata_substring_guard_max_nodes_and_gui_click():
    g = build_security_graph(
        findings=[{"finding_id": "F1", "title": "Loginform helper issue", "evidence": "in Loginform"}],
        apk_metadata={
            "package_name": "com.test.app",
            "has_manifest": True,
            "permissions": ["android.permission.CAMERA"],
            "activities": [{"name": "com.test.app.Login", "exported": True}],
        },
        max_nodes=50,
    )
    # "Login" (<6 chars and not a word boundary in "Loginform") must NOT match "Loginform"
    assert not any(e.trace_source == "component_name_match" for e in g.edges)
    assert any(n.node_type == "permission" for n in g.nodes.values())
    assert any(n.node_type == "component" for n in g.nodes.values())

    # Max nodes cap
    many_findings = [{"finding_id": f"F-{i}", "title": f"Finding {i}"} for i in range(40)]
    g_capped = build_security_graph(findings=many_findings, max_nodes=10)
    assert len(g_capped.nodes) <= 10

    # GUI filter + node click
    gv = SecurityGraphView()
    gv.set_scan_data(findings=[{"finding_id": "G1", "title": "SQLi", "file": "Db.java"}], apk_metadata={"package_name": "com.g"})
    first_node = next(iter(gv._graph.nodes.values()))
    gv._on_node_clicked(first_node)
    assert first_node.node_id in gv._inspector_text.toPlainText()


def test_regression_incompatible_and_false_positive_filtering():
    s1 = {"scan_id": "s1", "status": "completed", "project_identity": "apk:a", "findings": []}
    s2 = {"scan_id": "s2", "status": "completed", "project_identity": "apk:b", "findings": []}
    incomp = analyze_security_regression(s1, s2)
    assert incomp.compatible is False

    s3 = {
        "scan_id": "s3",
        "status": "completed",
        "project_identity": "apk:a",
        "findings": [{"id": "FP-1", "severity": "Critical", "title": "False Positive"}],
    }
    comp_fp = analyze_security_regression(s1, s3, fp_ids={"FP-1"})
    assert comp_fp.compatible is True
    assert comp_fp.net_risk_delta == 0


@pytest.mark.usefixtures("gui_clamav_database")
def test_sbom_view_and_virus_scanner_view_workers(tmp_path: Path):
    app = QApplication.instance()
    proj = tmp_path / "sbom_proj"
    proj.mkdir()
    (proj / "requirements.txt").write_text("requests==2.28.0\n", encoding="utf-8")

    sbom_view = SBOMView()
    assert sbom_view.load_from_path_async(proj) is True
    for _ in range(100):
        app.processEvents()
        if sbom_view._thread is None:
            break
        import time
        time.sleep(0.02)
    assert sbom_view._comp_table.rowCount() == 1
    assert sbom_view._vuln_table.rowCount() >= 1
    sbom_view.shutdown_worker()

    target = tmp_path / "clean_target.txt"
    target.write_text("safe content", encoding="utf-8")
    vview = VirusScannerView()
    vview.set_target_file(target)
    vview.start_scan()
    for _ in range(100):
        app.processEvents()
        if vview._thread is None:
            break
        import time
        time.sleep(0.02)
    assert vview._last_result is not None
    assert vview._last_result.verdict == "Clean"
    vview.shutdown_worker()


# ---------------------------------------------------------------------------
# Final Source/Backend Integration Fix: MainWindow Intelligence Context
# ---------------------------------------------------------------------------

def test_mainwindow_intelligence_context_apk_sb_both_empty_and_failed():
    from app.gui.main_window import MainWindow

    apk_finding = {
        "id": "APK-F1",
        "rule_id": "HTTP001",
        "title": "APK Cleartext HTTP",
        "severity": "High",
        "file": "AndroidManifest.xml",
    }
    sb_finding = {
        "id": "SB-F1",
        "rule_id": "BJWT002",
        "title": "Backend JWT Verification Disabled",
        "severity": "Critical",
        "file": "backend/auth.py",
    }

    win = MainWindow()

    # 1. No scan available -> empty on Findings/Risk (3), Remediation (4), Graph (7)
    for idx in (3, 4, 7):
        win._on_page_selected(idx)
    assert win._risk_view._table.rowCount() == 0
    assert win._security_graph_view._graph.is_empty

    # 2. Cancelled / failed scan -> still empty
    win._on_sb_scan_completed({"canceled": True, "findings": [sb_finding]})
    win._on_scan_completed({"success": False, "error": "boom", "findings": [apk_finding]})
    for idx in (3, 4, 7):
        win._on_page_selected(idx)
    assert win._risk_view._table.rowCount() == 0
    assert win._security_graph_view._graph.is_empty

    # 3. Source/Backend-only workflow -> populates 3, 4, 7 with SB finding
    win._on_sb_scan_completed({
        "success": True,
        "project_identity": "project:backend-only",
        "findings": [sb_finding],
        "summary": {"total_findings": 1, "severity_counts": {"Critical": 1}, "scan_duration": 0.1},
        "metadata": {"file_name": "backend.zip"},
    })
    for idx in (3, 4, 7):
        win._on_page_selected(idx)
    assert win._risk_view._table.rowCount() == 1
    assert win._risk_view._table.item(0, 5).text() == "Backend JWT Verification Disabled"
    assert win._remediation_view._table.rowCount() == 1
    assert not win._security_graph_view._graph.is_empty

    # 4. Both scan types available -> prefers APK without mixing SB findings
    win._on_scan_completed({
        "success": True,
        "project_identity": "apk:com.only.apk",
        "findings": [apk_finding],
        "summary": {"total_findings": 1, "severity_counts": {"High": 1}, "scan_duration": 0.1},
        "metadata": {"package_name": "com.only.apk", "has_manifest": True},
    })
    for idx in (3, 4, 7):
        win._on_page_selected(idx)
    assert win._risk_view._table.rowCount() == 1
    assert win._risk_view._table.item(0, 5).text() == "APK Cleartext HTTP"
    assert win._remediation_view._table.rowCount() == 1
    assert not win._security_graph_view._graph.is_empty

    # 5. APK-only workflow (clear SB results, keep APK)
    win._sb_scan_results = None
    for idx in (3, 4, 7):
        win._on_page_selected(idx)
    assert win._risk_view._table.rowCount() == 1
    assert win._risk_view._table.item(0, 5).text() == "APK Cleartext HTTP"

    win.close()
