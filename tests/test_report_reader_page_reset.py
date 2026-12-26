"""Regression tests for report/finding reader page position reset across scans."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QSettings
from PySide6.QtWidgets import QApplication

from app.gui.main_window import MainWindow


def _app() -> QApplication:
    return QApplication.instance() or QApplication([])


def _temp_settings(tmp_path: Path) -> QSettings:
    return QSettings(str(tmp_path / "test_settings.ini"), QSettings.Format.IniFormat)


def _sample_result(scan_label: str, *, db_scan_id: str | None = None, sha256: str = "") -> dict:
    res = {
        "scan_mode": "Quick Scan",
        "sha256": sha256 or f"{scan_label}_sha256",
        "metadata": {
            "package_name": f"com.example.{scan_label}",
            "file_name": f"{scan_label}.apk",
            "permissions": [],
        },
        "findings": [
            {
                "id": f"F-{scan_label}-1",
                "rule_id": "AND-TEST-001",
                "title": f"Finding in {scan_label}",
                "severity": "High",
                "confidence": "High",
                "status": "Confirmed",
                "analyzer": "Manifest Analyzer",
                "affected_file": "AndroidManifest.xml",
                "description": f"Test finding for {scan_label}.",
                "impact": "Impact details.",
                "remediation": "Remediation details.",
            }
        ],
        "summary": {
            "total_findings": 1,
            "severity_counts": {"Critical": 0, "High": 1, "Medium": 0, "Low": 0, "Informational": 0},
            "scan_duration": 0.1,
        },
    }
    if db_scan_id:
        res["db_scan_id"] = db_scan_id
    return res


def test_new_scan_resets_reader_to_first_page_and_isolates_scan_state(tmp_path: Path):
    app = _app()
    win = MainWindow(settings=_temp_settings(tmp_path))
    try:
        # 1. Scan A completes -> opens reader at Page 0 (Overview & Impact)
        res_a = _sample_result("scan_a", db_scan_id="scan-a-id")
        win._on_scan_completed(res_a)
        dlg = win._open_finding_detail(res_a["findings"][0])
        assert dlg.current_page_index() == 0

        # 2. Navigate Scan A to Page B (tab 2 = Learning Mode)
        dlg._tabs.setCurrentIndex(2)
        app.processEvents()
        assert dlg.current_page_index() == 2
        dlg.close()

        # 3. Start/complete Scan B -> reader MUST open at Page 0, not Page 2
        res_b = _sample_result("scan_b", db_scan_id="scan-b-id")
        win._on_scan_completed(res_b)
        dlg = win._open_finding_detail(res_b["findings"][0])
        assert dlg.current_page_index() == 0

        # 4. Navigating Scan B to tab 1 must NOT modify Scan A's saved position
        dlg._tabs.setCurrentIndex(1)
        app.processEvents()
        assert dlg.current_page_index() == 1
        assert dlg._scan_positions["scan-a-id"][0] == 2
        assert dlg._scan_positions["scan-b-id"][0] == 1

        # 5. Reopening existing Scan A from history restores Scan A's own saved position (2)
        res_a_reopened = dict(res_a)
        res_a_reopened["_restored_from_history"] = True
        res_a_reopened["_history_scan_id"] = "scan-a-id"
        win._on_scan_completed(res_a_reopened)
        dlg = win._open_finding_detail(res_a_reopened["findings"][0])
        assert dlg.current_page_index() == 2
    finally:
        win.close()


def test_cancelled_or_failed_scan_does_not_corrupt_previous_reader_state(tmp_path: Path):
    app = _app()
    win = MainWindow(settings=_temp_settings(tmp_path))
    try:
        res_a = _sample_result("scan_a", db_scan_id="scan-a-id")
        win._on_scan_completed(res_a)
        dlg = win._open_finding_detail(res_a["findings"][0])
        dlg._tabs.setCurrentIndex(1)
        app.processEvents()
        assert dlg.current_page_index() == 1

        # Cancelled scan must not reset or overwrite Scan A's reader state
        win._on_scan_completed({"canceled": True, "findings": [], "summary": {}})
        assert dlg.current_page_index() == 1
        assert dlg._scan_positions["scan-a-id"][0] == 1

        # Failed scan must not reset or overwrite Scan A's reader state
        win._on_scan_completed({"success": False, "error": "Synthetic failure", "findings": [], "summary": {}})
        assert dlg.current_page_index() == 1
        assert dlg._scan_positions["scan-a-id"][0] == 1
    finally:
        win.close()


def test_source_backend_new_scan_also_resets_reader_page(tmp_path: Path):
    app = _app()
    win = MainWindow(settings=_temp_settings(tmp_path))
    try:
        sb_1 = _sample_result("sb_1", db_scan_id="sb-1-id")
        win._on_sb_scan_completed(sb_1)
        dlg = win._open_finding_detail(sb_1["findings"][0])
        dlg._tabs.setCurrentIndex(2)
        app.processEvents()
        assert dlg.current_page_index() == 2

        sb_2 = _sample_result("sb_2", db_scan_id="sb-2-id")
        win._on_sb_scan_completed(sb_2)
        dlg = win._open_finding_detail(sb_2["findings"][0])
        assert dlg.current_page_index() == 0
    finally:
        win.close()
