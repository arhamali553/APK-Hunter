"""PySide6 Phase 2 GUI tests (Findings Search & Finding Details View)."""

from __future__ import annotations

import gc
import os
import pathlib
import sys
from unittest.mock import patch

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

_ROOT = pathlib.Path(__file__).parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from PySide6.QtCore import QSettings, Qt
from PySide6.QtGui import QKeyEvent
from PySide6.QtWidgets import QApplication, QMessageBox

from app.gui.findings_view import FindingDetailsDialog
from app.gui.main_window import MainWindow


def _app() -> QApplication:
    return QApplication.instance() or QApplication(sys.argv)


@pytest.fixture(autouse=True)
def _flush_qt_events():
    yield
    app = QApplication.instance()
    if app is not None:
        app.sendPostedEvents()
        app.processEvents()
    gc.collect()
    if app is not None:
        app.sendPostedEvents()
        app.processEvents()


def _temp_settings(tmp_path: pathlib.Path) -> QSettings:
    return QSettings(str(tmp_path / "phase2_test.ini"), QSettings.Format.IniFormat)


def _sample_findings() -> list[dict]:
    return [
        {
            "id": "BAK-AAA111222333",
            "rule_id": "BSQL001",
            "severity": "Critical",
            "title": "SQL Injection via F-String",
            "description": "Unsanitized user input interpolated directly into SQL query.",
            "affected_file": "api/users.py",
            "line_number": 42,
            "code_snippet": 'cursor.execute(f"SELECT * FROM users WHERE id={uid}")',
            "evidence": 'Rule BSQL001 matched on line 42: f"SELECT * FROM users"',
            "confidence": "High",
            "proof_level": "Static Pattern Match",
            "impact": "Attackers can extract or modify database contents.",
            "remediation": "Use parameterized SQL queries instead of string formatting.",
            "status": "Potential",
            "analyzer": "Backend Analyzer",
        },
        {
            "id": "SRC-BBB444555666",
            "rule_id": "SRC003",
            "severity": "High",
            "title": "Hardcoded Stripe Secret Token",
            "description": "Live secret credential committed directly inside source module.",
            "affected_file": "billing/payments.py",
            "line_number": 17,
            "code_snippet": 'STRIPE_KEY = "sk_live_example_not_real"',
            "evidence": "Rule SRC003 matched secret assignment pattern.",
            "confidence": "Medium",
            "proof_level": "Heuristic Match",
            "impact": "Unauthorized billing API access.",
            "remediation": "Move secrets into environment variables.",
            "status": "Potential",
            "analyzer": "Source Analyzer",
        },
        {
            "id": "QS-001",
            "severity": "Medium",
            "title": "Debuggable Build Flag Enabled",
            "description": "Application manifest allows debugger attachment.",
            "affected_file": "AndroidManifest.xml",
            "evidence": 'android:debuggable="true" in <application>',
            "confidence": "High",
            "impact": "Attackers may attach a debugger and inspect runtime state.",
            "remediation": "Disable android:debuggable in release builds.",
            "status": "Potential",
            "analyzer": "Quick Scan",
        },
    ]


def _load_findings(win: MainWindow, findings: list[dict] | None = None) -> list[dict]:
    items = _sample_findings() if findings is None else findings
    win._on_scan_completed({
        "findings": items,
        "summary": {
            "total_findings": len(items),
            "severity_counts": {"Critical": 1, "High": 1, "Medium": 1},
            "scan_duration": 0.25,
        },
        "metadata": {"package_name": "demo.zip", "file_name": "demo.zip"},
        "project_path": "demo.zip",
        "cache_hit": False,
    })
    return items


# ---------------------------------------------------------------------------
# 1. Findings Search Tests
# ---------------------------------------------------------------------------

def test_search_matches_fields_without_rescan_and_preserves_ids(tmp_path):
    _app()
    win = MainWindow(settings=_temp_settings(tmp_path))
    findings = _load_findings(win)
    original_ids = [f["id"] for f in findings]

    scans_triggered = []
    win._start_scan_worker = lambda: scans_triggered.append(True)

    # Match by title
    win._findings_search.setText("SQL Injection")
    assert win._findings_table.rowCount() == 1
    assert win._findings_proxy.index(0, 0).data() == "BAK-AAA111222333"
    assert "1 of 3 findings shown" in win._findings_count.text()

    # Match by description
    win._findings_search.setText("secret credential committed")
    assert win._findings_table.rowCount() == 1
    assert win._findings_proxy.index(0, 0).data() == "SRC-BBB444555666"

    # Match by severity
    win._findings_search.setText("medium")
    assert win._findings_table.rowCount() == 1
    assert win._findings_proxy.index(0, 0).data() == "QS-001"

    # Match by rule_id
    win._findings_search.setText("BSQL001")
    assert win._findings_table.rowCount() == 1
    assert win._findings_proxy.index(0, 0).data() == "BAK-AAA111222333"

    # Match by affected_file
    win._findings_search.setText("billing/payments.py")
    assert win._findings_table.rowCount() == 1
    assert win._findings_proxy.index(0, 0).data() == "SRC-BBB444555666"

    # Match by evidence
    win._findings_search.setText('android:debuggable="true"')
    assert win._findings_table.rowCount() == 1
    assert win._findings_proxy.index(0, 0).data() == "QS-001"

    # Zero scans started and original data/IDs preserved verbatim
    assert scans_triggered == []
    assert [f["id"] for f in win._scan_results["findings"]] == original_ids
    assert [f["id"] for f in win._findings_model.all_findings()] == original_ids
    win.close()


def test_search_clear_empty_state_and_ctrl_f_focus(tmp_path):
    app = _app()
    win = MainWindow(settings=_temp_settings(tmp_path))
    win.show()
    _load_findings(win)

    # Ctrl+F shortcut handler focuses search box
    win._btn_start.setFocus()
    app.processEvents()
    win._shortcut_focus_search()
    app.processEvents()
    assert win.focusWidget() is win._findings_search

    # Non-matching query shows empty state and hides table
    win._findings_search.setText("nonexistent_vuln_xyz")
    assert win._findings_table.rowCount() == 0
    assert not win._findings_table.isVisible()
    assert win._search_empty.isVisible()
    assert "nonexistent_vuln_xyz" in win._search_empty.text_label.text()
    assert "0 of 3 findings shown" in win._findings_count.text()
    assert win._btn_clear_search.isEnabled()

    # Empty-state Clear Search button restores all findings
    win._btn_empty_clear_search.click()
    assert win._findings_search.text() == ""
    assert win._findings_table.rowCount() == 3
    assert win._findings_table.isVisible()
    assert not win._search_empty.isVisible()
    assert not win._btn_clear_search.isEnabled()
    assert "3 findings detected" in win._findings_count.text()

    # Header Clear Search button works as well
    win._findings_search.setText("Stripe")
    assert win._findings_table.rowCount() == 1
    win._btn_clear_search.click()
    assert win._findings_table.rowCount() == 3
    win.close()


# ---------------------------------------------------------------------------
# 2. Finding Details Dialog Tests
# ---------------------------------------------------------------------------

def test_double_click_filtered_row_opens_details_without_qmessagebox(tmp_path):
    _app()
    win = MainWindow(settings=_temp_settings(tmp_path))
    _load_findings(win)

    # Filter down to second item to confirm proxy-to-source mapping works
    win._findings_search.setText("SRC003")
    assert win._findings_table.rowCount() == 1

    with patch.object(QMessageBox, "information") as mock_msgbox:
        win._findings_table.doubleClicked.emit(win._findings_proxy.index(0, 0))
        mock_msgbox.assert_not_called()

    dlg = win._detail_dialog
    assert isinstance(dlg, FindingDetailsDialog)
    assert dlg.isVisible()
    assert dlg.current_finding["id"] == "SRC-BBB444555666"

    # Verify all 14 displayed fields
    assert dlg._title_label.text() == "Hardcoded Stripe Secret Token"
    assert dlg._sev_badge.text() == "High"
    assert dlg._meta_labels["rule_id"].text() == "SRC003"
    assert dlg._meta_labels["id"].text() == "SRC-BBB444555666"
    assert dlg._desc_label.text() == "Live secret credential committed directly inside source module."
    assert dlg._meta_labels["affected_file"].text() == "billing/payments.py"
    assert dlg._meta_labels["line_number"].text() == "17"
    assert 'STRIPE_KEY = "sk_live_example_not_real"' in dlg._snippet_edit.toPlainText()
    assert "Rule SRC003 matched secret assignment pattern." in dlg._evidence_edit.toPlainText()
    assert dlg._meta_labels["confidence"].text() == "Medium"
    assert dlg._meta_labels["proof_level"].text() == "Heuristic Match"
    assert "Unauthorized billing API access." in dlg._impact_label.text()
    assert "Move secrets into environment variables." in dlg._remediation_label.text()
    assert dlg._meta_labels["status"].text() == "Potential"
    assert dlg._meta_labels["analyzer"].text() == "Source Analyzer"

    # Long snippet & evidence viewers must be read-only and selectable
    assert dlg._snippet_edit.isReadOnly()
    assert dlg._evidence_edit.isReadOnly()

    dlg._btn_close.click()
    assert not dlg.isVisible()
    win.close()


def test_details_missing_optional_fields_and_long_plain_text_and_escape(tmp_path):
    app = _app()
    win = MainWindow(settings=_temp_settings(tmp_path))

    long_line = "X = '" + ("A" * 800) + "'"
    minimal_finding = {
        "id": "QS-009",
        "severity": "Low",
        "title": "Minimal Finding <script>alert(1)</script>",
        "affected_file": "res/raw/<cfg>.xml",
        "code_snippet": long_line,
        "evidence": "EVIDENCE_START " + ("val=123; " * 80),
        # Deliberately omit rule_id, line_number, description, proof_level,
        # confidence, impact, remediation, status, analyzer
    }
    _load_findings(win, [minimal_finding])
    win._findings_table.doubleClicked.emit(win._findings_proxy.index(0, 0))

    dlg = win._detail_dialog
    assert dlg is not None and dlg.isVisible()

    # PlainText format must preserve literal markup without HTML interpretation
    assert dlg._title_label.textFormat() == Qt.TextFormat.PlainText
    assert "<script>alert(1)</script>" in dlg._title_label.text()

    # Optional field fallbacks must be clean (never "None" or crash)
    assert dlg._meta_labels["rule_id"].text() == "Not specified"
    assert dlg._meta_labels["line_number"].text() == "N/A"
    assert dlg._meta_labels["proof_level"].text() == "Not specified"
    assert dlg._desc_label.text() == "No description provided."
    assert dlg._impact_label.text() == "Not specified."
    assert dlg._remediation_label.text() == "Not specified."
    assert long_line in dlg._snippet_edit.toPlainText()
    assert "EVIDENCE_START" in dlg._evidence_edit.toPlainText()

    # Escape key inside dialog closes it cleanly even when editor has focus
    dlg._snippet_edit.setFocus()
    app.processEvents()
    esc_event = QKeyEvent(
        QKeyEvent.Type.KeyPress, Qt.Key.Key_Escape, Qt.KeyboardModifier.NoModifier
    )
    QApplication.sendEvent(dlg, esc_event)
    assert not dlg.isVisible()

    # MainWindow Esc shortcut also closes open details dialog before dismissing toasts
    win._toast.dismiss_all()
    win._toast.show_toast("Keep me visible", "info", duration=5000)
    win._open_finding_detail(minimal_finding)
    assert dlg.isVisible()
    win._shortcut_dismiss()
    assert not dlg.isVisible()
    assert win._toast.active_count() == 1

    # Next Esc dismisses the toast
    win._shortcut_dismiss()
    assert win._toast.active_count() == 0
    win.close()


def test_filtering_does_not_affect_csv_or_pdf_export(tmp_path):
    _app()
    win = MainWindow(settings=_temp_settings(tmp_path))
    findings = _load_findings(win)

    # Filter table down to 1 finding
    win._findings_search.setText("BSQL001")
    assert win._findings_table.rowCount() == 1

    # CSV and PDF exports must still contain all 3 findings intact
    csv_out = tmp_path / "all_findings.csv"
    pdf_out = tmp_path / "all_findings.pdf"
    with patch("app.gui.main_window.QFileDialog.getSaveFileName", return_value=(str(csv_out), "")):
        win._export_csv()
    with patch("app.gui.main_window.QFileDialog.getSaveFileName", return_value=(str(pdf_out), "")):
        win._export_pdf()

    csv_text = csv_out.read_text(encoding="utf-8-sig")
    for f in findings:
        assert f["id"] in csv_text
    assert pdf_out.is_file() and pdf_out.stat().st_size > 0
    win.close()


def test_severity_column_sorts_by_rank(tmp_path):
    _app()
    win = MainWindow(settings=_temp_settings(tmp_path))
    findings = [
        {"id": "1", "severity": "Informational", "title": "Info", "affected_file": "a"},
        {"id": "2", "severity": "Critical", "title": "Crit", "affected_file": "b"},
        {"id": "3", "severity": "Low", "title": "Low", "affected_file": "c"},
        {"id": "4", "severity": "High", "title": "High", "affected_file": "d"},
        {"id": "5", "severity": "Medium", "title": "Med", "affected_file": "e"},
    ]
    _load_findings(win, findings)
    win._findings_proxy.sort(1, Qt.SortOrder.AscendingOrder)

    sevs = [win._findings_proxy.index(r, 1).data() for r in range(5)]
    assert sevs == ["Critical", "High", "Medium", "Low", "Informational"]
    win.close()

