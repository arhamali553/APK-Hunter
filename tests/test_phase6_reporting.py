"""Phase 6 tests: HTML, JSON, SARIF 2.1.0, PDF, CSV, security escaping, filtering, and GUI export workflow."""

from __future__ import annotations

import csv
import gc
import json
import os
import pathlib
import sys
from unittest.mock import patch

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

_ROOT = pathlib.Path(__file__).parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from PySide6.QtCore import QSettings
from PySide6.QtWidgets import QApplication

from app.core.false_positive_store import _invalidate_cache
from app.core.reporting import (
    ReportConfig,
    atomic_write_text,
    escape_csv_cell,
    export_report,
    filter_findings,
    redact_sensitive_text,
    render_csv_report,
    render_html_report,
    render_json_report,
    render_sarif_report,
)
from app.core.scan_history import record_completed_scan
from app.gui.main_window import MainWindow
from app.gui.report_dialog import ReportConfigDialog


def _app() -> QApplication:
    return QApplication.instance() or QApplication(sys.argv)


@pytest.fixture(autouse=True)
def _isolate_stores(tmp_path, monkeypatch):
    hist_dir = tmp_path / "history"
    fp_dir = tmp_path / "fp"
    hist_dir.mkdir(parents=True, exist_ok=True)
    fp_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr("app.core.scan_history._history_dir", lambda: hist_dir)
    monkeypatch.setattr("app.core.false_positive_store._store_dir", lambda: fp_dir)
    _invalidate_cache()
    yield
    app = QApplication.instance()
    if app is not None:
        app.sendPostedEvents()
        app.processEvents()
    gc.collect()


def _sample_scan_result() -> dict:
    return {
        "findings": [
            {
                "id": "BAK-001",
                "rule_id": "BSQL001",
                "severity": "Critical",
                "title": "<script>alert('xss')</script> SQL Injection",
                "description": "Unsanitized SQL query with api_key=sk-secretvalue12345",
                "affected_file": "api/users.py",
                "line_number": 42,
                "evidence": "=CMD|'/C calc'!A0 password=TopSecretPass99",
                "confidence": "High",
                "proof_level": "Static Pattern Match",
                "impact": "Full DB read/write",
                "remediation": "Use parameterized queries.",
                "status": "Confirmed",
                "analyzer": "Backend Analyzer",
            },
            {
                "id": "MAN-002",
                "rule_id": "MAN003",
                "severity": "Medium",
                "title": "+1+1 Formula Title",
                "description": "Missing location finding",
                "affected_file": "",
                "evidence": "Debuggable flag enabled",
                "confidence": "Medium",
                "status": "Potential",
                "analyzer": "Manifest Analyzer",
            },
            {
                "id": "SRC-003",
                "rule_id": "SRC009",
                "severity": "Low",
                "title": "Marked False Positive",
                "affected_file": "utils.py",
                "line_number": 7,
                "evidence": "Benign test token",
                "confidence": "Low",
                "status": "False Positive",
                "false_positive": True,
                "analyzer": "Source Analyzer",
            },
        ],
        "summary": {"total_findings": 3, "scan_duration": 1.25},
        "metadata": {
            "app_name": "<b>DemoApp</b>",
            "package_name": "com.example.demo",
            "file_name": "demo.apk",
            "version_name": "1.0.0",
            "version_code": "1",
            "min_sdk": "24",
            "target_sdk": "34",
            "apk_object": object(),
        },
        "sha256": "a" * 64,
        "scan_mode": "Standard Scan",
    }


def test_html_report_escaping_and_offline_self_contained():
    res = _sample_scan_result()
    html_out = render_html_report(res, ReportConfig(format="html"))

    assert "<!DOCTYPE html>" in html_out
    assert "<script>alert('xss')</script>" not in html_out
    assert "&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;" in html_out
    assert "&lt;b&gt;DemoApp&lt;/b&gt;" in html_out
    assert "sk-secretvalue12345" not in html_out
    assert "TopSecretPass99" not in html_out
    assert "[REDACTED]" in html_out
    assert "@media print" in html_out
    assert "http://" not in html_out and "https://" not in html_out


def test_json_export_schema_redaction_and_missing_fields():
    res = _sample_scan_result()
    raw = render_json_report(res, ReportConfig(format="json", include_false_positives=True))
    data = json.loads(raw)

    assert data["schema_version"] == "1.1.0"
    assert "apk_object" not in raw
    assert data["scan_metadata"]["package_name"] == "com.example.demo"
    assert len(data["findings"]) == 3
    f0 = data["findings"][0]
    assert f0["id"] == "BAK-001"
    assert f0["rule_id"] == "BSQL001"
    assert f0["line_number"] == 42
    assert "sk-secretvalue12345" not in f0["description"]
    assert "TopSecretPass99" not in f0["evidence"]
    # Optional fields on finding 1 handled gracefully
    f1 = data["findings"][1]
    assert f1["line_number"] is None
    assert f1["proof_level"] == ""


def test_sarif_210_structure_severity_mapping_and_locations():
    res = _sample_scan_result()
    sarif = json.loads(render_sarif_report(res, ReportConfig(format="sarif", include_false_positives=True)))

    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"]) == 1
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "APK Hunter"
    assert len(run["tool"]["driver"]["rules"]) == 3

    results = run["results"]
    assert len(results) == 3
    assert results[0]["ruleId"] == "BSQL001"
    assert results[0]["level"] == "error"       # Critical -> error
    assert results[1]["level"] == "warning"     # Medium -> warning
    assert results[2]["level"] == "note"        # Low -> note

    # Valid location preserved; missing location NOT invented
    assert results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "api/users.py"
    assert results[0]["locations"][0]["physicalLocation"]["region"]["startLine"] == 42
    assert "locations" not in results[1]
    assert results[0]["properties"]["findingId"] == "BAK-001"


def test_csv_formula_injection_protection_and_redaction(tmp_path):
    assert escape_csv_cell("=SUM(A1:A2)") == "'=SUM(A1:A2)"
    assert escape_csv_cell("+1+1") == "'+1+1"
    assert escape_csv_cell("-cmd") == "'-cmd"
    assert escape_csv_cell("@SUM") == "'@SUM"
    assert escape_csv_cell("\tcmd") == "'\tcmd"
    assert escape_csv_cell("normal text") == "normal text"

    res = _sample_scan_result()
    csv_text = render_csv_report(res, ReportConfig(format="csv"))
    rows = list(csv.DictReader(csv_text.lstrip("\ufeff").splitlines()))
    assert len(rows) == 2  # False positive excluded by default
    assert rows[0]["Evidence"].startswith("'=CMD")
    assert "TopSecretPass99" not in rows[0]["Evidence"]
    assert rows[1]["Title"].startswith("'+1+1")


def test_severity_filtering_false_positives_and_empty_reports(tmp_path):
    res = _sample_scan_result()

    # Only Low + include FP -> returns SRC-003 only
    cfg_fp = ReportConfig(format="json", severities={"Low"}, include_false_positives=True)
    data_fp = json.loads(render_json_report(res, cfg_fp))
    assert [f["id"] for f in data_fp["findings"]] == ["SRC-003"]

    # Exclude FP -> returns empty findings cleanly
    cfg_empty = ReportConfig(format="json", severities={"Low"}, include_false_positives=False)
    data_empty = json.loads(render_json_report(res, cfg_empty))
    assert data_empty["findings"] == []

    # Empty reports work across all 5 formats
    empty_res = {"findings": [], "summary": {"total_findings": 0}, "metadata": {"file_name": "empty.apk"}}
    for fmt in ("html", "json", "sarif", "pdf", "csv"):
        out = tmp_path / f"empty.{fmt}"
        export_report(empty_res, out, ReportConfig(format=fmt))
        assert out.is_file() and out.stat().st_size > 0


def test_pdf_multipage_generation_and_atomic_write_error_handling(tmp_path):
    many_findings = [
        {
            "id": f"FIND-{i:03d}",
            "rule_id": "RULE01",
            "severity": "High" if i % 2 == 0 else "Medium",
            "title": f"Finding {i}",
            "description": "Long description " * 20,
            "affected_file": f"src/module_{i}.py",
            "evidence": ("Evidence line with secret_key=my_hidden_key_123 " * 15),
            "impact": "Potential impact " * 10,
            "remediation": "Fix recommendation " * 10,
            "confidence": "High",
            "status": "Confirmed",
        }
        for i in range(18)
    ]
    res = {
        "findings": many_findings,
        "summary": {"total_findings": len(many_findings), "scan_duration": 2.5},
        "metadata": {"app_name": "LargeApp", "file_name": "large.apk", "package_name": "com.large.app"},
        "sha256": "b" * 64,
        "scan_mode": "Deep Scan",
    }
    pdf_path = tmp_path / "multipage.pdf"
    export_report(res, pdf_path, ReportConfig(format="pdf"))
    assert pdf_path.is_file()
    raw_pdf = pdf_path.read_bytes()
    assert raw_pdf.startswith(b"%PDF-")
    assert pdf_path.stat().st_size > 3000
    assert not any(p.name.endswith(".tmp") for p in tmp_path.iterdir())

    # Atomic write preserves existing file if replacement/write fails
    existing = tmp_path / "safe.txt"
    existing.write_text("ORIGINAL", encoding="utf-8")
    with patch("app.core.reporting.os.replace", side_effect=OSError("Disk error")):
        with pytest.raises(OSError):
            atomic_write_text(existing, "NEW_CONTENT")
    assert existing.read_text(encoding="utf-8") == "ORIGINAL"
    assert not any(p.name.endswith(".tmp") for p in tmp_path.iterdir())


def test_gui_report_dialog_command_palette_history_and_worker_export(tmp_path):
    app = _app()
    s = QSettings(str(tmp_path / "phase6.ini"), QSettings.Format.IniFormat)
    win = MainWindow(settings=s)
    win.show()

    res = _sample_scan_result()
    win._on_scan_completed(res)

    # Command palette contains new export commands and they are enabled
    cmds = {c.command_id: c for c in win._build_palette_commands()}
    for cid in ("export_report", "export_html", "export_json", "export_sarif", "export_csv", "export_pdf"):
        assert cid in cmds and cmds[cid].enabled is True

    # ReportConfigDialog builds expected configuration
    dlg = ReportConfigDialog(default_format="sarif")
    dlg._chk_fp.setChecked(True)
    dlg._sev_checks["Low"].setChecked(False)
    cfg = dlg.build_config()
    assert cfg.format == "sarif"
    assert cfg.include_false_positives is True
    assert "Low" not in cfg.severities

    # Background ExportWorker completes and writes HTML report
    out_html = tmp_path / "gui_report.html"
    win._start_export_worker(res, str(out_html), ReportConfig(format="html"))
    for _ in range(100):
        app.processEvents()
        if win._export_thread is None and out_html.is_file():
            break
        import time
        time.sleep(0.02)

    assert out_html.is_file()
    assert "APK Hunter" in out_html.read_text(encoding="utf-8")

    # History view export button triggers _export_history_scan -> ReportConfigDialog cleanly
    hist = record_completed_scan(res, file_path="demo.apk")
    win._refresh_history_and_dashboard()
    win._history_view._table.selectRow(0)
    emitted: list[str] = []
    win._history_view.export_scan_requested.connect(emitted.append)
    with patch("app.gui.main_window.ReportConfigDialog.exec", return_value=ReportConfigDialog.DialogCode.Rejected):
        win._history_view._btn_export.click()
    assert emitted == [hist["scan_id"]]
    win.close()

