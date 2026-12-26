"""Comprehensive tests for the Developer Security Assistant (Phases 2-10)."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

import pytest
from PySide6.QtCore import QSettings
from PySide6.QtWidgets import QApplication

from app.analyzers.backend_analyzer import analyze_backend_file
from app.analyzers.source_analyzer import analyze_project_files, analyze_source_file
from app.core.remediation import (
    build_remediation_guidance,
    get_remediation_record,
    upsert_remediation_status,
    verify_remediation_against_rescan,
)
from app.core.reporting import (
    ReportConfig,
    export_report,
    redact_sensitive_text,
    render_csv_report,
    render_html_report,
    render_json_report,
    render_sarif_report,
)
from app.core.security_assistant import (
    CONTEXT_APK,
    CONTEXT_BACKEND,
    CONTEXT_SOURCE,
    build_learning_module,
    build_smart_remediation,
    classify_finding_context,
    enrich_finding,
    get_context_info,
    redact_secrets,
    summarize_scan_contexts,
)
from app.core.security_regression import analyze_security_regression
from app.engine.finding_manager import FindingManager
from app.gui.findings_view import FindingDetailsDialog
from app.gui.main_window import MainWindow
from app.gui.regression_view import RegressionView
from app.gui.remediation_view import RemediationView


# ---------------------------------------------------------------------------
# 1. Beginner-Friendly Findings, Evidence Accuracy, Severity & Confidence
# ---------------------------------------------------------------------------

def test_beginner_friendly_enrichment_and_uncertainty_handling():
    raw = {
        "id": "SRC-123456",
        "rule_id": "SQL001",
        "severity": "High",
        "confidence": "Low",
        "status": "Potential",
        "title": "Possible SQL Injection",
        "description": "A database query may use dynamically constructed input.",
        "affected_file": "app/db.py",
        "line_number": 42,
        "code_snippet": 'cursor.execute("SELECT * FROM users WHERE id=" + user_id)',
        "evidence": "Rule SQL001 matched at line 42.",
        "impact": "Unsafe query construction may allow database query manipulation.",
        "remediation": "Use parameterized queries.",
        "analyzer": "Source Analyzer",
    }
    enriched = enrich_finding(raw)

    assert enriched["severity"] == "High"
    assert enriched["confidence"] == "Low"
    assert enriched["status"] == "Potential"  # Never promoted to Confirmed
    assert enriched["affected_file"] == "app/db.py"
    assert enriched["line_number"] == 42
    assert enriched["simple_explanation"]
    assert enriched["why_it_matters"]
    assert enriched["potential_impact"]
    assert enriched["technical_explanation"]
    assert enriched["recommended_remediation"]
    assert any("CWE-89" in s for s in enriched["security_standards"])
    assert "unverified" in enriched["confidence_note"].lower()


def test_finding_manager_preserves_assistant_fields_and_locations():
    fm = FindingManager()
    added = fm.add({
        "rule_id": "MAN-DEBUG",
        "severity": "Medium",
        "title": "Debuggable Build Flag Enabled",
        "affected_file": "AndroidManifest.xml",
        "line_number": 10,
        "evidence": 'android:debuggable="true"',
        "confidence": "High",
        "impact": "Exposes debugging.",
        "remediation": "Disable debuggable.",
        "status": "Potential",
        "analyzer": "Quick Scan",
        "analysis_context": "apk",
    }, analyzer_prefix="QS")
    assert added is True
    f = fm.get_sorted()[0]
    assert f["rule_id"] == "MAN-DEBUG"
    assert f["line_number"] == 10
    assert f["analysis_context"] == "apk"
    assert f["simple_explanation"]
    assert f["why_it_matters"]


# ---------------------------------------------------------------------------
# 2. Secret Redaction & Non-Modification Safety
# ---------------------------------------------------------------------------

def test_secret_redaction_across_analyzers_and_helpers(tmp_path: Path):
    src = tmp_path / "secrets.py"
    original_content = (
        'api_key = "sk-SuperSecretTokenValue987654"\n'
        'AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7REALKEY"\n'
        'DB_URL = "postgresql://admin:MyDbPass999@db.local:5432/prod"\n'
        'AUTH = "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.abc.def"\n'
    )
    src.write_text(original_content, encoding="utf-8")

    src_hits = analyze_source_file({"path": str(src), "name": "secrets.py"})
    bak_hits = analyze_backend_file({"path": str(src), "name": "secrets.py"})
    all_hits = src_hits + bak_hits
    assert len(all_hits) >= 2

    for f in all_hits:
        assert "sk-SuperSecretTokenValue987654" not in f.get("redacted_code_snippet", "")
        assert "sk-SuperSecretTokenValue987654" not in f.get("evidence", "")
        assert "sk-SuperSecretTokenValue987654" not in f.get("redacted_evidence", "")
        assert "AKIAIOSFODNN7REALKEY" not in f.get("redacted_code_snippet", "")
        assert "AKIAIOSFODNN7REALKEY" not in f.get("evidence", "")
        assert "AKIAIOSFODNN7REALKEY" not in f.get("redacted_evidence", "")

    red = redact_secrets(original_content)
    assert "sk-SuperSecretTokenValue987654" not in red
    assert "AKIAIOSFODNN7REALKEY" not in red
    assert "MyDbPass999" not in red
    assert "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" not in red
    assert "[REDACTED]" in red

    # Analyzed source file must NEVER be modified automatically
    assert src.read_text(encoding="utf-8") == original_content


# ---------------------------------------------------------------------------
# 3. Smart Remediation & Security Learning Mode
# ---------------------------------------------------------------------------

def test_smart_remediation_and_learning_mode(tmp_path: Path):
    target_file = tmp_path / "auth.py"
    original_code = 'jwt.decode(token, key, verify=False)\n'
    target_file.write_text(original_code, encoding="utf-8")

    finding = {
        "id": "BAK-JWT-1",
        "rule_id": "BJWT002",
        "severity": "Critical",
        "confidence": "High",
        "title": "JWT Signature Verification Disabled",
        "affected_file": str(target_file),
        "line_number": 1,
        "code_snippet": original_code.strip(),
        "evidence": "verify=False",
        "analyzer": "Backend Analyzer",
    }

    rem = build_smart_remediation(finding)
    assert rem["root_cause"]
    assert rem["why_unsafe"]
    assert len(rem["steps"]) >= 2
    assert "jwt.decode" in rem["safe_code_example"]
    assert str(target_file) in rem["where_to_apply"]
    assert len(rem["how_to_validate"]) >= 1
    assert "never modifies" in rem["secure_coding_notes"].lower()

    # Generating remediation guidance must not alter project file or mark fixed
    assert target_file.read_text(encoding="utf-8") == original_code
    assert build_remediation_guidance(finding)["root_cause"] == rem["root_cause"]

    learn = build_learning_module(finding)
    assert learn["what_is_it"]["simple"] and learn["what_is_it"]["technical"]
    assert learn["why_does_it_happen"]["simple"] and learn["why_does_it_happen"]["technical"]
    assert learn["project_impact"]["simple"] and learn["project_impact"]["technical"]
    assert learn["how_to_prevent"]["simple"] and learn["how_to_prevent"]["technical"]
    assert learn["key_takeaway"]


# ---------------------------------------------------------------------------
# 4. Verification of Resolved, Remaining, New, Changed, Failed/Cancelled, Suppressed
# ---------------------------------------------------------------------------

def test_verification_resolved_not_detected_suppressed_remaining_and_failed():
    f_fixed = {"id": "V-1", "rule_id": "SQL001", "title": "SQLi", "severity": "High", "affected_file": "a.py", "line_number": 5}
    f_not_decl = {"id": "V-2", "rule_id": "DEBUG001", "title": "Debug", "severity": "Medium", "affected_file": "b.py", "line_number": 2}
    f_supp = {"id": "V-3", "rule_id": "HTTP001", "title": "Local HTTP", "severity": "Low", "affected_file": "c.py", "line_number": 8}
    f_remain = {"id": "V-4", "rule_id": "CMD001", "title": "Cmd", "severity": "High", "affected_file": "d.py", "line_number": 12}

    upsert_remediation_status(f_fixed, "Fixed", project_identity="project:ver")
    upsert_remediation_status(f_not_decl, "Open", project_identity="project:ver")
    upsert_remediation_status(f_supp, "Accepted Risk", project_identity="project:ver")
    upsert_remediation_status(f_remain, "In Progress", project_identity="project:ver")

    # Failed or cancelled scan must NEVER mark anything resolved
    failed_res = verify_remediation_against_rescan(
        "project:ver", [], scan_id="fail-1", scan_success=False, scan_canceled=False
    )
    assert failed_res["scan_complete"] is False
    assert failed_res["verified_fixed"] == []
    assert set(failed_res["unable_to_verify"]) == {"V-1", "V-2", "V-4"}

    cancel_res = verify_remediation_against_rescan(
        "project:ver", [], scan_id="cancel-1", scan_success=True, scan_canceled=True
    )
    assert cancel_res["verified_fixed"] == []
    assert set(cancel_res["unable_to_verify"]) == {"V-1", "V-2", "V-4"}

    # Compatible completed scan where V-1 & V-2 are gone, V-4 remains
    ok_res = verify_remediation_against_rescan(
        "project:ver",
        [f_remain],
        scan_id="ok-2",
        scan_mode="Standard Scan",
        previous_scan_mode="Standard Scan",
        scan_success=True,
        scan_canceled=False,
    )
    assert ok_res["verified_fixed"] == ["V-1"]
    assert ok_res["not_detected"] == ["V-2"]
    assert ok_res["suppressed"] == ["V-3"]
    assert ok_res["remaining"] == ["V-4"]
    assert get_remediation_record("V-1")["verification_state"] == "Verified Fixed"


def test_regression_shifted_lines_new_findings_and_incomplete_scans():
    base = {
        "scan_id": "s-base",
        "status": "Completed",
        "project_identity": "project:shift",
        "scan_mode": "Standard Scan",
        "findings": [
            {
                "id": "SRC-OLDLINE10",
                "rule_id": "CMD001",
                "severity": "High",
                "confidence": "High",
                "title": "Potential Unsafe Command Execution",
                "affected_file": "runner.py",
                "line_number": 10,
                "code_snippet": 'os.system("id")',
                "evidence": "Rule CMD001 matched at line 10.",
            },
            {
                "id": "SRC-FIXED",
                "rule_id": "DEBUG001",
                "severity": "Medium",
                "confidence": "High",
                "title": "Debug Mode Enabled",
                "affected_file": "settings.py",
                "line_number": 3,
                "code_snippet": "DEBUG = True",
            },
        ],
    }

    # Same vulnerability shifted from line 10 -> line 25 (new ID) + new finding added
    target_shifted = {
        "scan_id": "s-target",
        "status": "Completed",
        "project_identity": "project:shift",
        "scan_mode": "Standard Scan",
        "findings": [
            {
                "id": "SRC-NEWLINE25",
                "rule_id": "CMD001",
                "severity": "High",
                "confidence": "High",
                "title": "Potential Unsafe Command Execution",
                "affected_file": "runner.py",
                "line_number": 25,
                "code_snippet": 'os.system("id")',
                "evidence": "Rule CMD001 matched at line 25.",
            },
            {
                "id": "SRC-NEWBUG",
                "rule_id": "SQL001",
                "severity": "High",
                "confidence": "Medium",
                "title": "Possible SQL Injection",
                "affected_file": "db.py",
                "line_number": 9,
                "code_snippet": 'cursor.execute("SELECT " + q)',
            },
        ],
    }

    rep = analyze_security_regression(base, target_shifted, resolved_declared_ids={"SRC-FIXED"})
    assert rep.compatible is True
    # Shifted CMD001 must be matched as remaining/changed, NOT falsely resolved or duplicated as new
    assert len(rep.persistent_findings) == 1
    assert rep.persistent_findings[0]["id"] == "SRC-NEWLINE25"
    assert len(rep.changed_findings) == 1
    assert rep.changed_findings[0]["match_type"] == "shifted_line"
    assert [f["id"] for f in rep.fixed_findings] == ["SRC-FIXED"]
    assert [f["id"] for f in rep.new_findings] == ["SRC-NEWBUG"]

    # Cancelled / failed target scan -> Unable to Verify, zero resolved
    target_failed = {
        "scan_id": "s-fail",
        "status": "Failed",
        "project_identity": "project:shift",
        "scan_mode": "Standard Scan",
        "findings": [],
    }
    rep_fail = analyze_security_regression(base, target_failed)
    assert rep_fail.compatible is False
    assert rep_fail.fixed_findings == []
    assert len(rep_fail.unable_to_verify_findings) == 2
    assert rep_fail.verification_confidence == "None"

    # Shallower scan mode (Quick vs Standard) -> disappeared findings are Unable to Verify
    target_quick = {
        "scan_id": "s-quick",
        "status": "Completed",
        "project_identity": "project:shift",
        "scan_mode": "Quick Scan",
        "findings": [],
    }
    rep_quick = analyze_security_regression(base, target_quick)
    assert rep_quick.compatible is True
    assert rep_quick.fixed_findings == []
    assert len(rep_quick.unable_to_verify_findings) == 2
    assert rep_quick.verification_confidence == "Low"


# ---------------------------------------------------------------------------
# 5. APK / Source / Backend Context Separation
# ---------------------------------------------------------------------------

def test_apk_source_backend_context_separation_and_limitations(tmp_path: Path):
    apk_finding = {"id": "QS-001", "rule_id": "MAN-DEBUG", "analyzer": "Quick Scan", "affected_file": "AndroidManifest.xml"}
    assert classify_finding_context(apk_finding) == CONTEXT_APK
    apk_info = get_context_info(CONTEXT_APK)
    assert "does not prove backend" in apk_info["does_not_prove"].lower()

    py_src = tmp_path / "client.py"
    py_src.write_text('os.system("ls")\nCORS_ORIGIN_ALLOW_ALL = True\n', encoding="utf-8")
    combined = analyze_project_files([{"path": str(py_src), "name": "client.py"}])
    contexts = {f.get("analysis_context") for f in combined["findings"]}
    assert CONTEXT_SOURCE in contexts
    assert CONTEXT_BACKEND in contexts

    ctx_summary = summarize_scan_contexts({"findings": combined["findings"], "input_type": "project_archive"})
    assert any("does not prove runtime security" in d.lower() for d in ctx_summary["disclaimers"])
    assert ctx_summary["unsupported_checks"]


# ---------------------------------------------------------------------------
# 6. Extended Report Exports (HTML, JSON, SARIF, PDF, CSV)
# ---------------------------------------------------------------------------

def test_extended_reports_across_all_formats(tmp_path: Path):
    upsert_remediation_status(
        {"id": "BAK-R1", "rule_id": "BENV001", "title": "Hardcoded Secret", "severity": "Critical"},
        "Fixed",
        project_identity="project:rep",
    )
    res = {
        "findings": [
            {
                "id": "BAK-R1",
                "rule_id": "BENV001",
                "severity": "Critical",
                "title": "Hardcoded Secret",
                "description": "api_key=sk-TopSecretReportValue999",
                "affected_file": "config.py",
                "line_number": 3,
                "evidence": "api_key=sk-TopSecretReportValue999",
                "confidence": "High",
                "impact": "Unauthorized access",
                "remediation": "Use env vars.",
                "status": "Potential",
                "analyzer": "Backend Analyzer",
            }
        ],
        "summary": {"total_findings": 1, "scan_duration": 0.4},
        "metadata": {"file_name": "backend.zip", "app_name": "BackendDemo"},
        "input_type": "project_archive",
    }

    html_out = render_html_report(res, ReportConfig(format="html"))
    assert "In Simple Terms:" in html_out
    assert "Why It Matters:" in html_out
    assert "Unsupported Checks" in html_out
    assert "sk-TopSecretReportValue999" not in html_out
    assert "http://" not in html_out and "https://" not in html_out

    json_out = json.loads(render_json_report(res, ReportConfig(format="json")))
    assert json_out["findings"][0]["simple_explanation"]
    assert json_out["findings"][0]["why_it_matters"]
    assert json_out["findings"][0]["verification_status"] == "User-Declared Fixed"
    assert "analysis_limitations" in json_out
    assert "sk-TopSecretReportValue999" not in json.dumps(json_out)

    sarif_out = json.loads(render_sarif_report(res, ReportConfig(format="sarif")))
    assert sarif_out["version"] == "2.1.0"
    assert "sk-TopSecretReportValue999" not in json.dumps(sarif_out)

    csv_out = render_csv_report(res, ReportConfig(format="csv"))
    assert "sk-TopSecretReportValue999" not in csv_out

    pdf_path = tmp_path / "assistant_report.pdf"
    export_report(res, pdf_path, ReportConfig(format="pdf"))
    assert pdf_path.is_file() and pdf_path.read_bytes().startswith(b"%PDF-")


# ---------------------------------------------------------------------------
# 7. GUI Integration Smoke Tests
# ---------------------------------------------------------------------------

def test_gui_assistant_dialogs_and_views_smoke(tmp_path: Path):
    QApplication.instance()
    finding = {
        "id": "GUI-AST-1",
        "rule_id": "BCMD001",
        "severity": "Critical",
        "confidence": "Medium",
        "status": "Potential",
        "title": "OS Command Injection — Shell=True",
        "affected_file": "backend/run.py",
        "line_number": 14,
        "code_snippet": 'subprocess.run(cmd, shell=True)',
        "evidence": 'Rule BCMD001 matched on line 14: api_key="sk-HiddenKey12345"',
        "analyzer": "Backend Analyzer",
    }

    # FindingDetailsDialog tabs + redaction + signal
    dlg = FindingDetailsDialog()
    dlg.set_finding(finding)
    assert dlg._tabs.count() == 3
    assert "sk-HiddenKey12345" not in dlg._evidence_edit.toPlainText()
    assert dlg._simple_label.text()
    assert dlg._rem_steps_label.text()
    assert dlg._learn_what_label.text()

    requested: list[dict] = []
    dlg.remediation_requested.connect(requested.append)
    dlg._btn_open_remediation.click()
    assert len(requested) == 1 and requested[0]["id"] == "GUI-AST-1"

    # RemediationView Smart Remediation & Learning Mode
    rem_view = RemediationView()
    rem_view.set_findings([finding], project_identity="project:gui-ast")
    assert rem_view._table.rowCount() == 1
    assert "Root Cause:" in rem_view._guidance_box.toPlainText()
    assert "1. What Is This Security Issue?" in rem_view._learning_box.toPlainText()
    assert "Backend / API Static Analysis" in rem_view._context_banner.text()

    # RegressionView accepts capitalized "Completed" status and shows verification table
    reg_view = RegressionView()
    reg_view.set_history([
        {
            "scan_id": "S2",
            "status": "Completed",
            "project_identity": "project:gui-ast",
            "file_name": "app.zip",
            "scan_mode": "Standard Scan",
            "display_time": "2026-12-17 12:05:00",
            "result_snapshot": {"findings": []},
        },
        {
            "scan_id": "S1",
            "status": "Completed",
            "project_identity": "project:gui-ast",
            "file_name": "app.zip",
            "scan_mode": "Standard Scan",
            "display_time": "2026-12-17 12:00:00",
            "result_snapshot": {"findings": [finding]},
        },
    ])
    assert reg_view._base_combo.count() == 2
    reg_view.run_comparison()
    assert reg_view._table.rowCount() == 1
    assert reg_view._table.item(0, 0).text() in ("RESOLVED", "NOT DETECTED")
    assert reg_view._table.item(0, 4).text() == "backend/run.py"

    # MainWindow end-to-end opening Remediation Center from FindingDetailsDialog
    win = MainWindow(settings=QSettings(str(tmp_path / "gui_smoke.ini"), QSettings.Format.IniFormat))
    win._on_sb_scan_completed({
        "success": True,
        "project_identity": "project:gui-ast",
        "findings": [finding],
        "summary": {"total_findings": 1, "severity_counts": {"Critical": 1}, "scan_duration": 0.1},
        "metadata": {"file_name": "app.zip"},
    })
    det = win._open_finding_detail(finding)
    det._btn_open_remediation.click()
    assert win._pages.currentWidget() is win._remediation_view
    assert win._remediation_view._table.rowCount() >= 1
    win.close()
