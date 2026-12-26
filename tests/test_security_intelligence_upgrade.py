"""Comprehensive tests for the 6 Major Security Intelligence Upgrade modules & GUI views."""

from __future__ import annotations

import hashlib
import json
import zipfile
from pathlib import Path

import pytest

from app.core.audit import query_events
from app.core.clamav_integration import get_clamav_status
from app.core.dependency_intelligence import analyze_dependencies
from app.core.malware_scanner import (
    export_malware_report_html,
    export_malware_report_json,
    scan_file_for_malware,
)
from app.core.malware_signatures import add_custom_signature, lookup_sha256
from app.core.remediation import (
    get_remediation_record,
    upsert_remediation_status,
    verify_remediation_against_rescan,
)
from app.core.reporting import ReportConfig, render_json_report
from app.core.risk_prioritization import prioritize_findings, score_finding, summarize_priorities
from app.core.sbom import build_cyclonedx_sbom, build_spdx_sbom, export_sbom, extract_dependencies_from_path
from app.core.security_graph import build_security_graph
from app.core.security_regression import (
    analyze_security_regression,
    export_regression_html,
    export_regression_json,
)
from app.core.yara_engine import get_yara_status, scan_bytes_with_yara


# ---------------------------------------------------------------------------
# 1. Intelligent Risk Prioritization
# ---------------------------------------------------------------------------

def test_risk_prioritization_deterministic_and_non_mutating():
    finding = {
        "finding_id": "F-001",
        "rule_id": "NET001",
        "title": "Cleartext HTTP API Endpoint",
        "severity": "High",
        "confidence": "High",
        "proof_level": "Potential",
        "file": "app/src/ApiClient.java",
        "line": 42,
        "evidence": "http://api.example.com/v1/login",
    }
    snapshot = dict(finding)
    a1 = score_finding(finding, component_criticality="High")
    a2 = score_finding(finding, component_criticality="High")

    assert a1["priority_score"] == a2["priority_score"]
    assert a1["priority_category"] == a2["priority_category"]
    assert finding == snapshot  # Never mutates original finding
    assert finding["proof_level"] == "Potential"  # Never converts Potential -> Confirmed
    assert 0.0 <= a1["priority_score"] <= 100.0
    assert a1["explanation"]


def test_risk_prioritization_sorting_and_reporting_integration():
    findings = [
        {"finding_id": "F-LOW", "rule_id": "L1", "title": "Info note", "severity": "Low", "confidence": "Low", "proof_level": "Potential"},
        {"finding_id": "F-CRIT", "rule_id": "C1", "title": "RCE sink", "severity": "Critical", "confidence": "High", "proof_level": "Confirmed", "file": "AndroidManifest.xml", "evidence": "exported=true exec()"},
    ]
    ranked = prioritize_findings(findings)
    assert ranked[0]["finding_id"] == "F-CRIT"
    assert ranked[0]["priority_score"] > ranked[1]["priority_score"]
    summary = summarize_priorities(ranked)
    assert summary["total"] == 2

    # Reporting JSON integration preserves IDs & adds priority_score/priority_category
    json_str = render_json_report({"findings": findings}, ReportConfig(format="json"))
    parsed = json.loads(json_str)
    assert len(parsed["findings"]) == 2
    assert "priority_score" in parsed["findings"][0]
    assert "priority_category" in parsed["findings"][0]


# ---------------------------------------------------------------------------
# 2. Remediation Center
# ---------------------------------------------------------------------------

def test_remediation_lifecycle_and_rescan_verification():
    f = {
        "finding_id": "REM-101",
        "rule_id": "BJWT002",
        "title": "JWT Signature Verification Disabled",
        "severity": "Critical",
        "file": "backend/auth.py",
        "line": 18,
    }
    rec = upsert_remediation_status(f, "Fixed", notes="Enabled RS256 verification", project_identity="project:demo")
    assert rec["status"] == "Fixed"
    assert rec["verification_state"] == "User-Declared Fixed"

    # Rescan where finding still appears -> Reopened
    res1 = verify_remediation_against_rescan(
        "project:demo",
        [f],
        scan_id="scan-2",
    )
    assert "REM-101" in res1["reopened"]
    assert get_remediation_record("REM-101")["status"] == "Reopened"

    # Set back to Fixed, then rescan without finding -> Independently Verified Fixed
    upsert_remediation_status(f, "Fixed", notes="Re-patched", project_identity="project:demo")
    res2 = verify_remediation_against_rescan(
        "project:demo",
        [],
        scan_id="scan-3",
    )
    assert "REM-101" in res2["verified_fixed"]
    verified = get_remediation_record("REM-101")
    assert verified is not None
    assert verified["status"] == "Fixed"
    assert verified["verification_state"] == "Verified Fixed"

    # Audit event recorded
    events = query_events(event_type="remediation_status_changed")
    assert len(events) >= 2
    assert get_remediation_record("REM-101") is not None


# ---------------------------------------------------------------------------
# 3. Security Relationship Graph
# ---------------------------------------------------------------------------

def test_security_graph_empty_and_traceable_edges():
    empty_g = build_security_graph()
    assert empty_g.is_empty

    g = build_security_graph(
        findings=[
            {
                "finding_id": "G-1",
                "rule_id": "HTTP001",
                "title": "Cleartext endpoint",
                "severity": "Medium",
                "file": "src/Api.java",
                "line": 10,
                "evidence": "Connects to http://api.internal.local/auth",
            }
        ],
        apk_metadata={"package_name": "com.example.app", "has_manifest": True},
        permissions=[{"name": "android.permission.INTERNET", "dangerous": False}],
        components=[{"name": "com.example.MainActivity", "type": "activity", "exported": True}],
        dependencies=[{"name": "com.squareup.okhttp3:okhttp", "version": "4.9.0", "ecosystem": "maven", "source": "build.gradle"}],
    )
    assert not g.is_empty
    summary = g.summary()
    assert summary["node_count"] >= 6
    assert summary["direct_edges"] >= 5
    for edge in g.edges:
        assert edge.trace_source  # Every edge has traceable source


# ---------------------------------------------------------------------------
# 4. Security Regression Analyzer
# ---------------------------------------------------------------------------

def test_security_regression_analyzer_and_exports(tmp_path: Path):
    base = {
        "scan_id": "scan-1",
        "status": "completed",
        "project_identity": "apk:com.demo.app",
        "scan_mode": "Standard",
        "findings": [
            {"finding_id": "F1", "rule_id": "R1", "severity": "High", "confidence": "Medium", "title": "Old Bug", "file": "A.java"},
            {"finding_id": "F2", "rule_id": "R2", "severity": "Medium", "confidence": "Low", "title": "Persistent Bug", "file": "B.java"},
        ],
        "permissions": ["android.permission.INTERNET"],
    }
    target = {
        "scan_id": "scan-2",
        "status": "completed",
        "project_identity": "apk:com.demo.app",
        "scan_mode": "Deep",
        "findings": [
            {"finding_id": "F2", "rule_id": "R2", "severity": "High", "confidence": "High", "title": "Persistent Bug", "file": "B.java"},
            {"finding_id": "F3", "rule_id": "R3", "severity": "Critical", "confidence": "High", "title": "New Critical", "file": "C.java"},
        ],
        "permissions": ["android.permission.INTERNET", "android.permission.READ_SMS"],
    }
    rep = analyze_security_regression(base, target, record_audit=True)
    assert rep.compatible is True
    assert len(rep.new_findings) == 1
    assert len(rep.fixed_findings) == 1
    assert len(rep.persistent_findings) == 1
    assert len(rep.severity_increases) == 1
    assert len(rep.confidence_changes) == 1
    assert rep.added_permissions == ["android.permission.READ_SMS"]
    assert rep.coverage_warnings  # Standard vs Deep mode warning

    j_out = export_regression_json(rep, tmp_path / "reg.json")
    h_out = export_regression_html(rep, tmp_path / "reg.html")
    assert j_out.exists() and json.loads(j_out.read_text(encoding="utf-8"))["compatible"] is True
    assert h_out.exists() and "Security Regression Report" in h_out.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# 5. SBOM & Dependency Intelligence
# ---------------------------------------------------------------------------

def test_sbom_extraction_formats_and_offline_cve(tmp_path: Path):
    proj = tmp_path / "sample_proj"
    proj.mkdir()
    (proj / "build.gradle").write_text(
        'dependencies {\n  implementation "com.squareup.okhttp3:okhttp:4.9.0"\n  implementation "com.google.code.gson:gson:${gsonVersion}"\n}\n',
        encoding="utf-8",
    )
    (proj / "requirements.txt").write_text("requests==2.28.0\n", encoding="utf-8")

    comps = extract_dependencies_from_path(proj)
    assert len(comps) == 3

    cdx = build_cyclonedx_sbom("demo-app", comps)
    assert cdx["bomFormat"] == "CycloneDX"
    assert cdx["specVersion"] == "1.5"
    assert len(cdx["components"]) == 3

    spdx = build_spdx_sbom("demo-app", comps)
    assert spdx["spdxVersion"] == "SPDX-2.3"
    assert len(spdx["packages"]) == 3

    exported = export_sbom(tmp_path / "sbom.json", "demo-app", comps, fmt="cyclonedx", record_audit=True)
    assert exported.exists()

    intel = analyze_dependencies(comps)
    assert intel["confirmed_vulnerable_count"] >= 2  # okhttp 4.9.0 & requests 2.28.0
    assert intel["uncertain_match_count"] >= 1      # gson with ${gsonVersion}


# ---------------------------------------------------------------------------
# 6. Independent Malware / Virus Detection Module
# ---------------------------------------------------------------------------

def test_malware_scanner_eicar_custom_hash_traversal_and_cancel(tmp_path: Path):
    # EICAR test pattern inside a ZIP archive (avoids Windows Defender locking raw .txt on disk)
    _eicar_bytes = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    eicar_zip = tmp_path / "eicar_bundle.zip"
    with zipfile.ZipFile(eicar_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("payload/eicar.txt", _eicar_bytes)
    res_eicar = scan_file_for_malware(eicar_zip, use_clamav=False, record_audit=True)
    assert res_eicar.verdict == "Malicious"
    assert len(res_eicar.sha256) == 64
    assert res_eicar.detections

    # Custom SHA-256 signature lookup
    custom_payload = b"harmless-custom-marker-bytes"
    custom_sha = hashlib.sha256(custom_payload).hexdigest()
    add_custom_signature(custom_sha, "Custom.Test.Marker", family="Test", severity="Critical")
    assert lookup_sha256(custom_sha) is not None
    custom_file = tmp_path / "custom.bin"
    custom_file.write_bytes(custom_payload)
    res_custom = scan_file_for_malware(custom_file, use_clamav=False, record_audit=False)
    assert res_custom.verdict == "Malicious"

    # Clean file
    clean_file = tmp_path / "clean.txt"
    clean_file.write_text("hello world\n", encoding="utf-8")
    res_clean = scan_file_for_malware(clean_file, use_clamav=False, record_audit=False)
    assert res_clean.verdict == "Clean"

    # ZIP path traversal safety
    bad_zip = tmp_path / "traversal.zip"
    with zipfile.ZipFile(bad_zip, "w") as zf:
        zf.writestr("../../evil.sh", "echo safe")
        zf.writestr("normal.txt", "ok")
    res_zip = scan_file_for_malware(bad_zip, use_clamav=False, record_audit=False)
    assert any("path traversal" in w.lower() for w in res_zip.warnings)
    assert res_zip.entries_scanned == 1

    # Cooperative cancellation
    res_cancel = scan_file_for_malware(clean_file, use_clamav=False, cancel_check=lambda: True, record_audit=False)
    assert res_cancel.verdict == "Cancelled"
    assert res_cancel.cancelled is True

    # Optional engine honest reporting
    yara_st = get_yara_status()
    assert "available" in yara_st
    if not yara_st["available"]:
        y_scan = scan_bytes_with_yara(b"abc")
        assert y_scan["available"] is False and y_scan["executed"] is False
    clam_st = get_clamav_status()
    assert "available" in clam_st

    # Report export
    j_rep = export_malware_report_json(res_eicar, tmp_path / "malware.json")
    h_rep = export_malware_report_html(res_eicar, tmp_path / "malware.html")
    assert j_rep.exists() and h_rep.exists()


# ---------------------------------------------------------------------------
# 7. GUI Views & MainWindow Integration (Offscreen Qt)
# ---------------------------------------------------------------------------

def test_gui_upgrade_views_and_mainwindow_navigation(tmp_path: Path):
    from app.gui.main_window import MainWindow

    win = MainWindow()
    # Verify reorganized 16-item sidebar structure
    assert win._sidebar.ITEMS[0][0] == "Dashboard"
    assert win._sidebar.ITEMS[1][0] == "APK Analysis"
    assert win._sidebar.ITEMS[4][0] == "Remediation Center"
    assert win._sidebar.ITEMS[5][0] == "Security Learning"
    assert win._sidebar.ITEMS[9][0] == "Malware Analysis"
    assert win._sidebar.ITEMS[15][0] == "Settings"

    for idx in (3, 4, 5, 7, 8, 9, 10):
        win._sidebar.set_current(idx)
        win._on_page_selected(idx)

    assert win._pages.currentWidget() is win._regression_view

    # Populate each new view safely
    sample_findings = [
        {
            "finding_id": "UI-1",
            "rule_id": "NET001",
            "title": "Cleartext HTTP",
            "severity": "High",
            "confidence": "High",
            "proof_level": "Potential",
            "file": "app/Api.java",
            "line": 12,
            "evidence": "http://example.com",
        }
    ]
    win._risk_view.set_data(sample_findings)
    assert win._risk_view._table.rowCount() == 1

    win._remediation_view.set_findings(sample_findings, project_identity="project:ui")
    assert win._remediation_view._table.rowCount() == 1

    win._security_graph_view.set_scan_data(findings=sample_findings, apk_metadata={"package_name": "com.ui.test"})
    assert not win._security_graph_view._graph.is_empty

    win.close()
