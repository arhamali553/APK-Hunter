"""Enterprise Report Quality & Detection Accuracy Upgrade regression tests."""

from __future__ import annotations

import csv
import gc
import json
import os
import pathlib
import sys
import zipfile

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

_ROOT = pathlib.Path(__file__).parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from PySide6.QtCore import QSettings
from PySide6.QtWidgets import QApplication

from app.analyzers.backend_analyzer import analyze_backend_files
from app.core.apk_loader import calculate_sha256
from app.core.correlation import compute_risk_interpretation, correlate_findings
from app.core.false_positive_store import _invalidate_cache, mark_finding_false_positive
from app.core.reporting import (
    ReportConfig,
    export_report,
    render_csv_report,
    render_html_report,
    render_json_report,
    render_sarif_report,
)
from app.core.scan_history import load_scan_history, record_completed_scan
from app.gui.main_window import MainWindow
from app.gui.project_worker import ProjectScanWorker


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


# ---------------------------------------------------------------------------
# 1-3. BJWT002 vs BHTTP002 Detection Accuracy
# ---------------------------------------------------------------------------

def test_requests_verify_false_triggers_tls_not_jwt(tmp_path):
    sample = tmp_path / "client.py"
    sample.write_text(
        'import requests\nresp = requests.get("http://example.com/api/data", verify=False)\n',
        encoding="utf-8",
    )
    res = analyze_backend_files([{"path": str(sample), "name": "client.py"}])
    rule_ids = {f["rule_id"] for f in res["findings"]}
    assert "BHTTP002" in rule_ids
    assert "BHTTP001" in rule_ids
    assert "BJWT002" not in rule_ids


def test_genuine_jwt_disabled_triggers_bjwt002_and_normal_jwt_does_not(tmp_path):
    bad_jwt = tmp_path / "bad_jwt.py"
    bad_jwt.write_text(
        'import jwt\n'
        'p1 = jwt.decode(tok, options={"verify_signature": False})\n'
        'p2 = jwt.decode(tok, verify=False)\n'
        'p3 = jwt.decode(tok, algorithms=["none"])\n',
        encoding="utf-8",
    )
    res_bad = analyze_backend_files([{"path": str(bad_jwt), "name": "bad_jwt.py"}])
    bad_rules = [f["rule_id"] for f in res_bad["findings"]]
    assert "BJWT002" in bad_rules

    good_jwt = tmp_path / "good_jwt.py"
    good_jwt.write_text(
        'import jwt\n'
        'payload = jwt.decode(tok, public_key, algorithms=["RS256"])\n',
        encoding="utf-8",
    )
    res_good = analyze_backend_files([{"path": str(good_jwt), "name": "good_jwt.py"}])
    assert "BJWT002" not in {f["rule_id"] for f in res_good["findings"]}


# ---------------------------------------------------------------------------
# 4-6 & 8. Correlation, ID Preservation, FP Status, Severity/Confidence Split
# ---------------------------------------------------------------------------

def test_correlation_groups_duplicates_preserves_related_and_ids():
    findings = [
        {"id": "SRC-001", "rule_id": "CMD001", "severity": "High", "confidence": "Low", "status": "Potential", "affected_file": "api.php", "line_number": 10, "analyzer": "Source Analyzer", "remediation": "Avoid exec"},
        {"id": "BAK-001", "rule_id": "BCMD002", "severity": "Critical", "confidence": "High", "status": "Potential", "affected_file": "api.php", "line_number": 10, "analyzer": "Backend Analyzer", "remediation": "Use escapeshellarg"},
        {"id": "SRC-002", "rule_id": "HTTP001", "severity": "Medium", "confidence": "Medium", "status": "Potential", "affected_file": "app.py", "line_number": 5, "analyzer": "Source Analyzer", "remediation": "Use HTTPS"},
        {"id": "BAK-002", "rule_id": "BHTTP002", "severity": "High", "confidence": "High", "status": "Potential", "affected_file": "app.py", "line_number": 5, "analyzer": "Backend Analyzer", "remediation": "Enable TLS verification"},
    ]
    corr = correlate_findings(findings)
    assert corr["raw_count"] == 4
    assert corr["group_count"] == 3  # CMD001+BCMD002 grouped; HTTP001 and BHTTP002 kept distinct
    assert corr["duplicate_count"] == 1
    assert [f["id"] for f in corr["findings"]] == ["SRC-001", "BAK-001", "SRC-002", "BAK-002"]

    # Potential findings are NEVER auto-promoted to Confirmed
    for f in corr["findings"]:
        assert f["status"] == "Potential"
        assert f["validation_status"] == "Potential"
        assert "potential security impact" in f["severity_rationale"].lower()
        assert "requires human validation" in f["confidence_rationale"].lower()

    # Related but distinct issues on app.py:5 remain separate groups with cross-references
    http_f = next(f for f in corr["findings"] if f["id"] == "SRC-002")
    tls_f = next(f for f in corr["findings"] if f["id"] == "BAK-002")
    assert http_f["correlation_group_id"] != tls_f["correlation_group_id"]
    assert http_f["correlation_type"] == "related"
    assert tls_f["related_references"][0]["id"] == "SRC-002"

    # False positive deprioritization without deleting finding
    mark_finding_false_positive("BAK-002", True)
    interp = compute_risk_interpretation(tls_f)
    assert interp["validation_status"] == "False Positive"
    assert interp["risk_score"] == 0


# ---------------------------------------------------------------------------
# 7. SHA-256 Metadata Propagation & "Not calculated" Fallback
# ---------------------------------------------------------------------------

def test_sha256_propagation_in_project_worker_history_and_reports(tmp_path):
    zp = tmp_path / "proj.zip"
    with zipfile.ZipFile(zp, "w") as zf:
        zf.writestr("app.py", 'import requests\nrequests.get("http://example.com", verify=False)\n')
    expected_sha = calculate_sha256(str(zp))

    worker = ProjectScanWorker(str(zp), mode="Standard Scan")
    captured: list[dict] = []
    worker.scan_completed.connect(captured.append)
    worker.run()
    assert len(captured) == 1
    res = captured[0]
    assert res["sha256"] == expected_sha
    assert res["metadata"]["sha256"] == expected_sha

    rec = record_completed_scan(res, file_path=str(zp), scan_mode="Standard Scan")
    assert rec["sha256"] == expected_sha

    # Missing SHA-256 displays "Not calculated" instead of "—"
    no_sha_res = {"findings": [], "summary": {"total_findings": 0}, "metadata": {"file_name": "x.apk"}}
    html_out = render_html_report(no_sha_res)
    assert "Not calculated" in html_out
    json_out = json.loads(render_json_report(no_sha_res))
    assert json_out["scan_metadata"]["sha256"] == "Not calculated"


# ---------------------------------------------------------------------------
# 9-12. Enterprise HTML/PDF/JSON/CSV/SARIF Consistency & Empty Reports
# ---------------------------------------------------------------------------

def test_enterprise_reports_consistency_escaping_and_empty(tmp_path):
    res = {
        "findings": [
            {
                "id": "SRC-1",
                "rule_id": "SECRET001",
                "severity": "High",
                "confidence": "Medium",
                "status": "Potential",
                "title": "<img src=x onerror=alert(1)> Hardcoded Key",
                "description": "api_key=sk-abc123456",
                "affected_file": "cfg.py",
                "line_number": 3,
                "evidence": "=cmd|' /C calc'!A0",
                "impact": "Unauthorized access",
                "remediation": "Use env vars",
                "analyzer": "Source Analyzer",
            },
            {
                "id": "BAK-1",
                "rule_id": "BENV001",
                "severity": "Critical",
                "confidence": "High",
                "status": "Potential",
                "title": "Hardcoded Credential",
                "description": "Same key assignment",
                "affected_file": "cfg.py",
                "line_number": 3,
                "evidence": "api_key=sk-abc123456",
                "impact": "Credential compromise",
                "remediation": "Rotate key",
                "analyzer": "Backend Analyzer",
            },
        ],
        "summary": {"total_findings": 2, "scan_duration": 0.8},
        "metadata": {"app_name": "SecApp", "file_name": "sec.zip", "package_name": "sec.zip"},
        "sha256": "c" * 64,
        "scan_mode": "Standard Scan",
    }

    html_out = render_html_report(res)
    assert "<img src=x onerror=alert(1)>" not in html_out
    assert "&lt;img src=x onerror=alert(1)&gt;" in html_out
    assert "Correlated Issue Groups" in html_out
    assert "Methodology &amp; Limitations" in html_out
    assert "Generated offline by APK Hunter" in html_out
    assert "sk-abc123456" not in html_out

    json_out = json.loads(render_json_report(res))
    assert json_out["correlation"]["raw_findings"] == 2
    assert json_out["correlation"]["correlated_issue_groups"] == 1
    assert json_out["correlation"]["duplicate_detections"] == 1
    assert {f["id"] for f in json_out["findings"]} == {"SRC-1", "BAK-1"}

    sarif_out = json.loads(render_sarif_report(res))
    assert sarif_out["version"] == "2.1.0"
    assert len(sarif_out["runs"][0]["results"]) == 2
    assert sarif_out["runs"][0]["results"][0]["properties"]["correlationGroupId"] == "GRP-001"

    csv_rows = list(csv.DictReader(render_csv_report(res).lstrip("\ufeff").splitlines()))
    assert len(csv_rows) == 2
    assert csv_rows[0]["Correlation Group"] == "GRP-001"

    pdf_path = tmp_path / "enterprise.pdf"
    export_report(res, pdf_path, ReportConfig(format="pdf"))
    assert pdf_path.is_file() and pdf_path.read_bytes().startswith(b"%PDF-")

    # Empty report across all 5 formats
    empty_res = {"findings": [], "summary": {"total_findings": 0}, "metadata": {"file_name": "clean.zip"}}
    for fmt in ("html", "json", "sarif", "pdf", "csv"):
        p = tmp_path / f"empty.{fmt}"
        export_report(empty_res, p, ReportConfig(format=fmt))
        assert p.is_file() and p.stat().st_size > 0

