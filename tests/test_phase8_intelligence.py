"""Phase 8 tests: Context-aware intelligence, safe patterns, confidence/proof scoring, and cross-file correlation."""

from __future__ import annotations

import gc
import json
import os
import pathlib
import sys

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

_ROOT = pathlib.Path(__file__).parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from app.analyzers.backend_analyzer import analyze_backend_file
from app.analyzers.source_analyzer import analyze_source_file
from app.core.correlation import correlate_findings
from app.core.false_positive_store import _invalidate_cache, is_finding_false_positive, mark_finding_false_positive
from app.core.reporting import ReportConfig, export_report, render_html_report, render_json_report


@pytest.fixture(autouse=True)
def _isolate_fp(tmp_path, monkeypatch):
    fp_dir = tmp_path / "fp"
    fp_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr("app.core.false_positive_store._store_dir", lambda: fp_dir)
    _invalidate_cache()
    yield
    gc.collect()


def test_comment_lines_and_xml_namespaces_suppressed(tmp_path):
    src = tmp_path / "sample.py"
    src.write_text(
        '# DEBUG = True\n'
        '// API_KEY = "sk-commented123456"\n'
        'XML_NS = "http://schemas.android.com/apk/res/android"\n',
        encoding="utf-8",
    )
    src_findings = analyze_source_file({"path": str(src), "name": "sample.py"})
    bak_findings = analyze_backend_file({"path": str(src), "name": "sample.py"})
    assert src_findings == []
    assert bak_findings == []


def test_safe_patterns_reduce_confidence_with_clear_reason(tmp_path):
    # Placeholder secret -> Low confidence
    p_secret = tmp_path / "env_example.py"
    p_secret.write_text('API_KEY = "your_api_key_here"\n', encoding="utf-8")
    f_sec = analyze_source_file({"path": str(p_secret), "name": "env_example.py"})
    assert len(f_sec) == 1
    assert f_sec[0]["confidence"] == "Low"
    assert f_sec[0]["status"] == "Potential"
    assert "placeholder" in f_sec[0]["confidence_reason"].lower()

    # Safe subprocess list with shell=False -> Low confidence
    p_cmd_safe = tmp_path / "runner.py"
    p_cmd_safe.write_text('import subprocess\nsubprocess.run(["ls", "-l"], shell=False)\n', encoding="utf-8")
    f_safe = analyze_source_file({"path": str(p_cmd_safe), "name": "runner.py"})
    assert len(f_safe) == 1
    assert f_safe[0]["confidence"] == "Low"
    assert "without shell=true" in f_safe[0]["confidence_reason"].lower()

    # Unsafe subprocess with user input and shell=True -> High confidence, still Potential
    p_cmd_bad = tmp_path / "vuln_runner.py"
    p_cmd_bad.write_text(
        'cmd = request.args.get("cmd")\n'
        'subprocess.run(cmd, shell=True)\n',
        encoding="utf-8",
    )
    f_bad = analyze_source_file({"path": str(p_cmd_bad), "name": "vuln_runner.py"})
    assert len(f_bad) == 1
    assert f_bad[0]["confidence"] == "High"
    assert f_bad[0]["status"] == "Potential"
    assert "Contextual Pattern" in f_bad[0]["proof_level"]

    # JS regex.exec() -> Low confidence
    p_js = tmp_path / "parser.js"
    p_js.write_text('const m = /abc/.exec(inputStr);\n', encoding="utf-8")
    f_js = analyze_source_file({"path": str(p_js), "name": "parser.js"})
    assert len(f_js) == 1
    assert f_js[0]["confidence"] == "Low"

    # hashlib.md5(..., usedforsecurity=False) -> Low confidence
    p_hash = tmp_path / "etag.py"
    p_hash.write_text('import hashlib\ntag = hashlib.md5(data, usedforsecurity=False).hexdigest()\n', encoding="utf-8")
    f_hash = analyze_source_file({"path": str(p_hash), "name": "etag.py"})
    assert len(f_hash) == 1
    assert f_hash[0]["confidence"] == "Low"

    # Test file path reduces confidence
    test_dir = tmp_path / "tests"
    test_dir.mkdir()
    p_test = test_dir / "test_app.py"
    p_test.write_text('DEBUG = True\n', encoding="utf-8")
    f_test = analyze_source_file({"path": str(p_test), "name": "tests/test_app.py"})
    assert len(f_test) == 1
    assert f_test[0]["confidence"] == "Low"
    assert "test, mock, or example" in f_test[0]["confidence_reason"].lower()


def test_deterministic_ids_stable_and_cross_file_correlation():
    findings = [
        {
            "id": "MAN-001",
            "rule_id": "MAN001",
            "severity": "High",
            "confidence": "High",
            "status": "Potential",
            "title": "Application Allows Cleartext Traffic",
            "description": "android:usesCleartextTraffic is set to true.",
            "affected_file": "AndroidManifest.xml",
            "analyzer": "Manifest Analyzer",
        },
        {
            "id": "BAK-010",
            "rule_id": "BHTTP001",
            "severity": "Medium",
            "confidence": "Medium",
            "status": "Potential",
            "title": "Insecure HTTP API Endpoint Reference",
            "description": "HTTP URL detected.",
            "affected_file": "api/client.py",
            "line_number": 12,
            "analyzer": "Backend Analyzer",
        },
        {
            "id": "BAK-020",
            "rule_id": "BJWT003",
            "severity": "Critical",
            "confidence": "High",
            "status": "Potential",
            "title": "Hardcoded JWT Secret",
            "affected_file": ".env",
            "line_number": 2,
            "analyzer": "Backend Analyzer",
        },
        {
            "id": "BAK-021",
            "rule_id": "BJWT002",
            "severity": "Critical",
            "confidence": "High",
            "status": "Potential",
            "title": "JWT Signature Verification Disabled",
            "affected_file": "auth.py",
            "line_number": 18,
            "analyzer": "Backend Analyzer",
        },
        {
            "id": "SRC-099",
            "rule_id": "CRYPTO001",
            "severity": "Medium",
            "confidence": "Low",
            "status": "Potential",
            "title": "Weak Cryptographic Algorithm",
            "affected_file": "util.py",
            "line_number": 4,
            "analyzer": "Source Analyzer",
        },
    ]

    corr = correlate_findings(findings)
    # All 5 remain distinct issue groups (cross-file links never merge distinct files)
    assert corr["group_count"] == 5
    assert corr["cross_file_links_count"] >= 4

    man = next(f for f in corr["findings"] if f["id"] == "MAN-001")
    http_f = next(f for f in corr["findings"] if f["id"] == "BAK-010")
    jwt_sec = next(f for f in corr["findings"] if f["id"] == "BAK-020")
    crypto = next(f for f in corr["findings"] if f["id"] == "SRC-099")

    assert any(r["id"] == "BAK-010" and r["domain"] == "cleartext_transport" for r in man["cross_file_references"])
    assert any(r["id"] == "MAN-001" and r["domain"] == "cleartext_transport" for r in http_f["cross_file_references"])
    assert any(r["id"] == "BAK-021" and r["domain"] == "jwt_auth_weakness" for r in jwt_sec["cross_file_references"])
    assert crypto["cross_file_references"] == []


def test_false_positive_persistence_redaction_and_report_compatibility(tmp_path):
    src = tmp_path / "real.py"
    src.write_text('API_KEY = "sk-live-9876543210"\n', encoding="utf-8")
    f1 = analyze_source_file({"path": str(src), "name": "real.py"})
    f2 = analyze_source_file({"path": str(src), "name": "real.py"})
    assert f1[0]["id"] == f2[0]["id"]

    mark_finding_false_positive(f1[0]["id"], True)
    assert is_finding_false_positive(f1[0]["id"]) is True

    res = {"findings": f1, "summary": {"total_findings": 1}, "metadata": {"file_name": "real.zip"}}
    html_out = render_html_report(res, ReportConfig(format="html", include_false_positives=True))
    assert "sk-live-9876543210" not in html_out
    json_out = json.loads(render_json_report(res, ReportConfig(format="json", include_false_positives=True)))
    assert json_out["findings"][0]["id"] == f1[0]["id"]
    pdf_out = tmp_path / "p8.pdf"
    export_report(res, pdf_out, ReportConfig(format="pdf", include_false_positives=True))
    assert pdf_out.is_file() and pdf_out.read_bytes().startswith(b"%PDF-")

