"""
Pytest-compatible test suite for app/analyzers/backend_analyzer.py

Covers:
  - Imports and rule count
  - File-routing helper (is_backend_file)
  - 10 individual security rule detections
  - Non-backend file exclusion
  - Multi-file batch analysis
  - Integration with source_analyzer.analyze_project_files()
"""

from __future__ import annotations

import os
import sys
import tempfile
import pathlib

import pytest

# Ensure project root is on sys.path regardless of cwd
_ROOT = pathlib.Path(__file__).parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from app.analyzers.backend_analyzer import (
    RULES,
    is_backend_file,
    analyze_backend_file,
    analyze_backend_files,
)
from app.analyzers.source_analyzer import analyze_project_files


# ---------------------------------------------------------------------------
# Shared helper — write a temp file, yield its file-info dict, then delete.
# ---------------------------------------------------------------------------

def _tmp(suffix: str, content: str) -> dict:
    """Write *content* to a named temp file; return a file-info dict."""
    fd, path = tempfile.mkstemp(suffix=suffix, prefix="bak_test_")
    os.close(fd)
    pathlib.Path(path).write_text(content, encoding="utf-8")
    return {
        "path": path,
        "name": os.path.basename(path),
        "size": len(content),
        "extension": suffix,
    }


def _rm(*file_infos: dict) -> None:
    for fi in file_infos:
        try:
            os.unlink(fi["path"])
        except OSError:
            pass


def _rule_ids(findings: list[dict]) -> list[str]:
    return [f.get("rule_id", "") for f in findings]


# ===========================================================================
# 1  Import / rule count
# ===========================================================================

def test_import_and_rule_count():
    """Backend analyzer must expose at least 25 rules."""
    assert len(RULES) >= 25, f"Expected ≥25 rules, got {len(RULES)}"


# ===========================================================================
# 2  File routing — is_backend_file()
# ===========================================================================

@pytest.mark.parametrize("path,name,expected", [
    ("app/index.php",   "index.php",  True),
    ("api/views.py",    "views.py",   True),
    (".env",            ".env",       True),
    ("compose.yaml",    "compose.yaml", True),
    ("nginx.conf",      "nginx.conf", True),
    ("Main.kt",         "Main.kt",    False),  # Kotlin — not a backend file
    ("Activity.java",   "Activity.java", True), # Java is included
])
def test_is_backend_file_routing(path, name, expected):
    result = is_backend_file({"path": path, "name": name})
    assert result is expected, (
        f"is_backend_file({{path={path!r}}}) returned {result}, expected {expected}"
    )


# ===========================================================================
# 3  BENV001 — Hardcoded credential
# ===========================================================================

def test_benv001_hardcoded_credential():
    fi = _tmp(".py", 'api_key = "sk-abc123XYZ456secrettoken"\n')
    try:
        findings = analyze_backend_file(fi)
        assert any(f["rule_id"] == "BENV001" for f in findings), (
            f"BENV001 not triggered; got {_rule_ids(findings)}"
        )
    finally:
        _rm(fi)


# ===========================================================================
# 4  BENV002 — AWS access key pattern
# ===========================================================================

def test_benv002_aws_key():
    fi = _tmp(".env", "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n")
    try:
        findings = analyze_backend_file(fi)
        assert any(f["rule_id"] == "BENV002" for f in findings), (
            f"BENV002 not triggered; got {_rule_ids(findings)}"
        )
    finally:
        _rm(fi)


# ===========================================================================
# 5  BSQL001 — SQL injection via f-string in cursor.execute()
# ===========================================================================

def test_bsql001_sql_injection_fstring():
    fi = _tmp(".py", 'cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")\n')
    try:
        findings = analyze_backend_file(fi)
        assert any(f["rule_id"] == "BSQL001" for f in findings), (
            f"BSQL001 not triggered; got {_rule_ids(findings)}"
        )
    finally:
        _rm(fi)


# ===========================================================================
# 6  BCMD002 — PHP exec() with $_GET superglobal
# ===========================================================================

def test_bcmd002_php_exec_superglobal():
    fi = _tmp(".php", '<?php exec($_GET["cmd"]); ?>\n')
    try:
        findings = analyze_backend_file(fi)
        assert any(f["rule_id"] == "BCMD002" for f in findings), (
            f"BCMD002 not triggered; got {_rule_ids(findings)}"
        )
    finally:
        _rm(fi)


# ===========================================================================
# 7  BJWT003 — Hardcoded JWT secret
# ===========================================================================

def test_bjwt003_hardcoded_jwt_secret():
    fi = _tmp(".py", 'jwt_secret = "mySuperSecret123ABC"\n')
    try:
        findings = analyze_backend_file(fi)
        assert any(f["rule_id"] == "BJWT003" for f in findings), (
            f"BJWT003 not triggered; got {_rule_ids(findings)}"
        )
    finally:
        _rm(fi)


# ===========================================================================
# 8  BHTTP002 — TLS certificate verification disabled
# ===========================================================================

def test_bhttp002_tls_verify_false():
    fi = _tmp(".py", "response = requests.get(url, verify=False)\n")
    try:
        findings = analyze_backend_file(fi)
        assert any(f["rule_id"] == "BHTTP002" for f in findings), (
            f"BHTTP002 not triggered; got {_rule_ids(findings)}"
        )
    finally:
        _rm(fi)


# ===========================================================================
# 9  BSEC001 — Debug mode enabled
# ===========================================================================

def test_bsec001_debug_mode_enabled():
    fi = _tmp(".py", "DEBUG = True\n")
    try:
        findings = analyze_backend_file(fi)
        assert any(f["rule_id"] == "BSEC001" for f in findings), (
            f"BSEC001 not triggered; got {_rule_ids(findings)}"
        )
    finally:
        _rm(fi)


# ===========================================================================
# 10  BCRY001 — Weak MD5 hash
# ===========================================================================

def test_bcry001_weak_md5():
    fi = _tmp(".py", "import hashlib\nhash = hashlib.md5(data).hexdigest()\n")
    try:
        findings = analyze_backend_file(fi)
        assert any(f["rule_id"] == "BCRY001" for f in findings), (
            f"BCRY001 not triggered; got {_rule_ids(findings)}"
        )
    finally:
        _rm(fi)


# ===========================================================================
# 11  BSEC003 — CORS allow-all origin
# ===========================================================================

def test_bsec003_cors_allow_all():
    fi = _tmp(".py", "CORS_ORIGIN_ALLOW_ALL = True\n")
    try:
        findings = analyze_backend_file(fi)
        assert any(f["rule_id"] == "BSEC003" for f in findings), (
            f"BSEC003 not triggered; got {_rule_ids(findings)}"
        )
    finally:
        _rm(fi)


# ===========================================================================
# 12  BENV004 — Embedded private key / PEM block
# ===========================================================================

def test_benv004_embedded_private_key():
    content = "-----BEGIN RSA PRIVATE KEY-----\nMIIEo...\n-----END RSA PRIVATE KEY-----\n"
    fi = _tmp(".py", content)
    try:
        findings = analyze_backend_file(fi)
        assert any(f["rule_id"] == "BENV004" for f in findings), (
            f"BENV004 not triggered; got {_rule_ids(findings)}"
        )
    finally:
        _rm(fi)


# ===========================================================================
# 13  Non-backend file (.kt) must be skipped by analyze_backend_files()
# ===========================================================================

def test_non_backend_file_skipped():
    fi = _tmp(".kt", 'val apiKey = "AKIAIOSFODNN7EXAMPLE"\n')
    try:
        result = analyze_backend_files([fi])
        assert result["summary"]["files_analyzed"] == 0, (
            f"Expected 0 analyzed files for .kt, "
            f"got {result['summary']['files_analyzed']}"
        )
        assert result["summary"]["total_findings"] == 0, (
            f"Expected 0 findings for .kt, "
            f"got {result['summary']['total_findings']}"
        )
    finally:
        _rm(fi)


# ===========================================================================
# 14  analyze_backend_files() — mixed file list
# ===========================================================================

def test_analyze_backend_files_mixed_list():
    fi_py  = _tmp(".py",  'secret_key = "supersecretvalue123"\n')
    fi_php = _tmp(".php", '<?php exec($_POST["cmd"]); ?>\n')
    fi_kt  = _tmp(".kt",  'val x = "nothing"\n')   # must be skipped
    try:
        result = analyze_backend_files([fi_py, fi_php, fi_kt])
        assert result["summary"]["files_analyzed"] == 2, (
            f"Expected 2 analyzed files; got {result['summary']['files_analyzed']}"
        )
        assert result["summary"]["total_findings"] >= 2, (
            f"Expected ≥2 findings; got {result['summary']['total_findings']}"
        )
    finally:
        _rm(fi_py, fi_php, fi_kt)


# ===========================================================================
# 15  analyze_project_files() integration — backend findings included
# ===========================================================================

def test_analyze_project_files_includes_backend():
    fi_py  = _tmp(".py",  'api_secret = "toP$eCr3t!value999"\n')
    fi_env = _tmp(".env", "DATABASE_PASSWORD=hardcodedPass123\n")
    try:
        result = analyze_project_files([fi_py, fi_env])
        backend_hits = [
            f for f in result["findings"]
            if f.get("analyzer") == "Backend Analyzer"
        ]
        assert len(backend_hits) >= 1, (
            f"Expected ≥1 backend finding; total={result['summary']['total_findings']}, "
            f"backend_hits={len(backend_hits)}"
        )
    finally:
        _rm(fi_py, fi_env)


# ===========================================================================
# 16  Finding schema — required fields present on every finding
# ===========================================================================

def test_finding_schema_completeness():
    fi = _tmp(".py", 'api_key = "sk-abc123XYZ456secrettoken"\n')
    try:
        findings = analyze_backend_file(fi)
        assert findings, "Expected at least one finding for BENV001 test input"
        required = {
            "id", "rule_id", "severity", "title", "description",
            "affected_file", "line_number", "code_snippet", "evidence",
            "confidence", "impact", "remediation", "status",
            "proof_level", "analyzer",
        }
        for finding in findings:
            missing = required - finding.keys()
            assert not missing, f"Finding missing fields: {missing}"
    finally:
        _rm(fi)


# ===========================================================================
# 17  Severity values are constrained to allowed set
# ===========================================================================

def test_all_rules_have_valid_severity():
    valid = {"Critical", "High", "Medium", "Low", "Informational"}
    for rule in RULES:
        assert rule["severity"] in valid, (
            f"Rule {rule['id']} has invalid severity {rule['severity']!r}"
        )


# ===========================================================================
# 18  Confidence values are constrained to allowed set
# ===========================================================================

def test_all_rules_have_valid_confidence():
    valid = {"High", "Medium", "Low"}
    for rule in RULES:
        assert rule["confidence"] in valid, (
            f"Rule {rule['id']} has invalid confidence {rule['confidence']!r}"
        )


# ===========================================================================
# 19  Every rule has required metadata fields
# ===========================================================================

def test_all_rules_have_required_metadata():
    required = {"id", "title", "severity", "confidence", "pattern",
                "description", "impact", "remediation"}
    for rule in RULES:
        missing = required - rule.keys()
        assert not missing, (
            f"Rule {rule.get('id', '?')} missing metadata fields: {missing}"
        )
