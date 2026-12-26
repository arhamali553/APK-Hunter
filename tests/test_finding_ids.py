"""Tests verifying every finding receives a unique, stable, deterministic ID."""

from __future__ import annotations

import os
import pathlib
import sys
import tempfile
import zipfile

_ROOT = pathlib.Path(__file__).parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from app.analyzers.backend_analyzer import analyze_backend_file
from app.analyzers.source_analyzer import (
    analyze_project_files,
    analyze_source_file,
    ensure_finding_ids,
)
from app.engine.finding_manager import FindingManager, generate_finding_id
from app.gui.project_worker import ProjectScanWorker


def _create_11_finding_zip(secret_val: str = "sk-abc123XYZ456secrettoken") -> str:
    """Create a temp ZIP yielding 11 findings (source + backend) via ProjectScanWorker."""
    fd, zip_path = tempfile.mkstemp(suffix=".zip", prefix="test_11_findings_")
    os.close(fd)

    py_content = "\n".join([
        f'api_key = "{secret_val}"',                      # SECRET001 + BENV001 (2)
        'cursor.execute("SELECT * FROM t WHERE a=" + x)',  # SQL001 + BSQL001 (2)
        'os.system("ls")',                                 # CMD001 (1)
        'url = "http://insecure.example.com/api"',         # HTTP001 + BHTTP001 (2)
        'DEBUG = True',                                    # DEBUG001 + BSEC001 (2)
        'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"',                # BENV002 (1)
        'CORS_ORIGIN_ALLOW_ALL = True',                    # BSEC003 (1)
    ]) + "\n"

    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("app/server.py", py_content)

    return zip_path


def _run_zip_scan(zip_path: str) -> list[dict]:
    results: list[dict] = []
    errors: list[str] = []
    worker = ProjectScanWorker(zip_path, mode="Standard Scan")
    worker.scan_completed.connect(results.append)
    worker.scan_failed.connect(errors.append)
    worker.run()
    assert not errors, f"ProjectScanWorker failed: {errors}"
    assert len(results) == 1
    return results[0]["findings"]


def test_source_analyzer_sets_non_empty_unique_ids():
    fd, path = tempfile.mkstemp(suffix=".py", prefix="src_id_test_")
    os.close(fd)
    try:
        pathlib.Path(path).write_text(
            'api_key = "sk-abc123XYZ456secrettoken"\n'
            'os.system("id")\n'
            'url = "http://example.com/test"\n'
            'DEBUG = True\n',
            encoding="utf-8",
        )
        findings = analyze_source_file(path)
        assert len(findings) == 4
        ids = [f.get("id", "") for f in findings]
        assert all(isinstance(fid, str) and fid.startswith("SRC-") for fid in ids)
        assert len(set(ids)) == len(ids)
    finally:
        os.unlink(path)


def test_backend_analyzer_uses_deterministic_ids_not_random_uuid():
    fd, path = tempfile.mkstemp(suffix=".py", prefix="bak_id_test_")
    os.close(fd)
    try:
        pathlib.Path(path).write_text(
            'api_key = "sk-abc123XYZ456secrettoken"\n'
            'DEBUG = True\n',
            encoding="utf-8",
        )
        first = analyze_backend_file({"path": path, "name": "app/config.py"})
        second = analyze_backend_file({"path": path, "name": "app/config.py"})
        assert len(first) == len(second) and len(first) >= 2
        assert [f["id"] for f in first] == [f["id"] for f in second]
        assert all(f["id"].startswith("BAK-") for f in first)
    finally:
        os.unlink(path)


def test_project_scan_worker_11_findings_all_have_unique_non_empty_ids():
    zip_path = _create_11_finding_zip()
    try:
        findings = _run_zip_scan(zip_path)
        assert len(findings) == 11, (
            f"Expected 11 findings, got {len(findings)}: "
            f"{[(f.get('analyzer'), f.get('rule_id')) for f in findings]}"
        )
        ids = [f.get("id", "") for f in findings]
        assert all(isinstance(fid, str) and fid.strip() for fid in ids), (
            f"Empty/missing IDs found: {ids}"
        )
        assert len(set(ids)) == 11, f"Duplicate IDs found: {ids}"
    finally:
        os.unlink(zip_path)


def test_repeated_zip_scans_produce_identical_finding_ids():
    zip_path = _create_11_finding_zip()
    try:
        scan_1 = _run_zip_scan(zip_path)
        scan_2 = _run_zip_scan(zip_path)

        assert len(scan_1) == 11
        assert len(scan_2) == 11

        map_1 = {
            (f["analyzer"], f["rule_id"], f["affected_file"], f["line_number"]): f["id"]
            for f in scan_1
        }
        map_2 = {
            (f["analyzer"], f["rule_id"], f["affected_file"], f["line_number"]): f["id"]
            for f in scan_2
        }
        assert map_1 == map_2
    finally:
        os.unlink(zip_path)


def test_changing_vulnerable_code_or_rule_changes_id():
    zip_v1 = _create_11_finding_zip(secret_val="sk-abc123XYZ456secrettoken")
    zip_v2 = _create_11_finding_zip(secret_val="sk-zzz999DIFFERENTsecret0")
    try:
        findings_1 = _run_zip_scan(zip_v1)
        findings_2 = _run_zip_scan(zip_v2)

        by_key_1 = {(f["analyzer"], f["rule_id"], f["line_number"]): f["id"] for f in findings_1}
        by_key_2 = {(f["analyzer"], f["rule_id"], f["line_number"]): f["id"] for f in findings_2}

        # Modified line 1 (SECRET001 / BENV001) must have a new ID
        assert by_key_1[("Source Analyzer", "SECRET001", 1)] != by_key_2[("Source Analyzer", "SECRET001", 1)]
        assert by_key_1[("Backend Analyzer", "BENV001", 1)] != by_key_2[("Backend Analyzer", "BENV001", 1)]

        # Unchanged line 3 (CMD001) and line 6 (BENV002) keep identical IDs
        assert by_key_1[("Source Analyzer", "CMD001", 3)] == by_key_2[("Source Analyzer", "CMD001", 3)]
        assert by_key_1[("Backend Analyzer", "BENV002", 6)] == by_key_2[("Backend Analyzer", "BENV002", 6)]

        # Different rules at identical file/location/code produce different IDs
        id_rule_a = generate_finding_id("BENV001", "app/server.py", 1, 'x = "abc"', "ev", prefix="BAK")
        id_rule_b = generate_finding_id("BENV003", "app/server.py", 1, 'x = "abc"', "ev", prefix="BAK")
        assert id_rule_a != id_rule_b
    finally:
        os.unlink(zip_v1)
        os.unlink(zip_v2)


def test_ensure_finding_ids_preserves_existing_and_is_order_independent():
    f_backend = {
        "id": "BAK-1234567890AB",
        "rule_id": "BENV001",
        "affected_file": "app/server.py",
        "line_number": 1,
        "code_snippet": 'api_key = "secret123"',
    }
    f_source_a = {
        "rule_id": "CMD001",
        "affected_file": "app/server.py",
        "line_number": 3,
        "code_snippet": 'os.system("ls")',
    }
    f_source_b = {
        "rule_id": "DEBUG001",
        "affected_file": "app/server.py",
        "line_number": 5,
        "code_snippet": "DEBUG = True",
    }

    order_1 = [dict(f_backend), dict(f_source_a), dict(f_source_b)]
    order_2 = [dict(f_source_b), dict(f_backend), dict(f_source_a)]

    ensure_finding_ids(order_1)
    ensure_finding_ids(order_2)

    assert order_1[0]["id"] == "BAK-1234567890AB"
    assert order_2[1]["id"] == "BAK-1234567890AB"
    assert order_1[1]["id"] == order_2[2]["id"]
    assert order_1[2]["id"] == order_2[0]["id"]


def test_analyze_project_files_all_findings_have_ids():
    fd, path = tempfile.mkstemp(suffix=".py", prefix="proj_id_test_")
    os.close(fd)
    try:
        pathlib.Path(path).write_text(
            'api_key = "sk-abc123XYZ456secrettoken"\n'
            'os.system("whoami")\n',
            encoding="utf-8",
        )
        res = analyze_project_files([{"path": path, "name": "app.py"}])
        findings = res["findings"]
        assert len(findings) >= 2
        ids = [f.get("id", "") for f in findings]
        assert all(isinstance(fid, str) and fid.strip() for fid in ids)
        assert len(set(ids)) == len(ids)
    finally:
        os.unlink(path)


def test_finding_manager_preserves_valid_id_and_ignores_duplicate_counters():
    fm = FindingManager()
    existing = {
        "id": "BAK-AABBCCDDEEFF",
        "severity": "High",
        "title": "Existing Finding",
        "affected_file": "app/server.py",
        "evidence": "test",
        "confidence": "High",
        "impact": "impact",
        "remediation": "fix",
    }
    assert fm.add(existing, analyzer_prefix="SS") is True
    # Duplicate rejection should not advance SS counter
    assert fm.add(dict(existing, id=""), analyzer_prefix="SS") is False
    assert fm.add({
        "severity": "High",
        "title": "New Finding Without ID",
        "affected_file": "classes.dex",
        "evidence": "test2",
        "confidence": "High",
        "impact": "impact",
        "remediation": "fix",
    }, analyzer_prefix="SS") is True

    ids = [f["id"] for f in fm.get_sorted()]
    assert ids == ["BAK-AABBCCDDEEFF", "SS-001"]
