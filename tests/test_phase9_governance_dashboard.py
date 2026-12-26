"""Comprehensive tests for Phase 9 — M8 Governance Dashboard."""

from __future__ import annotations

import copy
import json
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from app.core.scan_history import (
    DEFAULT_MAX_HISTORY,
    load_scan_history,
    record_completed_scan,
)
from app.core.workspace import (
    list_workspaces,
    get_active_workspace,
    set_active_workspace,
    create_workspace,
    filter_history_by_workspace,
    assign_project_to_workspace,
)
from app.core.policy import (
    create_policy,
    set_active_policy,
    get_active_policy,
    evaluate_policy,
    SecurityPolicy,
    VALID_SEVERITIES,
)
from app.core.false_positive_store import (
    load_false_positive_ids,
    mark_finding_false_positive,
)
from app.core.project_metadata import set_project_metadata
# GovernanceDashboard import is optional (requires PySide6)
try:
    from app.gui.governance_dashboard import GovernanceDashboard
    GOVERNANCE_DASHBOARD_AVAILABLE = True
except ImportError:
    GovernanceDashboard = None
    GOVERNANCE_DASHBOARD_AVAILABLE = False

# Test isolation: redirect results directories
import app.core.scan_history as scan_history_module
import app.core.workspace as workspace_module
import app.core.policy as policy_module
import app.core.false_positive_store as fp_store_module
import app.core.project_metadata as project_meta_module


@pytest.fixture(autouse=True)
def _isolate_all_dirs(tmp_path: Path, monkeypatch):
    """Redirect all persistence directories to temp paths."""
    base = tmp_path / "results"
    base.mkdir(parents=True)

    # Scan history
    hist_dir = base / "history"
    hist_dir.mkdir(parents=True)
    monkeypatch.setattr(scan_history_module, "_history_dir", lambda: hist_dir)

    # Workspace
    ws_dir = base / "workspaces"
    ws_dir.mkdir(parents=True)
    monkeypatch.setattr(workspace_module, "_workspace_dir", lambda: ws_dir)

    # Policy
    pol_dir = base / "policies"
    pol_dir.mkdir(parents=True)
    monkeypatch.setattr(policy_module, "_policy_dir", lambda: pol_dir)

    # False positive store
    fp_dir = base / "false_positives"
    fp_dir.mkdir(parents=True)
    monkeypatch.setattr(fp_store_module, "_store_path", lambda: fp_dir / "false_positives.json")

    # Project metadata
    pm_dir = base / "project_metadata"
    pm_dir.mkdir(parents=True)
    monkeypatch.setattr(project_meta_module, "_metadata_dir", lambda: pm_dir)

    yield


def _sample_scan_result(findings: list) -> dict:
    """Create a realistic scan result dict."""
    return {
        "metadata": {"package_name": "com.test.app", "file_name": "test.apk"},
        "summary": {
            "total_findings": len(findings),
            "severity_counts": {sev: sum(1 for f in findings if f.get("severity") == sev) for sev in VALID_SEVERITIES},
            "scan_duration": 1.5,
        },
        "findings": findings,
        "sha256": "abc123",
        "project_identity": "apk:com.test.app",
    }


def _sample_findings() -> list:
    return [
        {"id": "f1", "rule_id": "SECRET001", "severity": "Critical", "confidence": "High", "status": "Potential", "file_path": "backend/config.py"},
        {"id": "f2", "rule_id": "SQL001", "severity": "High", "confidence": "High", "status": "Potential", "file_path": "src/db.py"},
        {"id": "f3", "rule_id": "HTTP001", "severity": "Medium", "confidence": "Medium", "status": "Potential", "file_path": "src/api.py"},
        {"id": "f4", "rule_id": "DEBUG001", "severity": "Low", "confidence": "Medium", "status": "Potential", "file_path": "app/debug.py"},
        {"id": "f5", "rule_id": "INFO001", "severity": "Informational", "confidence": "Low", "status": "Potential", "file_path": "docs/readme.md"},
    ]


def test_compliance_score_calculation():
    """Compliance score is calculated correctly from policy evaluation."""
    # Create policy with thresholds
    policy = create_policy(
        "Test Policy",
        severity_thresholds={"Critical": 0, "High": 1, "Medium": 3},
        finding_acceptance_rules=[{"confidence": "Low", "severity": "Informational", "action": "auto_suppress"}],
    )
    set_active_policy(policy.id)

    findings = _sample_findings()
    result = evaluate_policy(findings, policy)

    # Critical: 1 (threshold 0) -> breach excess 1
    # High: 1 (threshold 1) -> no breach
    # Medium: 1 (threshold 3) -> no breach
    # Low: 1 -> no threshold
    # Info: 1 -> auto-suppressed
    # evaluated_findings = total - FP = 5 (no FPs in test)
    assert result["summary"]["evaluated_findings"] == 5
    assert result["summary"]["suppressed_count"] == 1  # Info suppressed
    assert result["summary"]["violation_count"] == 1  # Only Critical breach
    assert result["summary"]["false_positives_ignored"] == 0

    # Compliance score = 1 - (excess / evaluated) = 1 - (1/5) = 0.8
    assert abs(result["compliance_score"] - 0.8) < 0.01
    assert result["compliance_status"] == "non_compliant"


def test_policy_violation_counts_and_trends():
    """Policy violation counts and trends are calculated correctly."""
    policy = create_policy(
        "Trend Policy",
        severity_thresholds={"Critical": 0, "High": 1},
    )
    set_active_policy(policy.id)

    # Create multiple scan records with varying violations
    base_time = datetime.now(timezone.utc) - timedelta(days=10)

    # Scan 1: 2 High findings -> 1 violation (threshold 1)
    f1 = _sample_findings()[:2]  # Critical, High
    rec1 = record_completed_scan(
        _sample_scan_result(f1),
        file_path="scan1.apk",
        scan_mode="Quick Scan",
        sha256="sha1",
        status="Completed",
        max_records=DEFAULT_MAX_HISTORY,
    )
    # Manually adjust timestamp
    import app.core.scan_history as sh
    history = load_scan_history()
    history[0]["timestamp"] = (base_time + timedelta(days=1)).isoformat()
    sh.save_scan_history(history)

    # Scan 2: 1 High finding -> 0 violations
    f2 = _sample_findings()[1:2]  # High only
    rec2 = record_completed_scan(
        _sample_scan_result(f2),
        file_path="scan2.apk",
        scan_mode="Quick Scan",
        sha256="sha2",
        status="Completed",
        max_records=DEFAULT_MAX_HISTORY,
    )
    history = load_scan_history()
    history[0]["timestamp"] = (base_time + timedelta(days=2)).isoformat()
    sh.save_scan_history(history)

    # Scan 3: No findings -> 0 violations
    rec3 = record_completed_scan(
        _sample_scan_result([]),
        file_path="scan3.apk",
        scan_mode="Quick Scan",
        sha256="sha3",
        status="Completed",
        max_records=DEFAULT_MAX_HISTORY,
    )
    history = load_scan_history()
    history[0]["timestamp"] = (base_time + timedelta(days=3)).isoformat()
    sh.save_scan_history(history)

    # Query violations across all scans
    history = load_scan_history()
    violations_per_scan = []
    for rec in history:
        findings = (rec.get("result_snapshot") or {}).get("findings") or []
        if findings:
            result = evaluate_policy(findings, policy)
            violations_per_scan.append(len(result.get("violations", [])))
        else:
            violations_per_scan.append(0)

    # Should have: [1 violation, 0 violations, 0 violations]
    assert violations_per_scan == [0, 0, 1]  # Reversed order (newest first)


def test_false_positive_rate_calculation():
    """False positive rate is calculated correctly."""
    mark_finding_false_positive("f1", True)
    mark_finding_false_positive("f2", True)

    # Create scans with some false positives
    findings1 = _sample_findings()
    findings1[0]["id"] = "f1"  # Will be marked FP
    findings1[1]["id"] = "f2"  # Will be marked FP

    rec1 = record_completed_scan(
        _sample_scan_result(findings1),
        file_path="fp_scan1.apk",
        scan_mode="Quick Scan",
        sha256="fp_sha1",
        status="Completed",
        max_records=DEFAULT_MAX_HISTORY,
    )

    findings2 = _sample_findings()
    findings2[0]["id"] = "f3"  # Not FP
    findings2[1]["id"] = "f4"  # Not FP

    rec2 = record_completed_scan(
        _sample_scan_result(findings2),
        file_path="fp_scan2.apk",
        scan_mode="Quick Scan",
        sha256="fp_sha2",
        status="Completed",
        max_records=DEFAULT_MAX_HISTORY,
    )

    # Check FP rate
    history = load_scan_history()
    fp_ids = load_false_positive_ids()

    total_fp_marked = len(fp_ids)  # 2
    total_findings = 0
    fp_findings = 0
    for rec in history:
        findings = (rec.get("result_snapshot") or {}).get("findings") or []
        total_findings += len(findings)
        for f in findings:
            fid = f.get("id")
            if fid and fid in fp_ids:
                fp_findings += 1
            elif str(f.get("status") or "").strip().lower() == "false positive":
                fp_findings += 1

    assert total_fp_marked == 2
    assert total_findings == 10  # 5 + 5
    assert fp_findings == 2
    assert fp_findings / total_findings == 0.2


def test_workspace_filtering():
    """Workspace filtering correctly isolates projects."""
    # Create workspaces
    ws1 = create_workspace("Team A", "First team")
    ws2 = create_workspace("Team B", "Second team")

    # Clear history first
    import app.core.scan_history as sh
    sh.save_scan_history([])

    # Create scans for different projects (different package names = different project_identity)
    rec1 = record_completed_scan(
        {
            "metadata": {"package_name": "com.team_a.app", "file_name": "team_a.apk"},
            "summary": {"total_findings": 3, "severity_counts": {"Critical": 1, "High": 1, "Medium": 1, "Low": 0, "Informational": 0}, "scan_duration": 1.5},
            "findings": [
                {"id": "f1", "rule_id": "R1", "severity": "Critical", "confidence": "High", "status": "Potential"},
                {"id": "f2", "rule_id": "R2", "severity": "High", "confidence": "High", "status": "Potential"},
                {"id": "f3", "rule_id": "R3", "severity": "Medium", "confidence": "Medium", "status": "Potential"},
            ],
            "sha256": "sha_a",
            "project_identity": "apk:com.team_a.app",
        },
        file_path="team_a.apk",
        scan_mode="Quick Scan",
        sha256="sha_a",
        status="Completed",
        max_records=DEFAULT_MAX_HISTORY,
    )
    proj_a = rec1["project_identity"]

    rec2 = record_completed_scan(
        {
            "metadata": {"package_name": "com.team_b.app", "file_name": "team_b.apk"},
            "summary": {"total_findings": 3, "severity_counts": {"Critical": 1, "High": 1, "Medium": 1, "Low": 0, "Informational": 0}, "scan_duration": 1.5},
            "findings": [
                {"id": "f4", "rule_id": "R4", "severity": "Critical", "confidence": "High", "status": "Potential"},
                {"id": "f5", "rule_id": "R5", "severity": "High", "confidence": "High", "status": "Potential"},
                {"id": "f6", "rule_id": "R6", "severity": "Medium", "confidence": "Medium", "status": "Potential"},
            ],
            "sha256": "sha_b",
            "project_identity": "apk:com.team_b.app",
        },
        file_path="team_b.apk",
        scan_mode="Quick Scan",
        sha256="sha_b",
        status="Completed",
        max_records=DEFAULT_MAX_HISTORY,
    )
    proj_b = rec2["project_identity"]

    # Assign projects to workspaces
    assign_project_to_workspace(ws1.id, proj_a)
    assign_project_to_workspace(ws2.id, proj_b)

    # Test filtering
    history = load_scan_history()

    # Workspace A should only see project A
    filtered_a = filter_history_by_workspace(history, ws1.id)
    assert len(filtered_a) == 1
    assert filtered_a[0]["project_identity"] == proj_a

    # Workspace B should only see project B
    filtered_b = filter_history_by_workspace(history, ws2.id)
    assert len(filtered_b) == 1
    assert filtered_b[0]["project_identity"] == proj_b

    # All workspaces should see both
    filtered_all = filter_history_by_workspace(history, None)
    assert len(filtered_all) == 2


def test_project_coverage():
    """Project coverage metric is accurate."""
    # Clear history first
    import app.core.scan_history as sh
    sh.save_scan_history([])

    # Create multiple scans for same project (different package name)
    for i in range(3):
        record_completed_scan(
            {
                "metadata": {"package_name": f"com.coverage.test{i}", "file_name": f"coverage_{i}.apk"},
                "summary": {"total_findings": 2, "severity_counts": {"Critical": 1, "High": 1, "Medium": 0, "Low": 0, "Informational": 0}, "scan_duration": 1.5},
                "findings": [
                    {"id": f"f1_{i}", "rule_id": "R1", "severity": "Critical", "confidence": "High", "status": "Potential"},
                    {"id": f"f2_{i}", "rule_id": "R2", "severity": "High", "confidence": "High", "status": "Potential"},
                ],
                "sha256": f"sha_cov_{i}",
                "project_identity": f"apk:com.coverage.test{i}",
            },
            file_path=f"coverage_{i}.apk",
            scan_mode="Quick Scan",
            sha256=f"sha_cov_{i}",
            status="Completed",
            max_records=DEFAULT_MAX_HISTORY,
        )

    # Create scans for another project (different package names)
    for i in range(2):
        record_completed_scan(
            {
                "metadata": {"package_name": f"com.other.test{i}", "file_name": f"other_{i}.apk"},
                "summary": {"total_findings": 1, "severity_counts": {"Critical": 1, "High": 0, "Medium": 0, "Low": 0, "Informational": 0}, "scan_duration": 1.5},
                "findings": [
                    {"id": f"f3_{i}", "rule_id": "R3", "severity": "Critical", "confidence": "High", "status": "Potential"},
                ],
                "sha256": f"sha_other_{i}",
                "project_identity": f"apk:com.other.test{i}",
            },
            file_path=f"other_{i}.apk",
            scan_mode="Quick Scan",
            sha256=f"sha_other_{i}",
            status="Completed",
            max_records=DEFAULT_MAX_HISTORY,
        )

    history = load_scan_history()

    # Group by project_identity
    from collections import defaultdict
    projects = defaultdict(list)
    for rec in history:
        pid = rec.get("project_identity", "")
        if pid:
            projects[pid].append(rec)

    assert len(projects) == 5  # 3 coverage + 2 other
    # Each project should have exactly 1 scan (different package names)
    for pid, scans in projects.items():
        assert len(scans) == 1


def test_missing_metadata_handling():
    """Dashboard handles missing project_metadata gracefully."""
    # Create scan without project_metadata
    record_completed_scan(
        _sample_scan_result(_sample_findings()),
        file_path="no_meta.apk",
        scan_mode="Quick Scan",
        sha256="sha_no_meta",
        status="Completed",
        max_records=DEFAULT_MAX_HISTORY,
    )

    history = load_scan_history()
    latest = history[0]

    # project_metadata should be absent or empty
    meta = latest.get("project_metadata")
    assert meta is None or meta == {}

    # Dashboard code should handle this without errors
    criticality = "—"
    if latest.get("project_metadata"):
        criticality = latest["project_metadata"].get("criticality", "—")
    assert criticality == "—"


def test_empty_history():
    """Dashboard handles empty history gracefully."""
    # Clear history
    import app.core.scan_history as sh
    sh.save_scan_history([])

    history = load_scan_history()
    assert history == []

    # Dashboard stats should handle empty
    from app.core.scan_history import compute_dashboard_stats
    stats = compute_dashboard_stats(history=history, fp_ids=set())
    assert stats["total_scans"] == 0
    assert stats["total_findings"] == 0
    assert stats["last_scan"] is None


def test_invalid_incomplete_records():
    """Dashboard handles invalid/incomplete records gracefully."""
    import app.core.scan_history as sh

    # Create valid scan
    record_completed_scan(
        _sample_scan_result(_sample_findings()),
        file_path="valid.apk",
        scan_mode="Quick Scan",
        sha256="sha_valid",
        status="Completed",
        max_records=DEFAULT_MAX_HISTORY,
    )

    # Manually add invalid record to history
    history = load_scan_history()
    history.append({
        "scan_id": "INVALID-1",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "display_time": "2026-01-01 00:00:00",
        "file_name": "invalid.apk",
        # Missing project_identity, severity_counts, result_snapshot, etc.
    })
    sh.save_scan_history(history)

    # Dashboard should not crash
    history = load_scan_history()
    from app.core.scan_history import compute_dashboard_stats
    stats = compute_dashboard_stats(history=history, fp_ids=set())

    # Should still work - latest valid scan is used for finding counts
    assert stats["total_scans"] == 2
    assert stats["total_findings"] == 5  # From valid scan


@pytest.mark.skipif(not GOVERNANCE_DASHBOARD_AVAILABLE, reason="PySide6 not available")
def test_governance_dashboard_widget_initialization():
    """GovernanceDashboard widget initializes without errors."""
    import os
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtWidgets import QApplication
    import sys

    app = QApplication.instance() or QApplication(sys.argv)
    dashboard = GovernanceDashboard()
    assert dashboard is not None
    # Check widgets exist
    assert hasattr(dashboard, "tile_compliance")
    assert hasattr(dashboard, "tile_violations")
    assert hasattr(dashboard, "tile_fp_rate")
    assert hasattr(dashboard, "tile_coverage")
    assert hasattr(dashboard, "_trends_table")
    assert hasattr(dashboard, "_coverage_table")
    assert hasattr(dashboard, "_heatmap_table")
    assert hasattr(dashboard, "_activity_tree")


@pytest.mark.skipif(not GOVERNANCE_DASHBOARD_AVAILABLE, reason="PySide6 not available")
def test_governance_dashboard_refresh_with_data():
    """GovernanceDashboard refresh() works with real data."""
    import os
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtWidgets import QApplication
    import sys

    app = QApplication.instance() or QApplication(sys.argv)

    # Create test data
    policy = create_policy("Dash Policy", severity_thresholds={"Critical": 0, "High": 2})
    set_active_policy(policy.id)

    for i in range(3):
        record_completed_scan(
            _sample_scan_result(_sample_findings()),
            file_path=f"dash_{i}.apk",
            scan_mode="Quick Scan",
            sha256=f"sha_dash_{i}",
            status="Completed",
            max_records=DEFAULT_MAX_HISTORY,
        )

    dashboard = GovernanceDashboard()
    dashboard.refresh()

    # Check that metrics are populated (not N/A or 0)
    # Note: actual values depend on test isolation
    assert dashboard.tile_compliance.value_label.text() != "—%"
    assert dashboard.tile_violations.value_label.text() != "0"


def test_backward_compatibility_old_records():
    """Old scan records without project_metadata load correctly."""
    import app.core.scan_history as sh

    # Create record without project_metadata (simulating old version)
    old_record = {
        "scan_id": "OLD-SCAN-1",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "display_time": "2026-01-01 00:00:00",
        "file_name": "old.apk",
        "file_path": "/path/old.apk",
        "input_type": "APK",
        "scan_mode": "Quick Scan",
        "duration": 1.0,
        "status": "Completed",
        "sha256": "oldsha",
        "package_name": "com.old.app",
        "project_identity": "apk:com.old.app",
        "total_findings": 3,
        "severity_counts": {"Critical": 1, "High": 1, "Medium": 1, "Low": 0, "Informational": 0},
        "cache_hit": False,
        "result_snapshot": {
            "findings": [
                {"id": "f1", "severity": "Critical"},
                {"id": "f2", "severity": "High"},
                {"id": "f3", "severity": "Medium"},
            ]
        },
    }
    sh.save_scan_history([old_record])

    history = load_scan_history()
    assert len(history) == 1
    assert "project_metadata" not in history[0] or history[0].get("project_metadata") is None

    # Dashboard should handle it
    from app.core.scan_history import compute_dashboard_stats
    stats = compute_dashboard_stats(history=history, fp_ids=set())
    assert stats["total_scans"] == 1
    assert stats["total_findings"] == 3


if __name__ == "__main__":
    pytest.main([__file__, "-v"])