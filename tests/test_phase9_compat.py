"""Phase 9 M9 — Backward Compatibility, Project Metadata, and Schema Round-Trip Tests."""

from __future__ import annotations

import json
from pathlib import Path

from PySide6.QtCore import QSettings
from PySide6.QtWidgets import QApplication

import app.core.audit as audit_module
import app.core.project_metadata as pm_mod
import app.core.scan_history as sh_mod
import app.core.workspace as ws_mod
from app.core.policy import evaluate_policy
from app.core.project_metadata import (
    delete_project_metadata,
    get_project_metadata,
    get_projects_for_workspace,
    list_project_metadata,
    load_project_metadata,
    set_project_metadata,
)
from app.core.scan_history import (
    load_scan_history,
    record_completed_scan,
    save_scan_history,
)
from app.core.workspace import filter_history_by_workspace, get_active_workspace


def _app() -> QApplication:
    app = QApplication.instance()
    if app is None:
        app = QApplication([])
    return app


def test_old_scan_history_records_without_project_metadata_load_cleanly(tmp_path: Path, monkeypatch):
    """Legacy Phase 5/6 scan history records without Phase 9 fields load unchanged."""
    hist_dir = tmp_path / "history"
    hist_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(sh_mod, "_history_dir", lambda: hist_dir)

    legacy_record = {
        "scan_id": "LEGACY-001",
        "timestamp": "2025-06-01T10:00:00Z",
        "display_time": "2025-06-01 10:00:00",
        "file_name": "legacy.apk",
        "file_path": "/tmp/legacy.apk",
        "input_type": "APK",
        "scan_mode": "Standard Scan",
        "duration": 2.5,
        "status": "Completed",
        "sha256": "abc123",
        "package_name": "com.example.legacy",
        "total_findings": 1,
        "severity_counts": {"Critical": 0, "High": 1, "Medium": 0, "Low": 0, "Informational": 0},
        "cache_hit": False,
        "result_snapshot": {"findings": [{"id": "f1", "severity": "High"}]},
    }
    assert save_scan_history([legacy_record]) is True

    loaded = load_scan_history()
    assert len(loaded) == 1
    assert loaded[0]["scan_id"] == "LEGACY-001"
    assert loaded[0].get("project_metadata") is None

    # No active workspace -> all records returned
    assert get_active_workspace() is None
    assert len(filter_history_by_workspace(loaded, None)) == 1


def test_scan_history_project_metadata_round_trip(tmp_path: Path, monkeypatch):
    """Extended scan_history schema persists and restores project_metadata."""
    hist_dir = tmp_path / "history"
    hist_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(sh_mod, "_history_dir", lambda: hist_dir)

    scan_result = {
        "apk_path": "/tmp/payments.apk",
        "metadata": {"package_name": "com.acme.payments"},
        "findings": [
            {"id": "f_1", "rule_id": "SECRET001", "severity": "Critical", "status": "Potential"}
        ],
        "summary": {
            "total_findings": 1,
            "severity_counts": {"Critical": 1, "High": 0, "Medium": 0, "Low": 0, "Informational": 0},
            "scan_duration": 1.25,
        },
    }
    meta = {
        "owner": "Security Team",
        "contact": "sec@acme.test",
        "business_unit": "Payments",
        "criticality": "Critical",
        "compliance_frameworks": ["PCI-DSS", "MASVS"],
        "tags": ["mobile", "tier-1"],
    }

    rec = record_completed_scan(
        scan_result,
        file_path="/tmp/payments.apk",
        scan_mode="Deep Scan",
        sha256="deadbeef",
        project_metadata=meta,
    )
    assert rec is not None
    assert rec["project_metadata"] == meta

    loaded = load_scan_history()
    assert len(loaded) == 1
    assert loaded[0]["project_metadata"]["owner"] == "Security Team"
    assert loaded[0]["project_metadata"]["compliance_frameworks"] == ["PCI-DSS", "MASVS"]
    assert loaded[0]["project_metadata"]["tags"] == ["mobile", "tier-1"]


def test_project_metadata_crud_persistence_and_corruption_recovery(tmp_path: Path, monkeypatch):
    """project_metadata module supports CRUD, workspace filtering, and corrupt JSON recovery."""
    pm_dir = tmp_path / "pm"
    pm_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(pm_mod, "_metadata_dir", lambda: pm_dir)

    assert set_project_metadata(
        "apk:com.acme.app1",
        owner="Alice",
        contact="alice@acme.test",
        business_unit="Core",
        criticality="High",
        compliance_frameworks=["SOC2"],
        tags=["android"],
    ) is True
    assert set_project_metadata("apk:com.acme.app2", owner="Bob", criticality="Low") is True

    got = get_project_metadata("apk:com.acme.app1")
    assert got["owner"] == "Alice"
    assert got["criticality"] == "High"
    assert got["compliance_frameworks"] == ["SOC2"]
    assert len(list_project_metadata()) == 2

    ws_projects = get_projects_for_workspace(["apk:com.acme.app1", "apk:missing"])
    assert list(ws_projects.keys()) == ["apk:com.acme.app1"]

    assert delete_project_metadata("apk:com.acme.app2") is True
    assert get_project_metadata("apk:com.acme.app2") == {}

    # Corrupted JSON recovery
    (pm_dir / "project_metadata.json").write_text("{corrupt", encoding="utf-8")
    recovered = load_project_metadata()
    assert recovered["projects"] == {}


def test_optional_phase9_features_and_qsettings_compatibility(tmp_path: Path):
    """App works with empty workspaces, no active policy, legacy audit logs, and empty QSettings."""
    _app()
    from app.gui.main_window import MainWindow

    # Empty policy evaluation
    res = evaluate_policy([{"id": "f1", "severity": "High"}], None)
    assert res["compliance_status"] == "not_applicable"
    assert res["compliant"] is True

    # Legacy audit log compatibility
    legacy_audit = audit_module.AUDIT_DIR / "audit_2020-Q1.jsonl"
    legacy_audit.write_text('{"event":"legacy_scan"}\n', encoding="utf-8")
    detailed = audit_module.verify_integrity_detailed()
    assert detailed["valid"] is True
    assert detailed["has_legacy_gaps"] is True
    assert detailed["continuous_integrity_verified"] is False

    # MainWindow startup with blank QSettings
    settings = QSettings(str(tmp_path / "empty_settings.ini"), QSettings.Format.IniFormat)
    win = MainWindow(settings=settings)
    try:
        assert win._pages.currentWidget() is win._scroll
        assert win._policy_view is not None
        assert win._audit_view is not None
        assert win._governance_dashboard is not None
    finally:
        win.close()
