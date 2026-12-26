"""Phase 9 M10 — Governance Settings, Audit Event Wiring, and End-to-End Integration Tests."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QSettings
from PySide6.QtWidgets import QApplication

import app.core.audit as audit_module
import app.core.scan_history as sh_mod
from app.core.audit import query_events, verify_integrity
from app.core.policy import create_policy, get_active_policy, set_active_policy
from app.core.workspace import create_workspace
from app.gui.main_window import MainWindow
from app.gui.settings_view import SettingsView


def _app() -> QApplication:
    app = QApplication.instance()
    if app is None:
        app = QApplication([])
    return app


def test_settings_view_governance_preferences_round_trip(tmp_path: Path):
    _app()
    pol = create_policy("M10 Policy", severity_thresholds={"Critical": 0})
    assert pol is not None

    settings_file = tmp_path / "m10_settings.ini"
    s = QSettings(str(settings_file), QSettings.Format.IniFormat)

    view = SettingsView()
    try:
        view.load_from_settings(s)
        idx = view._policy_combo.findData(pol.id)
        assert idx >= 0
        view._policy_combo.setCurrentIndex(idx)
        view._chk_audit_logging.setChecked(False)
        view._chk_auto_policy_eval.setChecked(False)

        saved = view.save_to_settings(s)
        assert saved["audit_logging_enabled"] is False
        assert saved["auto_policy_eval"] is False
        assert saved["active_policy_id"] == pol.id

        view2 = SettingsView()
        try:
            s2 = QSettings(str(settings_file), QSettings.Format.IniFormat)
            view2.load_from_settings(s2)
            assert view2._chk_audit_logging.isChecked() is False
            assert view2._chk_auto_policy_eval.isChecked() is False
        finally:
            view2.close()
    finally:
        view.close()


def test_mainwindow_wires_real_audit_events_and_respects_toggle(tmp_path: Path, monkeypatch):
    _app()
    hist_dir = tmp_path / "hist"
    hist_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(sh_mod, "_history_dir", lambda: hist_dir)

    pol = create_policy("M10 Gate", severity_thresholds={"Critical": 0, "High": 0})
    ws = create_workspace("M10 Workspace")
    assert pol is not None and ws is not None

    settings = QSettings(str(tmp_path / "mw_m10.ini"), QSettings.Format.IniFormat)
    win = MainWindow(settings=settings)
    try:
        # 1. Workspace switch logs workspace_switched
        win._on_workspace_changed(ws.id)
        # 2. Policy activation logs policy_activated
        set_active_policy(pol.id)
        win._on_policy_changed(pol.id)
        # 3. Settings applied logs settings_changed
        win._on_settings_applied({
            "default_export_dir": "",
            "remember_last_dir": True,
            "scan_log_expanded": False,
            "confirm_history_delete": True,
            "history_retention": 50,
            "audit_logging_enabled": True,
            "auto_policy_eval": True,
            "active_policy_id": pol.id,
        })
        # 4. Scan completion logs scan_completed
        win._apk_path = str(tmp_path / "sample.apk")
        win._sha256 = "abc123"
        finding = {
            "id": "f_m10",
            "rule_id": "SECRET001",
            "title": "Hardcoded Key",
            "severity": "High",
            "confidence": "High",
            "status": "Potential",
        }
        win._on_scan_completed({
            "apk_path": win._apk_path,
            "metadata": {"package_name": "com.m10.app"},
            "findings": [finding],
            "summary": {
                "total_findings": 1,
                "severity_counts": {"Critical": 0, "High": 1, "Medium": 0, "Low": 0, "Informational": 0},
                "scan_duration": 0.4,
            },
        })
        # 5. FP toggle logs finding_fp_toggled
        win._set_finding_false_positive(finding, True)
        # 6. Scan cancelled & scan failed & policy created/edited & export completed
        win._on_scan_failed("Scan cancelled by user.")
        win._on_scan_failed("Corrupted archive")
        win._policy_view.policy_created.emit(pol.id, pol.name)
        win._policy_view.policy_edited.emit(pol.id, [{"field": "High", "new": 0}])
        win._pending_export_meta = {
            "scan_id": "S-EXPORT",
            "format": "html",
            "include_fp": False,
            "severities": ["Critical", "High"],
        }
        win._on_export_completed(str(tmp_path / "report.html"))

        events = query_events(limit=50)
        event_types = {e["event"] for e in events}
        assert "workspace_switched" in event_types
        assert "policy_activated" in event_types
        assert "policy_created" in event_types
        assert "policy_changed" in event_types
        assert "settings_changed" in event_types
        assert "scan_completed" in event_types
        assert "scan_cancelled" in event_types
        assert "scan_failed" in event_types
        assert "finding_fp_toggled" in event_types
        assert "export_report" in event_types
        assert verify_integrity()["valid"] is True

        # AuditView shows the recorded events
        win._audit_view.refresh()
        assert win._audit_view._table.rowCount() >= 5

        # Disabling audit_logging_enabled stops new event emission
        count_before = len(query_events(limit=100))
        win._on_settings_applied({
            "default_export_dir": "",
            "remember_last_dir": True,
            "scan_log_expanded": False,
            "confirm_history_delete": True,
            "history_retention": 50,
            "audit_logging_enabled": False,
            "auto_policy_eval": True,
            "active_policy_id": pol.id,
        })
        win._on_workspace_changed("")
        assert len(query_events(limit=100)) == count_before
        assert get_active_policy().id == pol.id
    finally:
        win.close()

