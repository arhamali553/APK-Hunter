"""Phase 9 M9 — PolicyView (M4), AuditView (M6), and MainWindow Integration Tests."""

from __future__ import annotations

import copy
from pathlib import Path

from PySide6.QtCore import QSettings
from PySide6.QtWidgets import QApplication, QDialog, QMessageBox

import app.core.audit as audit_module
import app.core.policy as policy_module
import app.core.scan_history as sh_mod
from app.core.audit import log_event
from app.core.policy import create_policy, get_active_policy, set_active_policy
from app.gui.audit_view import AuditView
from app.gui.main_window import MainWindow
from app.gui.policy_view import PolicyEditorDialog, PolicyView


def _app() -> QApplication:
    app = QApplication.instance()
    if app is None:
        app = QApplication([])
    return app


def test_policy_editor_dialog_validation_and_payload(tmp_path: Path):
    _app()
    dlg = PolicyEditorDialog()
    try:
        # Empty name blocked
        dlg._name_edit.setText("   ")
        dlg._on_accept()
        assert not dlg._notice.isHidden()

        # Invalid JSON blocked
        dlg._name_edit.setText("Prod Policy")
        dlg._overrides_edit.setPlainText("{bad json")
        dlg._on_accept()
        assert not dlg._notice.isHidden()

        # Valid payload accepted
        dlg._overrides_edit.setPlainText('{"SECRET001": {"severity": "Critical"}}')
        dlg._acceptance_edit.setPlainText('[{"rule_id": "DEBUG001", "action": "auto_suppress"}]')
        dlg._on_accept()
        payload = dlg.get_payload()
        assert payload["name"] == "Prod Policy"
        assert payload["rule_overrides"]["SECRET001"]["severity"] == "Critical"
        assert payload["finding_acceptance_rules"][0]["action"] == "auto_suppress"
    finally:
        dlg.close()


def test_policy_view_crud_activation_and_readonly_evaluation(tmp_path: Path, monkeypatch):
    _app()
    view = PolicyView()
    try:
        emitted = []
        view.policy_changed.connect(emitted.append)

        # Create custom strict policy
        pol = create_policy(
            name="Strict Gate",
            severity_thresholds={"Critical": 0, "High": 0},
            rule_overrides={"SECRET001": {"severity": "Critical"}},
        )
        assert pol is not None
        view.refresh()

        # Select created policy and activate it
        for idx in range(view._list.count()):
            item = view._list.item(idx)
            if item.data(0x0100) == pol.id:  # Qt.ItemDataRole.UserRole
                view._list.setCurrentItem(item)
                break
        view._on_activate_selected()
        assert get_active_policy().id == pol.id
        assert emitted[-1] == pol.id

        # Evaluate findings (read-only, must not mutate input dicts)
        findings = [
            {
                "id": "f1",
                "rule_id": "SECRET001",
                "title": "Hardcoded Secret",
                "severity": "High",
                "confidence": "High",
                "status": "Potential",
            }
        ]
        snapshot = copy.deepcopy(findings)
        eval_res = view.evaluate_findings(findings)
        assert findings == snapshot
        assert eval_res["compliance_status"] == "non_compliant"
        assert not view._violations_table.isHidden()
        assert view._violations_table.rowCount() == 1

        # Disable active policy
        view._on_disable_policy()
        assert get_active_policy() is None
        assert emitted[-1] == ""

        # Delete created policy with confirmation
        monkeypatch.setattr(QMessageBox, "question", lambda *a, **kw: QMessageBox.StandardButton.Yes)
        for idx in range(view._list.count()):
            item = view._list.item(idx)
            if item.data(0x0100) == pol.id:
                view._list.setCurrentItem(item)
                break
        view._on_delete_selected()
        assert policy_module.get_policy(pol.id) is None
    finally:
        view.close()


def test_audit_view_displays_filters_and_verifies_events():
    _app()
    log_event("scan_started", workspace="ws1", project="app1", scan_id="S-1")
    log_event("export_report", workspace="ws1", project="app1", scan_id="S-1", format="html")
    log_event("policy_activated", policy_id="pol_default")

    view = AuditView()
    try:
        view.refresh()
        assert view._table.rowCount() == 3

        # Filter by event type
        view._filter_event_type.setCurrentText("export_report")
        assert view._table.rowCount() == 1
        view._filter_event_type.setCurrentText("All Event Types")
        assert view._table.rowCount() == 3

        # Filter by project / scan_id
        view._filter_project.setText("app1")
        assert view._table.rowCount() == 2
        view._filter_project.setText("")
        assert view._table.rowCount() == 3

        view._filter_scan_id.setText("S-1")
        assert view._table.rowCount() == 2
        view._filter_scan_id.setText("")
        assert view._table.rowCount() == 3

        # Integrity check
        view._verify_integrity()
        assert "Verified" in view._integrity_badge.text() or "Valid" in view._integrity_badge.text()
    finally:
        view.close()


def test_mainwindow_phase9_navigation_and_policy_integration(tmp_path: Path, monkeypatch):
    _app()
    hist_dir = tmp_path / "hist"
    hist_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(sh_mod, "_history_dir", lambda: hist_dir)

    log_event("scan_completed", workspace="ws_main", project="demo.apk", scan_id="S-100", findings=1)

    settings = QSettings(str(tmp_path / "mw.ini"), QSettings.Format.IniFormat)
    win = MainWindow(settings=settings)
    try:
        # Navigate to Policies (13), Audit & Governance (14)
        win._sidebar.set_current(13)
        win._on_page_selected(13)
        assert win._pages.currentWidget() is win._policy_view

        win._sidebar.set_current(14)
        win._on_page_selected(14)
        assert win._pages.currentWidget() is win._audit_governance_page
        win._audit_governance_tabs.setCurrentIndex(0)
        assert win._audit_view._table.rowCount() >= 1

        win._audit_governance_tabs.setCurrentIndex(1)
        assert win._audit_governance_tabs.currentWidget() is win._governance_dashboard

        # Policy evaluation on scan completion + policy_changed re-evaluation
        pol = create_policy("Zero High", severity_thresholds={"Critical": 0, "High": 0})
        set_active_policy(pol.id)

        win._apk_path = str(tmp_path / "demo.apk")
        win._sha256 = "abc"
        scan_result = {
            "apk_path": win._apk_path,
            "metadata": {"package_name": "com.demo.app"},
            "findings": [
                {
                    "id": "f_high",
                    "rule_id": "CRYPTO001",
                    "title": "Weak Cipher",
                    "severity": "High",
                    "confidence": "High",
                    "status": "Potential",
                }
            ],
            "summary": {
                "total_findings": 1,
                "severity_counts": {"Critical": 0, "High": 1, "Medium": 0, "Low": 0, "Informational": 0},
                "scan_duration": 0.5,
            },
        }
        win._on_scan_completed(scan_result)
        assert win._policy_view._last_evaluation is not None
        assert win._policy_view._last_evaluation["compliance_status"] == "non_compliant"
        # Original finding severity remains untouched
        assert win._scan_results["findings"][0]["severity"] == "High"

        # Disabling policy & triggering policy_changed updates evaluation cleanly
        set_active_policy(None)
        win._on_policy_changed("")
        assert win._policy_view._last_evaluation["compliance_status"] == "not_applicable"
    finally:
        win.close()
