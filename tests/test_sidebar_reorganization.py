"""Comprehensive tests for APK Hunter Sidebar Navigation Reorganization."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QSettings
from PySide6.QtWidgets import QApplication

from app.gui.main_window import MainWindow


def test_sidebar_exact_sections_and_items_order(tmp_path: Path):
    win = MainWindow(settings=QSettings(str(tmp_path / "nav.ini"), QSettings.Format.IniFormat))
    try:
        expected_sections = [
            "COMMAND CENTER",
            "SECURITY ANALYSIS",
            "SECURITY INTELLIGENCE",
            "PROJECT MANAGEMENT",
            "ADVANCED",
            "VIRUS & MALWARE PROTECTION",
        ]
        assert [sh.text() for sh in win._sidebar._section_headers] == expected_sections

        expected_items = [
            "Dashboard",
            "APK Analysis",
            "Source / Backend",
            "Findings",
            "Remediation Center",
            "Security Learning",
            "Analysis History",
            "Security Graph",
            "SBOM & Dependencies",
            "Malware Analysis",
            "Security Regression",
            "Workspaces",
            "Reports",
            "Policies",
            "Audit & Governance",
            "Settings",
            "Overview",
            "Quick Scan",
            "Full Scan",
            "Custom Scan",
            "Threat Results",
            "Quarantine",
            "Scan History",
            "Protection Settings",
        ]
        assert [label for label, _ in win._sidebar.ITEMS] == expected_items
        assert len(win._sidebar._buttons) == 24
    finally:
        win.close()


def test_every_sidebar_item_opens_correct_screen(tmp_path: Path):
    app = QApplication.instance()
    win = MainWindow(settings=QSettings(str(tmp_path / "pages.ini"), QSettings.Format.IniFormat))
    try:
        expected_widgets = {
            0: win._dashboard_view,
            1: win._scroll,
            2: win._source_backend_page,
            3: win._findings_hub_page,
            4: win._remediation_view,
            5: win._learning_view,
            6: win._history_view,
            7: win._security_graph_view,
            8: win._sbom_view,
            9: win._virus_scanner_view,
            10: win._regression_view,
            11: win._workspace_view,
            12: win._reports_view,
            13: win._policy_view,
            14: win._audit_governance_page,
            15: win._settings_view,
            16: win._protection_center_view,
            17: win._protection_center_view,
            18: win._protection_center_view,
            19: win._protection_center_view,
            20: win._protection_center_view,
            21: win._protection_center_view,
            22: win._protection_center_view,
            23: win._protection_center_view,
        }
        for idx, widget in expected_widgets.items():
            win._sidebar.set_current(idx)
            win._sidebar.page_selected.emit(idx)
            app.processEvents()
            assert win._pages.currentWidget() is widget, f"Sidebar index {idx} did not open expected widget"
    finally:
        win.close()


def test_sidebar_collapse_expand_and_scrolling(tmp_path: Path):
    app = QApplication.instance()
    win = MainWindow(settings=QSettings(str(tmp_path / "scroll.ini"), QSettings.Format.IniFormat))
    win.resize(1200, 460)  # Short height to verify vertical scrolling
    win.show()
    app.processEvents()

    try:
        sb = win._sidebar
        assert sb._nav_scroll.verticalScrollBar().maximum() > 0

        sb.set_collapsed(True)
        app.processEvents()
        assert sb.is_collapsed() is True
        assert sb.width() == sb.COLLAPSED_WIDTH
        assert all(b.text() == "" for b in sb._buttons)
        assert all(not sh.isVisible() for sh in sb._section_headers)

        sb.set_collapsed(False)
        app.processEvents()
        assert sb.is_collapsed() is False
        assert sb.width() == sb.EXPANDED_WIDTH
        assert sb._buttons[0].text() == "Dashboard"
        assert all(sh.isVisible() for sh in sb._section_headers)
    finally:
        win.close()


def test_apk_analysis_tabs_audit_governance_and_command_palette(tmp_path: Path):
    app = QApplication.instance()
    win = MainWindow(settings=QSettings(str(tmp_path / "tabs.ini"), QSettings.Format.IniFormat))
    try:
        # APK Analysis integrates Manifest Viewer and Permission Analysis tabs
        win._sidebar.set_current(1)
        win._on_page_selected(1)
        assert win._inspector_tabs.count() == 2
        assert win._inspector_tabs.tabText(0) == "Manifest Viewer"
        assert win._inspector_tabs.tabText(1) == "Permission Analysis"
        assert win._inspector_tabs.widget(0) is win._manifest_panel
        assert win._inspector_tabs.widget(1) is win._permission_panel

        # Combined Audit & Governance preserves both views as tabs
        win._sidebar.set_current(14)
        win._on_page_selected(14)
        assert win._pages.currentWidget() is win._audit_governance_page
        assert win._audit_governance_tabs.count() == 2
        assert win._audit_governance_tabs.widget(0) is win._audit_view
        assert win._audit_governance_tabs.widget(1) is win._governance_dashboard

        # Command palette routes work cleanly
        cmds = {c.command_id: c for c in win._build_palette_commands()}
        for required_id in (
            "nav_dashboard", "nav_apk", "nav_manifest", "nav_permissions",
            "nav_source_backend", "nav_findings", "nav_risk", "nav_remediation",
            "nav_learning", "nav_history", "nav_graph", "nav_sbom", "nav_malware",
            "nav_regression", "nav_workspaces", "nav_reports", "nav_policies",
            "nav_audit", "nav_governance", "nav_settings",
        ):
            assert required_id in cmds, f"Missing command palette entry: {required_id}"

        cmds["nav_permissions"].callback()
        app.processEvents()
        assert win._pages.currentWidget() is win._scroll
        assert win._inspector_tabs.currentIndex() == 1

        cmds["nav_governance"].callback()
        app.processEvents()
        assert win._pages.currentWidget() is win._audit_governance_page
        assert win._audit_governance_tabs.currentIndex() == 1

        cmds["nav_risk"].callback()
        app.processEvents()
        assert win._pages.currentWidget() is win._findings_hub_page
        assert win._findings_hub_tabs.currentWidget() is win._risk_view

        cmds["nav_learning"].callback()
        app.processEvents()
        assert win._pages.currentWidget() is win._learning_view

        cmds["nav_reports"].callback()
        app.processEvents()
        assert win._pages.currentWidget() is win._reports_view
    finally:
        win.close()
