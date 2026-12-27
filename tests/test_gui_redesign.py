"""Tests for the Futuristic Sci-Fi Cyber Intelligence Command Center GUI Redesign."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QSettings

from app.core import theme
from app.gui.components import Sidebar, TopBar
from app.gui.dashboard_view import DashboardView
from app.gui.radar_widget import ScanningRadarWidget
from app.gui.settings_view import SettingsView


def test_theme_tokens_stylesheet_and_reduced_motion():
    css = theme.build_stylesheet()
    assert theme.GRAY_0 == "#050912"
    assert theme.ACCENT == "#00D4FF"
    assert "#00D4FF" in css
    assert "HolographicCard" in css
    assert "RadarPanel" in css
    assert "SectionHeader" in css

    orig = theme.is_reduced_motion()
    try:
        theme.set_reduced_motion(True)
        assert theme.is_reduced_motion() is True
        theme.set_reduced_motion(False)
        assert theme.is_reduced_motion() is False
    finally:
        theme.set_reduced_motion(orig)


def test_sidebar_sections_collapse_and_topbar_telemetry():
    sb = Sidebar()
    assert len(sb._buttons) == 24
    assert len(sb._section_headers) == 6
    sb.set_collapsed(True)
    assert sb.is_collapsed() is True
    assert all(not sh.isVisible() for sh in sb._section_headers)
    sb.set_collapsed(False)
    assert sb.is_collapsed() is False

    tb = TopBar()
    tb.set_project("com.example.cyber")
    assert "com.example.cyber" in tb.project_badge.text()
    tb.set_workspace("RedTeam")
    assert "RedTeam" in tb.workspace_badge.text()


def test_scanning_radar_state_transitions_and_reduced_motion():
    orig = theme.is_reduced_motion()
    try:
        theme.set_reduced_motion(False)
        radar = ScanningRadarWidget("TEST RADAR")
        radar.show()
        assert radar.state == "idle"
        assert not radar.dial._timer.isActive()

        radar.set_scan_state(state="scanning", progress=45, stage="Analyzing DEX", elapsed_seconds=1.2, findings_count=3)
        assert radar.state == "scanning"
        assert radar.dial._timer.isActive()
        assert radar._cancel_btn.isEnabled() is True

        # Stops immediately on completion, cancellation, or error
        radar.set_scan_state(state="complete", progress=100, stage="Done", elapsed_seconds=2.5, findings_count=3)
        assert not radar.dial._timer.isActive()
        assert radar._cancel_btn.isEnabled() is False

        radar.set_scan_state(state="scanning", progress=20, stage="Scanning...")
        assert radar.dial._timer.isActive()
        radar.set_scan_state(state="cancelled", progress=0, stage="Cancelled")
        assert not radar.dial._timer.isActive()

        # Reduced motion suppresses timer even while scanning
        theme.set_reduced_motion(True)
        radar.set_scan_state(state="scanning", progress=50, stage="Reduced Motion")
        assert not radar.dial._timer.isActive()
        radar.close()
    finally:
        theme.set_reduced_motion(orig)


def test_settings_reduced_motion_persistence(tmp_path: Path):
    orig = theme.is_reduced_motion()
    try:
        s = QSettings(str(tmp_path / "redesign.ini"), QSettings.Format.IniFormat)
        sv = SettingsView()
        sv._chk_reduced_motion.setChecked(True)
        sv.save_to_settings(s)
        assert theme.is_reduced_motion() is True

        sv2 = SettingsView()
        sv2.load_from_settings(s)
        assert sv2._chk_reduced_motion.isChecked() is True
    finally:
        theme.set_reduced_motion(orig)


def test_dashboard_command_banner_empty_and_populated():
    dash = DashboardView()
    dash.refresh(history=[])
    assert "Awaiting scan telemetry" in dash._posture_lbl.text()

    dash.refresh(history=[
        {
            "scan_id": "S1",
            "status": "completed",
            "file_name": "cyber.apk",
            "total_findings": 2,
            "severity_counts": {"Critical": 1, "High": 1, "Medium": 0, "Low": 0, "Informational": 0},
            "result_snapshot": {"findings": [{"id": "1", "proof_level": "Confirmed"}, {"id": "2", "proof_level": "Potential"}]},
        }
    ])
    assert "cyber.apk" in dash._posture_lbl.text()
    assert "1 Critical, 1 High" in dash._posture_lbl.text()
    dash.cyber_globe.stop_animation()


def test_dashboard_keyboard_and_latest_target():
    from PySide6.QtCore import Qt
    from PySide6.QtTest import QTest

    dash = DashboardView()
    dash.refresh(history=[
        {"scan_id": tag, "file_name": tag + ".apk", "total_findings": 0,
         "severity_counts": {}, "result_snapshot": {"findings": []}}
        for tag in ("latest", "previous")
    ])
    assert "latest.apk" in dash._summary.text()
    assert "Delta vs Previous Scan" in dash._posture_lbl.text()
    selected = []
    dash.severity_filter_requested.connect(selected.append)
    QTest.keyClick(dash.severity_cards["High"], Qt.Key_Return)
    QTest.keyClick(dash.severity_cards["Critical"], Qt.Key_Space)
    assert selected == ["High", "Critical"]
    dash.cyber_globe.stop_animation()
