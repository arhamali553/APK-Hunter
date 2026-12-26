"""Tests for the Futuristic Cyber Security SOC GUI redesign."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QSettings
from PySide6.QtWidgets import QApplication, QLabel

import app.core.scan_history as sh_mod
from app.core import theme
from app.core.workspace import create_workspace
from app.gui.cyber_widgets import (
    AnimatedBarChart,
    AnimatedDonutChart,
    AnimatedStackedWidget,
    AnimatedTrendLineChart,
    CyberNodeCanvas,
)
from app.gui.dashboard_view import DashboardView
from app.gui.main_window import MainWindow


def _app() -> QApplication:
    app = QApplication.instance()
    if app is None:
        app = QApplication([])
    return app


def test_soc_theme_palette_tokens():
    assert theme.ACCENT == "#00D4FF"
    assert theme.ORANGE == "#FF8C2B"
    assert theme.RED == "#FF4D4F"
    assert theme.GREEN == "#2ED573"
    assert theme.SEVERITY_COLORS["high"] == theme.ORANGE
    css = theme.build_stylesheet()
    assert "#00D4FF" in css
    assert "#050912" in css  # GRAY_0 deep-space navy


def test_cyber_widgets_render_and_animate_cleanly():
    _app()

    donut = AnimatedDonutChart()
    donut.resize(320, 220)
    donut.set_data({"Critical": 2, "High": 3, "Medium": 4, "Low": 1, "Informational": 0}, animate=False)
    assert donut.grab().isNull() is False

    bars = AnimatedBarChart()
    bars.resize(320, 200)
    bars.set_bars([("Critical", 2, theme.RED), ("High", 3, theme.ORANGE)], animate=False)
    assert bars.grab().isNull() is False

    trend = AnimatedTrendLineChart()
    trend.resize(360, 200)
    trend.set_series([("10:00", 5, 2), ("11:00", 8, 3)], animate=False)
    assert trend.grab().isNull() is False

    globe = CyberNodeCanvas()
    globe.resize(280, 220)
    globe.set_threat_summary(total_findings=10, critical=2, high=3, confirmed=4, potential=6)
    globe._step()
    assert globe.grab().isNull() is False
    globe.stop_animation()

    stack = AnimatedStackedWidget()
    p1, p2 = QLabel("One"), QLabel("Two")
    stack.addWidget(p1)
    stack.addWidget(p2)
    stack.setCurrentWidget(p2)
    assert stack.currentWidget() is p2


def test_soc_dashboard_real_data_and_topbar_workspace_context(tmp_path: Path, monkeypatch):
    _app()
    hist_dir = tmp_path / "hist"
    hist_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(sh_mod, "_history_dir", lambda: hist_dir)

    history = [
        {
            "scan_id": "S2",
            "display_time": "2026-12-09 12:00",
            "file_name": "app_v2.apk",
            "input_type": "APK",
            "scan_mode": "Deep Scan",
            "duration": 1.2,
            "status": "Completed",
            "total_findings": 3,
            "severity_counts": {"Critical": 1, "High": 1, "Medium": 1, "Low": 0, "Informational": 0},
            "result_snapshot": {
                "findings": [
                    {"id": "f1", "severity": "Critical", "proof_level": "Confirmed", "status": "Confirmed"},
                    {"id": "f2", "severity": "High", "proof_level": "Potential", "status": "Potential"},
                    {"id": "f3", "severity": "Medium", "proof_level": "Potential", "status": "Potential"},
                ]
            },
        },
        {
            "scan_id": "S1",
            "display_time": "2026-12-08 11:00",
            "file_name": "app_v1.apk",
            "input_type": "APK",
            "scan_mode": "Standard Scan",
            "duration": 1.0,
            "status": "Completed",
            "total_findings": 2,
            "severity_counts": {"Critical": 1, "High": 1, "Medium": 0, "Low": 0, "Informational": 0},
            "result_snapshot": {
                "findings": [
                    {"id": "f1", "severity": "Critical", "status": "Potential"},
                    {"id": "f2", "severity": "High", "status": "Potential"},
                ]
            },
        },
    ]

    dash = DashboardView()
    try:
        dash.refresh(history=history)
        assert dash.tile_confirmed_potential.value_label.text() == "1 / 2"
        assert dash.donut_chart._total == 3
        assert len(dash.trend_chart._points) == 2
        assert "Delta vs Previous Scan" in dash._posture_lbl.text()
    finally:
        dash.cyber_globe.stop_animation()
        dash.close()

    ws = create_workspace("SOC Workspace")
    win = MainWindow(settings=QSettings(str(tmp_path / "soc.ini"), QSettings.Format.IniFormat))
    try:
        win._on_workspace_changed(ws.id)
        assert "SOC Workspace" in win._topbar.workspace_badge.text()
        win._on_workspace_changed("")
        assert "All Workspaces" in win._topbar.workspace_badge.text()
    finally:
        win.close()
