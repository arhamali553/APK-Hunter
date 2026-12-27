"""SOC Security Command Center Dashboard view for APK Hunter."""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Set, Tuple

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QAbstractItemView, QFrame, QGridLayout, QHBoxLayout, QHeaderView, QLabel,
    QScrollArea, QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget,
)

from app.gui.security_art import CircuitShield
from app.gui.motion import Counter, SpotlightCard
from app.core import theme
from app.core.scan_history import (
    SEVERITY_KEYS,
    compare_scans,
    compute_dashboard_stats,
    load_scan_history,
)
from app.gui.components import BentoPanel, Button, EmptyState, MetricTile
from app.gui.cyber_widgets import (
    AnimatedBarChart,
    AnimatedDonutChart,
    AnimatedTrendLineChart,
    CyberNodeCanvas,
)


_SEV_COLORS = {
    "Critical": theme.RED,
    "High": theme.ORANGE,
    "Medium": theme.AMBER,
    "Low": "#4DA6FF",
    "Informational": theme.GRAY_5,
}


def _count_confirmed_potential(last_scan: Optional[Dict[str, Any]]) -> Tuple[int, int]:
    """Count Confirmed vs Potential non-FP findings in a scan snapshot."""
    if not isinstance(last_scan, dict):
        return 0, 0
    snap = last_scan.get("result_snapshot")
    if not isinstance(snap, dict):
        return 0, 0
    findings = snap.get("findings")
    if not isinstance(findings, list):
        return 0, 0
    confirmed = 0
    potential = 0
    for f in findings:
        if not isinstance(f, dict):
            continue
        if f.get("false_positive") is True or str(f.get("status") or "").strip().lower() == "false positive":
            continue
        proof = str(f.get("proof_level") or f.get("status") or "Potential").strip().lower()
        if "confirm" in proof:
            confirmed += 1
        else:
            potential += 1
    return confirmed, potential


class ClickableSeverityCard(SpotlightCard):
    """Clickable severity metric card that navigates to filtered findings."""

    clicked = Signal(str)

    def __init__(self, severity: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.severity = severity
        self.setObjectName("MetricTile")
        self.setProperty("clickable", "true")
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setToolTip(f"View {severity} findings")

        layout = QVBoxLayout(self)
        layout.setContentsMargins(theme.SP_4, theme.SP_3, theme.SP_4, theme.SP_3)
        layout.setSpacing(theme.SP_1)

        self._title = QLabel(severity)
        self._title.setObjectName("Muted")
        self._value = Counter("0")
        self._value.setObjectName("Metric")
        color = _SEV_COLORS.get(severity, theme.GRAY_6)
        self._value.setStyleSheet(f"color:{color}; font-size:28px; font-weight:700;")
        self.setFocusPolicy(Qt.StrongFocus)
        self.setAccessibleName(f"Filter {severity} findings")
        self.setStyleSheet(f"""
            QFrame#MetricTile[clickable="true"] {{
                background:qlineargradient(x1:0,y1:0,x2:1,y2:1,stop:0 #24{color[1:]},stop:1 #0E192B);
                border:1px solid #45{color[1:]}; border-top:2px solid {color}; border-radius:9px;
            }}
            QFrame#MetricTile[clickable="true"]:hover, QFrame#MetricTile[clickable="true"]:focus {{
                border:2px solid {color};
            }}
        """)

        self._hint = QLabel("Click to filter")
        self._hint.setObjectName("Muted")

        layout.addWidget(self._title)
        layout.addWidget(self._value)
        layout.addWidget(self._hint)

    def set_count(self, count: int) -> None:
        self._value.setText(str(count))

    def value_text(self) -> str:
        return self._value.text()

    def keyPressEvent(self, event):
        if event.key() in (Qt.Key_Space, Qt.Key_Return, Qt.Key_Enter):
            self.clicked.emit(self.severity)
            event.accept()
            return
        super().keyPressEvent(event)

    def mouseReleaseEvent(self, event) -> None:
        if event.button() == Qt.MouseButton.LeftButton:
            self.clicked.emit(self.severity)
        super().mouseReleaseEvent(event)


class DashboardView(QWidget):
    """SOC Security Command Center powered by real persisted scan history."""

    open_workspace_requested = Signal()
    open_history_requested = Signal()
    severity_filter_requested = Signal(str)
    open_scan_requested = Signal(str)  # scan_id

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._last_scan_id: str | None = None

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        outer.addWidget(scroll)

        canvas = QWidget()
        canvas.setObjectName("Canvas")
        scroll.setWidget(canvas)

        root = QVBoxLayout(canvas)
        root.setContentsMargins(theme.SP_6, theme.SP_6, theme.SP_6, theme.SP_6)
        root.setSpacing(theme.SP_4)

        # --- Cyber Intelligence Command Banner ---
        banner = QFrame()
        banner.setObjectName("HolographicCard")
        banner_lay = QHBoxLayout(banner)
        banner_lay.setContentsMargins(theme.SP_4, theme.SP_3, theme.SP_4, theme.SP_3)
        banner_lay.setSpacing(theme.SP_3)
        banner_txt = QVBoxLayout()
        banner_txt.setSpacing(2)
        eyebrow = QLabel("SECURITY OPERATIONS")
        eyebrow.setStyleSheet(f"color:{theme.ACCENT};font-weight:700;font-size:11px;letter-spacing:2px;")
        b_title = QLabel("Security intelligence")
        b_title.setStyleSheet("font-size:26px;font-weight:700;")
        self._workflow_lbl = QLabel("Scan a project, review findings, apply fixes and verify the results.")
        self._workflow_lbl.setObjectName("Muted")
        self._workflow_lbl.setWordWrap(True)
        self._summary = QLabel()
        self._summary.setTextFormat(Qt.PlainText)
        self._summary.setWordWrap(True)
        self._summary.setStyleSheet(f"color:{theme.ACCENT_HOVER}; font-size:13px;")
        banner_txt.addWidget(eyebrow)
        banner_txt.addWidget(b_title)
        banner_txt.addWidget(self._workflow_lbl)
        banner_txt.addSpacing(5)
        banner_txt.addWidget(self._summary)
        banner_lay.addLayout(banner_txt, 3)
        banner_lay.addWidget(CircuitShield(), 1)
        root.addWidget(banner)

        # --- Overview Metrics ---
        overview_panel = BentoPanel("Security overview")
        self._btn_go_scan = Button("Open Analysis Workspace", "primary", "scanner")
        self._btn_go_scan.clicked.connect(lambda: self.open_workspace_requested.emit())
        overview_panel.add_header_widget(self._btn_go_scan)

        top_metrics = QHBoxLayout()
        top_metrics.setSpacing(theme.SP_4)
        self.tile_total_scans = MetricTile("Total Scans Performed", "0", divider=False)
        self.tile_total_findings = MetricTile("Total Findings", "0")
        self.tile_confirmed_potential = MetricTile("Confirmed / Potential", "0 / 0")
        self.tile_false_positives = MetricTile("False Positives", "0")
        for tile in (
            self.tile_total_scans,
            self.tile_total_findings,
            self.tile_confirmed_potential,
            self.tile_false_positives,
        ):
            top_metrics.addWidget(tile, 1)
        overview_panel.body.addLayout(top_metrics)

        sev_row = QHBoxLayout()
        sev_row.setSpacing(theme.SP_3)
        self.severity_cards: Dict[str, ClickableSeverityCard] = {}
        for sev in SEVERITY_KEYS:
            card = ClickableSeverityCard(sev)
            card.clicked.connect(self.severity_filter_requested.emit)
            self.severity_cards[sev] = card
            sev_row.addWidget(card, 1)
        overview_panel.body.addLayout(sev_row)
        root.addWidget(overview_panel)

        # --- Empty State (shown when no scans exist) ---
        self._empty_panel = BentoPanel("Getting Started")
        self._empty_state = EmptyState(
            "No input file selected",
            "Drag & drop or browse for an .apk or project .zip file to begin analysis.",
        )
        self._empty_panel.body.addWidget(self._empty_state)
        empty_actions = QHBoxLayout()
        self._btn_empty_open = Button("Browse APK", "primary", "upload")
        self._btn_empty_open.clicked.connect(lambda: self.open_workspace_requested.emit())
        empty_actions.addWidget(self._btn_empty_open)
        empty_actions.addStretch(1)
        self._empty_panel.body.addLayout(empty_actions)
        root.addWidget(self._empty_panel)

        # --- SOC Visual Analytics + 2.5D Threat Topology ---
        self._analytics_row = QHBoxLayout()
        self._analytics_row.setSpacing(theme.SP_4)

        self._topology_panel = BentoPanel("2.5D Threat Posture Topology")
        self.cyber_globe = CyberNodeCanvas()
        self._topology_panel.body.addWidget(self.cyber_globe)
        self._analytics_row.addWidget(self._topology_panel, 2)

        self._donut_panel = BentoPanel("Severity Distribution")
        self.donut_chart = AnimatedDonutChart()
        self._donut_panel.body.addWidget(self.donut_chart)
        self._analytics_row.addWidget(self._donut_panel, 3)

        self._bar_panel = BentoPanel("Vulnerability & Delta Breakdown")
        self.bar_chart = AnimatedBarChart()
        self._posture_lbl = QLabel("Confirmed vs Potential and scan comparison metrics appear here.")
        self._posture_lbl.setObjectName("Muted")
        self._posture_lbl.setWordWrap(True)
        self._bar_panel.body.addWidget(self.bar_chart)
        self._bar_panel.body.addWidget(self._posture_lbl)
        self._analytics_row.addWidget(self._bar_panel, 3)

        root.addLayout(self._analytics_row)

        self._trend_panel = BentoPanel("Historical Scan Activity & Findings Trend")
        self.trend_chart = AnimatedTrendLineChart()
        self._trend_panel.body.addWidget(self.trend_chart)
        root.addWidget(self._trend_panel)

        # --- Bottom Columns: Last Scan + Recent Activity ---
        bottom = QHBoxLayout()
        bottom.setSpacing(theme.SP_4)

        self._last_scan_panel = BentoPanel("Last Scan")
        self._btn_open_last = Button("Open Last Scan", "default", "play")
        self._btn_open_last.clicked.connect(self._on_open_last_scan)
        self._last_scan_panel.add_header_widget(self._btn_open_last)

        self._last_grid_widget = QWidget()
        grid = QGridLayout(self._last_grid_widget)
        grid.setContentsMargins(0, 0, 0, 0)
        grid.setHorizontalSpacing(theme.SP_4)
        grid.setVerticalSpacing(theme.SP_2)
        self._last_labels: Dict[str, QLabel] = {}
        last_rows = [
            ("File", "file_name"),
            ("Type", "input_type"),
            ("Mode", "scan_mode"),
            ("Date / Time", "display_time"),
            ("Duration", "duration"),
            ("Status", "status"),
            ("Findings", "total_findings"),
        ]
        for idx, (caption, key) in enumerate(last_rows):
            lbl = QLabel(caption)
            lbl.setObjectName("Muted")
            val = QLabel("—")
            val.setWordWrap(True)
            self._last_labels[key] = val
            grid.addWidget(lbl, idx, 0, Qt.AlignmentFlag.AlignTop)
            grid.addWidget(val, idx, 1)

        self._last_meta_lbl = QLabel("")
        self._last_meta_lbl.setObjectName("Muted")
        self._last_meta_lbl.setWordWrap(True)
        self._last_meta_lbl.hide()
        grid.addWidget(self._last_meta_lbl, len(last_rows), 0, 1, 2)
        grid.setColumnStretch(1, 1)
        self._last_scan_panel.body.addWidget(self._last_grid_widget)
        bottom.addWidget(self._last_scan_panel, 2)

        self._recent_panel = BentoPanel("Recent Scan Activity")
        self._btn_all_history = Button("View All History", "ghost", "history")
        self._btn_all_history.clicked.connect(lambda: self.open_history_requested.emit())
        self._recent_panel.add_header_widget(self._btn_all_history)

        self._recent_table = QTableWidget(0, 5)
        self._recent_table.setHorizontalHeaderLabels(
            ["Date / Time", "File", "Type", "Findings", "Status"]
        )
        self._recent_table.verticalHeader().setVisible(False)
        self._recent_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._recent_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._recent_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self._recent_table.setShowGrid(False)
        self._recent_table.setMinimumHeight(200)
        hdr = self._recent_table.horizontalHeader()
        hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        self._recent_table.cellDoubleClicked.connect(self._on_recent_double_clicked)
        self._recent_panel.body.addWidget(self._recent_table)
        bottom.addWidget(self._recent_panel, 3)

        root.addLayout(bottom)
        root.addStretch(1)

    def refresh(
        self,
        history: Optional[List[Dict[str, Any]]] = None,
        fp_ids: Optional[Set[str]] = None,
    ) -> None:
        """Update all SOC dashboard widgets from real scan history."""
        resolved_history = history if history is not None else load_scan_history()
        stats = compute_dashboard_stats(history=resolved_history, fp_ids=fp_ids)
        total_scans = stats["total_scans"]
        total_findings = stats["total_findings"]
        self.tile_total_scans.set_value(total_scans)
        self.tile_total_findings.set_value(total_findings)
        self.tile_false_positives.set_value(stats["false_positive_count"])

        sev_counts = stats["severity_counts"]
        for sev, card in self.severity_cards.items():
            card.set_count(int(sev_counts.get(sev, 0)))

        last = stats["last_scan"]
        confirmed, potential = _count_confirmed_potential(last)
        self.tile_confirmed_potential.set_value(f"{confirmed} / {potential}")

        has_scans = total_scans > 0
        if has_scans:
            crit_n = int(sev_counts.get("Critical", 0))
            high_n = int(sev_counts.get("High", 0))
            target_n = str((last or {}).get("file_name") or "Latest Target")
            self._posture_lbl.setText(
                f"Active Telemetry: {target_n} | {total_scans} scan(s) | "
                f"{crit_n} Critical, {high_n} High | {confirmed} Confirmed / {potential} Potential"
            )
        else:
            self._posture_lbl.setText("Awaiting scan telemetry — load an APK or Source/Backend project to begin.")
        self._summary.setText(self._posture_lbl.text() if has_scans else "No scans yet. Open the analysis workspace to get started.")
        self._empty_panel.setVisible(not has_scans)
        self._topology_panel.setVisible(has_scans)
        self._donut_panel.setVisible(has_scans)
        self._bar_panel.setVisible(has_scans)
        self._trend_panel.setVisible(has_scans)
        self._last_scan_panel.setVisible(has_scans)
        self._recent_panel.setVisible(has_scans)

        # Update SOC charts & 2.5D topology from real data
        crit_count = int(sev_counts.get("Critical", 0))
        high_count = int(sev_counts.get("High", 0))
        self.cyber_globe.set_threat_summary(
            total_findings=total_findings,
            critical=crit_count,
            high=high_count,
            confirmed=confirmed,
            potential=potential,
        )
        self.donut_chart.set_data(sev_counts, center_label="FINDINGS")

        bar_items = [
            ("Critical", crit_count, theme.RED),
            ("High", high_count, theme.ORANGE),
            ("Medium", int(sev_counts.get("Medium", 0)), theme.AMBER),
            ("Low", int(sev_counts.get("Low", 0)), "#4DA6FF"),
            ("Confirmed", confirmed, theme.GREEN),
            ("Potential", potential, theme.ACCENT),
        ]
        self.bar_chart.set_bars(bar_items)

        # Trend line from up to 12 most recent scans in chronological order
        trend_pts = []
        for rec in reversed(resolved_history[:12]):
            sc = rec.get("severity_counts") or {}
            ch = int(sc.get("Critical", 0)) + int(sc.get("High", 0))
            lbl = str(rec.get("display_time") or rec.get("file_name") or "")[-8:]
            trend_pts.append((lbl, int(rec.get("total_findings", 0)), ch))
        self.trend_chart.set_series(trend_pts)

        # Latest vs previous scan comparison summary
        if len(resolved_history) >= 2:
            cmp_res = compare_scans(resolved_history[1], resolved_history[0])
            new_cnt = len(cmp_res.get("new", []))
            res_cnt = len(cmp_res.get("resolved", []))
            unch_cnt = len(cmp_res.get("unchanged", []))
            self._posture_lbl.setText(
                f"Delta vs Previous Scan: +{new_cnt} new  |  -{res_cnt} resolved  |  {unch_cnt} unchanged"
            )
        # Keep the "Active Telemetry" text from above when there's only one scan

        if isinstance(last, dict):
            self._last_scan_id = last.get("scan_id")
            self._last_labels["file_name"].setText(str(last.get("file_name") or "—"))
            self._last_labels["input_type"].setText(str(last.get("input_type") or "—"))
            self._last_labels["scan_mode"].setText(str(last.get("scan_mode") or "—"))
            self._last_labels["display_time"].setText(str(last.get("display_time") or "—"))
            self._last_labels["duration"].setText(f"{float(last.get('duration', 0.0)):.2f}s")
            self._last_labels["status"].setText(str(last.get("status") or "—"))
            self._last_labels["total_findings"].setText(str(last.get("total_findings", 0)))
            self._btn_open_last.setEnabled(bool(last.get("result_snapshot")))

            meta = last.get("project_metadata")
            if meta:
                parts = []
                if meta.get("owner"):
                    parts.append(f"Owner: {meta['owner']}")
                if meta.get("contact"):
                    parts.append(f"Contact: {meta['contact']}")
                if meta.get("business_unit"):
                    parts.append(f"Business Unit: {meta['business_unit']}")
                if meta.get("criticality"):
                    parts.append(f"Criticality: {meta['criticality']}")
                if meta.get("compliance_frameworks"):
                    parts.append(f"Frameworks: {', '.join(meta['compliance_frameworks'])}")
                if meta.get("tags"):
                    parts.append(f"Tags: {', '.join(meta['tags'])}")
                if parts:
                    self._last_meta_lbl.setText(" | ".join(parts))
                    self._last_meta_lbl.show()
                else:
                    self._last_meta_lbl.hide()
            else:
                self._last_meta_lbl.hide()
        else:
            self._last_scan_id = None
            self._btn_open_last.setEnabled(False)
            self._last_meta_lbl.hide()

        recent = stats["recent_scans"]
        self._recent_table.setRowCount(len(recent))
        for row_idx, rec in enumerate(recent):
            items = [
                QTableWidgetItem(str(rec.get("display_time") or "")),
                QTableWidgetItem(str(rec.get("file_name") or "")),
                QTableWidgetItem(str(rec.get("input_type") or "")),
                QTableWidgetItem(str(rec.get("total_findings", 0))),
                QTableWidgetItem(str(rec.get("status") or "")),
            ]
            items[0].setData(Qt.ItemDataRole.UserRole, rec.get("scan_id"))
            if str(rec.get("status") or "") == "Completed":
                items[4].setForeground(QColor(theme.GREEN))
            for col_idx, item in enumerate(items):
                self._recent_table.setItem(row_idx, col_idx, item)

    def _on_open_last_scan(self) -> None:
        if self._last_scan_id:
            self.open_scan_requested.emit(self._last_scan_id)

    def _on_recent_double_clicked(self, row: int, _col: int) -> None:
        item = self._recent_table.item(row, 0)
        if item is None:
            return
        scan_id = item.data(Qt.ItemDataRole.UserRole)
        if scan_id:
            self.open_scan_requested.emit(str(scan_id))
