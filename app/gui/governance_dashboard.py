"""Governance Dashboard — Workspace-level security posture view (Phase 9 — Milestone 8).

All widgets use real data from stores; no fabricated metrics.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from PySide6.QtCore import Qt, QTimer, Signal, Slot
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QAbstractItemView, QComboBox, QFrame, QGridLayout, QHBoxLayout,
    QHeaderView, QLabel, QScrollArea, QTableWidget, QTableWidgetItem,
    QTreeWidget, QTreeWidgetItem, QVBoxLayout, QWidget,
)

from app.core import theme
from app.core.audit import get_recent_events, query_events
from app.core.false_positive_store import load_false_positive_ids
from app.core.policy import evaluate_policy, get_active_policy
from app.core.scan_history import DEFAULT_MAX_HISTORY, load_scan_history
from app.core.workspace import get_active_workspace, list_workspaces, filter_history_by_workspace
from app.gui.components import (
    Badge, BentoPanel, Button, EmptyState, MetricTile,
    CyberTableView, CyberTreeWidget, CyberComboBox
)


class GovernanceDashboard(QWidget):
    """Workspace-level governance dashboard with real data."""

    refresh_requested = Signal()

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)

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

        # --- Workspace Selector ---
        selector_panel = BentoPanel("Governance Dashboard")
        self._workspace_combo = CyberComboBox()
        self._workspace_combo.setMinimumWidth(300)
        self._workspace_combo.currentIndexChanged.connect(self._on_workspace_changed)
        selector_panel.add_header_widget(QLabel("Workspace:"))
        selector_panel.add_header_widget(self._workspace_combo)
        self._btn_refresh = Button("Refresh", "default", "refresh")
        self._btn_refresh.clicked.connect(self.refresh)
        selector_panel.add_header_widget(self._btn_refresh)
        root.addWidget(selector_panel)

        # --- Top Metrics Row ---
        metrics_panel = BentoPanel("Workspace Posture")
        metrics_row = QGridLayout()
        metrics_row.setSpacing(theme.SP_4)

        self.tile_compliance = MetricTile("Compliance Score", "—%", divider=False)
        self.tile_violations = MetricTile("Policy Violations", "0")
        self.tile_fp_rate = MetricTile("False Positive Rate", "0%")
        self.tile_coverage = MetricTile("Scan Coverage", "0%")

        metrics_row.addWidget(self.tile_compliance, 0, 0)
        metrics_row.addWidget(self.tile_violations, 0, 1)
        metrics_row.addWidget(self.tile_fp_rate, 1, 0)
        metrics_row.addWidget(self.tile_coverage, 1, 1)
        metrics_row.setColumnStretch(0, 1)
        metrics_row.setColumnStretch(1, 1)
        metrics_panel.body.addLayout(metrics_row)
        root.addWidget(metrics_panel)

        # --- Policy Violation Trends ---
        trends_panel = BentoPanel("Policy Violation Trends (Last 30 Days)")
        self._trends_table = CyberTableView(["Date", "Scan ID", "Violations", "Compliance"])
        self._trends_table.configure_columns([
            {"index": 0, "mode": QHeaderView.ResizeMode.ResizeToContents},
            {"index": 1, "mode": QHeaderView.ResizeMode.ResizeToContents},
            {"index": 2, "mode": QHeaderView.ResizeMode.ResizeToContents},
            {"index": 3, "mode": QHeaderView.ResizeMode.Stretch},
        ])
        self._trends_table.setMinimumHeight(180)
        trends_panel.body.addWidget(self._trends_table)
        root.addWidget(trends_panel)

        # --- False Positive Rate ---
        fp_panel = BentoPanel("False Positive Analysis")
        fp_row = QGridLayout()
        fp_row.setSpacing(theme.SP_4)
        self.tile_fp_total = MetricTile("Total FP Marked", "0", divider=False)
        self.tile_fp_verified = MetricTile("FP Verified", "0")
        self.tile_fp_ratio = MetricTile("FP / Total Findings", "0%")
        fp_row.addWidget(self.tile_fp_total, 0, 0)
        fp_row.addWidget(self.tile_fp_verified, 0, 1)
        fp_row.addWidget(self.tile_fp_ratio, 1, 0)
        fp_row.setColumnStretch(0, 1)
        fp_row.setColumnStretch(1, 1)
        fp_panel.body.addLayout(fp_row)
        root.addWidget(fp_panel)

        # --- Scan Coverage ---
        coverage_panel = BentoPanel("Scan Coverage by Project")
        self._coverage_table = CyberTableView([
            "Project", "Identity", "Last Scan", "Scans in History", "Criticality"
        ])
        self._coverage_table.configure_columns([
            {"index": 0, "mode": QHeaderView.ResizeMode.Stretch},
            {"index": 1, "mode": QHeaderView.ResizeMode.ResizeToContents},
            {"index": 2, "mode": QHeaderView.ResizeMode.ResizeToContents},
            {"index": 3, "mode": QHeaderView.ResizeMode.ResizeToContents},
            {"index": 4, "mode": QHeaderView.ResizeMode.ResizeToContents},
        ])
        self._coverage_table.setMinimumHeight(180)
        coverage_panel.body.addWidget(self._coverage_table)
        root.addWidget(coverage_panel)

        # --- Recent Governance Activity ---
        activity_panel = BentoPanel("Recent Governance Activity (Last 20 Events)")
        self._activity_tree = CyberTreeWidget(["Timestamp", "Event", "Details"])
        self._activity_tree.setMinimumHeight(200)
        self._activity_tree.header().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self._activity_tree.header().setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        self._activity_tree.header().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        activity_panel.body.addWidget(self._activity_tree)
        root.addWidget(activity_panel)

        # --- Project Criticality Heatmap ---
        heatmap_panel = BentoPanel("Project Criticality & Severity Heatmap")
        self._heatmap_table = CyberTableView([
            "Project", "Criticality", "Critical", "High", "Medium", "Low", "Info"
        ])
        self._heatmap_table.configure_columns([
            {"index": 0, "mode": QHeaderView.ResizeMode.Stretch},
            {"index": 1, "mode": QHeaderView.ResizeMode.ResizeToContents},
            {"index": 2, "mode": QHeaderView.ResizeMode.ResizeToContents},
            {"index": 3, "mode": QHeaderView.ResizeMode.ResizeToContents},
            {"index": 4, "mode": QHeaderView.ResizeMode.ResizeToContents},
            {"index": 5, "mode": QHeaderView.ResizeMode.ResizeToContents},
            {"index": 6, "mode": QHeaderView.ResizeMode.ResizeToContents},
        ])
        self._heatmap_table.setMinimumHeight(180)
        heatmap_panel.body.addWidget(self._heatmap_table)
        root.addWidget(heatmap_panel)

        root.addStretch(1)

        self._populate_workspace_combo()
        self.refresh()

    def _populate_workspace_combo(self) -> None:
        """Populate workspace combo box."""
        workspaces = list_workspaces()
        active_ws = get_active_workspace()
        active_id = active_ws.id if active_ws else ""

        self._workspace_combo.blockSignals(True)
        self._workspace_combo.clear()
        self._workspace_combo.addItem("All Workspaces", "")

        for ws in workspaces:
            self._workspace_combo.addItem(ws.name, ws.id)
            if ws.id == active_id:
                self._workspace_combo.setCurrentIndex(self._workspace_combo.count() - 1)

        self._workspace_combo.blockSignals(False)

    @Slot(int)
    def _on_workspace_changed(self, index: int) -> None:
        """Handle workspace selection change."""
        self.refresh()

    def _get_current_workspace_id(self) -> Optional[str]:
        """Get currently selected workspace ID."""
        return self._workspace_combo.currentData() or None

    def refresh(self) -> None:
        """Refresh all dashboard widgets with current data."""
        ws_id = self._get_current_workspace_id()

        # Load data
        history = load_scan_history()
        filtered_history = filter_history_by_workspace(history, ws_id)
        fp_ids = load_false_positive_ids()
        active_policy = get_active_policy()

        # Update metrics
        self._update_compliance_metrics(filtered_history, active_policy)
        self._update_violation_trends(filtered_history, active_policy)
        self._update_fp_analysis(filtered_history, fp_ids)
        self._update_coverage(filtered_history)
        self._update_recent_activity(ws_id)
        self._update_heatmap(filtered_history)

    def _update_compliance_metrics(
        self,
        history: List[Dict[str, Any]],
        active_policy: Optional[Dict[str, Any]],
    ) -> None:
        """Update compliance score and violations metrics."""
        if not history or not active_policy:
            self.tile_compliance.set_value("N/A")
            self.tile_violations.set_value("0")
            return

        # Evaluate latest scan against active policy
        latest = history[0] if history else None
        if not latest:
            self.tile_compliance.set_value("N/A")
            self.tile_violations.set_value("0")
            return

        findings = (latest.get("result_snapshot") or {}).get("findings") or []
        if not findings:
            self.tile_compliance.set_value("100%")
            self.tile_violations.set_value("0")
            return

        result = evaluate_policy(findings, active_policy)
        score_pct = int(round(result["compliance_score"] * 100))
        violations = len(result.get("violations", []))

        self.tile_compliance.set_value(f"{score_pct}%")
        self.tile_violations.set_value(str(violations))

        # Color code compliance badge
        if score_pct >= 90:
            self.tile_compliance.value_label.setStyleSheet(f"color: {theme.GREEN};")
        elif score_pct >= 70:
            self.tile_compliance.value_label.setStyleSheet(f"color: {theme.AMBER};")
        else:
            self.tile_compliance.value_label.setStyleSheet(f"color: {theme.RED};")

    def _update_violation_trends(
        self,
        history: List[Dict[str, Any]],
        active_policy: Optional[Dict[str, Any]],
    ) -> None:
        """Update policy violation trends table (last 30 days)."""
        if not active_policy or not history:
            self._trends_table.setRowCount(0)
            return

        cutoff = datetime.now(timezone.utc) - timedelta(days=30)
        rows = []

        for rec in history:
            ts_str = rec.get("timestamp", "")
            try:
                ts = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
            except ValueError:
                continue
            # Make offset-naive datetime offset-aware (assume UTC)
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=timezone.utc)
            if ts < cutoff:
                continue

            findings = (rec.get("result_snapshot") or {}).get("findings") or []
            if not findings:
                continue

            result = evaluate_policy(findings, active_policy)
            violations = len(result.get("violations", []))
            score_pct = int(round(result["compliance_score"] * 100))

            rows.append({
                "date": ts.strftime("%Y-%m-%d"),
                "scan_id": rec.get("scan_id", ""),
                "violations": violations,
                "compliance": f"{score_pct}%",
            })

        # Sort by date descending
        rows.sort(key=lambda x: x["date"], reverse=True)

        self._trends_table.setRowCount(len(rows))
        for row_idx, row in enumerate(rows):
            self._trends_table.setItem(row_idx, 0, QTableWidgetItem(row["date"]))
            self._trends_table.setItem(row_idx, 1, QTableWidgetItem(row["scan_id"]))
            v_item = QTableWidgetItem(str(row["violations"]))
            if row["violations"] > 0:
                v_item.setForeground(QColor(theme.RED))
            self._trends_table.setItem(row_idx, 2, v_item)
            c_item = QTableWidgetItem(row["compliance"])
            self._trends_table.setItem(row_idx, 3, c_item)

    def _update_fp_analysis(
        self,
        history: List[Dict[str, Any]],
        fp_ids: set,
    ) -> None:
        """Update false positive analysis metrics."""
        total_fp = len(fp_ids)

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

        self.tile_fp_total.set_value(str(total_fp))
        self.tile_fp_verified.set_value(str(fp_findings))

        if total_findings > 0:
            ratio = (fp_findings / total_findings) * 100
            self.tile_fp_ratio.set_value(f"{ratio:.1f}%")
        else:
            self.tile_fp_ratio.set_value("0%")

    def _update_coverage(self, history: List[Dict[str, Any]]) -> None:
        """Update scan coverage by project."""
        # Group by project_identity
        projects = defaultdict(list)
        for rec in history:
            pid = rec.get("project_identity", "")
            if pid:
                projects[pid].append(rec)

        rows = []
        for pid, scans in projects.items():
            latest = scans[0]
            scans_count = len(scans)
            criticality = "—"
            if latest.get("project_metadata"):
                criticality = latest["project_metadata"].get("criticality", "—")

            rows.append({
                "project": latest.get("file_name", "Unknown"),
                "identity": pid,
                "last_scan": latest.get("display_time", "—"),
                "count": scans_count,
                "criticality": criticality,
            })

        # Sort by scan count descending
        rows.sort(key=lambda x: x["count"], reverse=True)

        self._coverage_table.setRowCount(len(rows))
        for row_idx, row in enumerate(rows):
            self._coverage_table.setItem(row_idx, 0, QTableWidgetItem(row["project"]))
            self._coverage_table.setItem(row_idx, 1, QTableWidgetItem(row["identity"]))
            self._coverage_table.setItem(row_idx, 2, QTableWidgetItem(row["last_scan"]))
            self._coverage_table.setItem(row_idx, 3, QTableWidgetItem(str(row["count"])))
            crit_item = QTableWidgetItem(row["criticality"])
            if row["criticality"] == "High":
                crit_item.setForeground(QColor(theme.RED))
            elif row["criticality"] == "Medium":
                crit_item.setForeground(QColor(theme.AMBER))
            elif row["criticality"] == "Low":
                crit_item.setForeground(QColor(theme.GREEN))
            self._coverage_table.setItem(row_idx, 4, crit_item)

        # Update coverage metric
        total_projects = len(projects)
        scanned_projects = sum(1 for p in projects.values() if len(p) > 0)
        if total_projects > 0:
            coverage = (scanned_projects / total_projects) * 100
            self.tile_coverage.set_value(f"{coverage:.0f}%")
        else:
            self.tile_coverage.set_value("N/A")

    def _update_recent_activity(self, ws_id: Optional[str]) -> None:
        """Update recent governance activity from audit log."""
        events = query_events(workspace=ws_id, limit=20)
        events.sort(key=lambda e: e.get("ts", ""), reverse=True)

        self._activity_tree.clear()
        for event in events:
            ts_str = event.get("ts", "")
            try:
                ts = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
                if ts.tzinfo is None:
                    ts = ts.replace(tzinfo=timezone.utc)
                ts_display = ts.strftime("%Y-%m-%d %H:%M:%S")
            except ValueError:
                ts_display = ts_str

            event_type = event.get("event", "")
            details_parts = []
            for key in ("findings", "duration", "cache_hit", "format", "include_false_positives",
                        "severities", "policy_id", "policy_name", "changes", "finding_id",
                        "new_state", "error", "workspace_name"):
                val = event.get(key)
                if val is not None:
                    if isinstance(val, list):
                        val = ", ".join(str(v) for v in val)
                    details_parts.append(f"{key}: {val}")
            details = "; ".join(details_parts) if details_parts else "—"

            # Determine color based on event type
            if event_type in ("scan_failed", "policy_changed", "settings_changed"):
                color = theme.RED
            elif event_type in ("scan_cancelled", "export_report"):
                color = theme.AMBER
            elif event_type in ("scan_completed", "policy_activated", "workspace_created"):
                color = theme.GREEN
            else:
                color = theme.GRAY_6

            self._activity_tree.add_child(
                self._activity_tree.invisibleRootItem(),
                [ts_display, event_type, details],
                color=color
            )

    def _update_heatmap(self, history: List[Dict[str, Any]]) -> None:
        """Update project criticality & severity heatmap."""
        # Group by project_identity
        projects = defaultdict(list)
        for rec in history:
            pid = rec.get("project_identity", "")
            if pid:
                projects[pid].append(rec)

        rows = []
        for pid, scans in projects.items():
            latest = scans[0]
            criticality = "—"
            if latest.get("project_metadata"):
                criticality = latest["project_metadata"].get("criticality", "—")

            sev_counts = latest.get("severity_counts", {})
            rows.append({
                "project": latest.get("file_name", "Unknown"),
                "criticality": criticality,
                "critical": sev_counts.get("Critical", 0),
                "high": sev_counts.get("High", 0),
                "medium": sev_counts.get("Medium", 0),
                "low": sev_counts.get("Low", 0),
                "info": sev_counts.get("Informational", 0),
            })

        # Sort by criticality (High first), then by Critical count
        crit_order = {"High": 0, "Medium": 1, "Low": 2, "—": 3}
        rows.sort(key=lambda x: (crit_order.get(x["criticality"], 3), -x["critical"], -x["high"]))

        self._heatmap_table.setRowCount(len(rows))
        for row_idx, row in enumerate(rows):
            self._heatmap_table.setItem(row_idx, 0, QTableWidgetItem(row["project"]))
            crit_item = QTableWidgetItem(row["criticality"])
            if row["criticality"] == "High":
                crit_item.setForeground(QColor(theme.RED))
            elif row["criticality"] == "Medium":
                crit_item.setForeground(QColor(theme.AMBER))
            elif row["criticality"] == "Low":
                crit_item.setForeground(QColor(theme.GREEN))
            self._heatmap_table.setItem(row_idx, 1, crit_item)

            # Use severity coloring for severity columns
            self._heatmap_table.set_severity_item(row_idx, 2, str(row["critical"]))
            self._heatmap_table.set_severity_item(row_idx, 3, str(row["high"]))
            self._heatmap_table.set_severity_item(row_idx, 4, str(row["medium"]))
            self._heatmap_table.setItem(row_idx, 5, QTableWidgetItem(str(row["low"])))
            self._heatmap_table.setItem(row_idx, 6, QTableWidgetItem(str(row["info"])))

            # Color low and info columns
            if row["low"] > 0:
                self._heatmap_table.item(row_idx, 5).setForeground(QColor("#4DA6FF"))
            if row["info"] > 0:
                self._heatmap_table.item(row_idx, 6).setForeground(QColor(theme.GRAY_5))
