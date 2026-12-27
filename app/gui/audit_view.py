"""Audit Trail Viewer — Read-only view of the append-only audit log (Phase 9 — Milestone 6)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from PySide6.QtCore import QDateTime, QSignalBlocker, Qt, QTimer, Signal, Slot
from PySide6.QtWidgets import (
    QAbstractItemView, QComboBox, QDateTimeEdit, QFrame, QGridLayout, QHBoxLayout,
    QHeaderView, QLabel, QLineEdit, QTableWidget, QTableWidgetItem,
    QVBoxLayout, QWidget,
)

from app.core import theme
from app.core.audit import get_recent_events, query_events, verify_integrity
from app.gui.components import (
    Badge, BentoPanel, Button, EmptyState, NoticeLabel,
    CyberTableView, CyberComboBox, CyberDateEdit, CyberLineEdit
)


def _parse_audit_timestamp(ts_str: str) -> Optional[datetime]:
    """Parse an audit timestamp string to a UTC-aware datetime.

    Handles:
    - ISO format with 'Z' suffix (e.g., "2026-12-05T12:34:56Z")
    - ISO format with explicit UTC offset (e.g., "2026-12-05T12:34:56+00:00")
    - ISO format with other offsets (e.g., "2026-12-05T12:34:56-05:00")
    - Legacy timestamps without timezone info (treated as UTC)

    Returns None if parsing fails.
    """
    if not ts_str:
        return None
    try:
        # Normalize 'Z' suffix to explicit UTC offset
        normalized = ts_str.replace("Z", "+00:00")
        dt = datetime.fromisoformat(normalized)
        if dt.tzinfo is None:
            # Legacy timestamp without timezone - assume UTC
            dt = dt.replace(tzinfo=timezone.utc)
        else:
            # Convert to UTC for consistent comparison
            dt = dt.astimezone(timezone.utc)
        return dt
    except ValueError:
        return None


def _qdatetime_to_utc_aware(qdt) -> datetime:
    """Preserve the instant, including the local offset and DST at that date."""
    return datetime.fromtimestamp(qdt.toMSecsSinceEpoch() / 1000, timezone.utc)


class AuditView(QWidget):
    """Read-only audit log viewer with filters."""

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self._all_events: List[Dict[str, Any]] = []

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)

        scroll = QFrame()
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        root = QVBoxLayout(scroll)
        root.setContentsMargins(theme.SP_6, theme.SP_6, theme.SP_6, theme.SP_6)
        root.setSpacing(theme.SP_4)
        outer.addWidget(scroll)

        # --- Integrity Panel ---
        integrity_panel = BentoPanel("Audit Log Integrity")
        self._integrity_badge = Badge("Not Verified", "neutral")
        integrity_panel.add_header_widget(self._integrity_badge)

        self._btn_verify = Button("Verify Integrity", "default", "refresh")
        self._btn_verify.clicked.connect(self._verify_integrity)
        integrity_panel.add_header_widget(self._btn_verify)

        self._integrity_detail = QLabel("Click 'Verify Integrity' to check hash chain across all audit files.")
        self._integrity_detail.setObjectName("Muted")
        self._integrity_detail.setWordWrap(True)
        integrity_panel.body.addWidget(self._integrity_detail)
        root.addWidget(integrity_panel)

        # --- Filters Panel ---
        filter_panel = BentoPanel("Filters")
        filter_grid = QGridLayout()
        filter_grid.setSpacing(theme.SP_2)

        self._filter_event_type = CyberComboBox()
        self._filter_event_type.addItems([
            "All Event Types",
            "scan_started",
            "scan_completed",
            "scan_cancelled",
            "scan_failed",
            "export_report",
            "settings_changed",
            "policy_created",
            "policy_changed",
            "policy_activated",
            "workspace_created",
            "workspace_switched",
            "finding_fp_toggled",
            "remediation_status_changed",
            "regression_analysis_completed",
            "malware_scan_completed",
            "malware_protection_scan_completed",
            "malware_false_positive_reported",
            "malware_threat_removed",
            "malware_file_quarantined",
            "malware_file_restored",
            "malware_quarantine_deleted",
        ])
        self._filter_event_type.currentTextChanged.connect(self._apply_filters)
        filter_grid.addWidget(QLabel("Event Type:"), 0, 0)
        filter_grid.addWidget(self._filter_event_type, 0, 1)

        self._filter_workspace = CyberComboBox()
        self._filter_workspace.addItem("All Workspaces", "")
        self._filter_workspace.currentTextChanged.connect(self._apply_filters)
        filter_grid.addWidget(QLabel("Workspace:"), 0, 2)
        filter_grid.addWidget(self._filter_workspace, 0, 3)

        self._filter_project = CyberLineEdit("Filter by project...")
        self._filter_project.textChanged.connect(self._apply_filters)
        filter_grid.addWidget(QLabel("Project:"), 0, 4)
        filter_grid.addWidget(self._filter_project, 0, 5)

        self._filter_scan_id = CyberLineEdit("Filter by scan ID...")
        self._filter_scan_id.textChanged.connect(self._apply_filters)
        filter_grid.addWidget(QLabel("Scan ID:"), 1, 0)
        filter_grid.addWidget(self._filter_scan_id, 1, 1)

        self._date_from = CyberDateEdit()
        self._date_from.setDateTime(QDateTime.currentDateTime().addDays(-30))
        self._date_from.dateTimeChanged.connect(self._apply_filters)
        filter_grid.addWidget(QLabel("From:"), 1, 2)
        filter_grid.addWidget(self._date_from, 1, 3)

        self._date_to = CyberDateEdit()
        self._date_to.setDateTime(QDateTime.currentDateTime())
        self._follow_now = True
        self._date_to.dateTimeChanged.connect(self._pin_end_date)
        filter_grid.addWidget(QLabel("To:"), 1, 4)
        filter_grid.addWidget(self._date_to, 1, 5)

        for col in (1, 3, 5):
            filter_grid.setColumnStretch(col, 1)
        filter_panel.body.addLayout(filter_grid)
        root.addWidget(filter_panel)

        # --- Events Table ---
        events_panel = BentoPanel("Audit Events")
        self._events_count = QLabel("Loading...")
        self._events_count.setObjectName("Muted")
        events_panel.add_header_widget(self._events_count)

        self._btn_refresh = Button("Refresh", "default", "refresh")
        self._btn_refresh.clicked.connect(self.refresh)
        events_panel.add_header_widget(self._btn_refresh)

        self._table = CyberTableView([
            "Timestamp", "Event", "Workspace", "Project", "Scan ID", "Details"
        ])
        self._table.configure_columns([
            {"index": 0, "mode": QHeaderView.ResizeMode.ResizeToContents},
            {"index": 1, "mode": QHeaderView.ResizeMode.ResizeToContents},
            {"index": 2, "mode": QHeaderView.ResizeMode.ResizeToContents},
            {"index": 3, "mode": QHeaderView.ResizeMode.Stretch},
            {"index": 4, "mode": QHeaderView.ResizeMode.ResizeToContents},
            {"index": 5, "mode": QHeaderView.ResizeMode.Stretch},
        ])
        self._table.setMinimumHeight(300)
        events_panel.body.addWidget(self._table)

        self._empty = EmptyState(
            "No audit events found",
            "Audit events will appear here as scans, exports, and settings changes occur.",
            artwork=True,
        )
        events_panel.body.addWidget(self._empty)
        self._empty.hide()

        root.addWidget(events_panel)
        root.addStretch(1)

        self.refresh()

    def _pin_end_date(self, _value):
        self._follow_now = False
        self._apply_filters()

    def refresh(self) -> None:
        """Reload audit events from disk."""
        # Verify integrity first
        self._verify_integrity()

        # Load events
        self._all_events = get_recent_events(limit=2000)
        if self._follow_now:
            with QSignalBlocker(self._date_to):
                self._date_to.setDateTime(QDateTime.currentDateTime())
        self._populate_workspace_filter()
        self._apply_filters()

    def _populate_workspace_filter(self) -> None:
        """Populate workspace filter combo with unique workspaces from events."""
        workspaces = set()
        for event in self._all_events:
            ws = event.get("workspace")
            if ws:
                workspaces.add(ws)

        current = self._filter_workspace.currentData()
        self._filter_workspace.blockSignals(True)
        self._filter_workspace.clear()
        self._filter_workspace.addItem("All Workspaces", "")
        for ws in sorted(workspaces):
            self._filter_workspace.addItem(ws, ws)
        # Restore selection
        idx = self._filter_workspace.findData(current)
        if idx >= 0:
            self._filter_workspace.setCurrentIndex(idx)
        self._filter_workspace.blockSignals(False)

    def _apply_filters(self) -> None:
        """Apply current filters to the events list."""
        event_type = self._filter_event_type.currentText()
        workspace = self._filter_workspace.currentData() or ""
        project = self._filter_project.text().strip()
        scan_id = self._filter_scan_id.text().strip()
        date_from = _qdatetime_to_utc_aware(self._date_from.dateTime())
        date_to = _qdatetime_to_utc_aware(self._date_to.dateTime())

        # Both editors display minutes. Include the entire selected end minute.
        date_from = date_from.replace(second=0, microsecond=0)
        date_to = date_to.replace(second=0, microsecond=0) + timedelta(minutes=1)
        filtered = []
        for event in self._all_events:
            if event_type != "All Event Types" and event.get("event") != event_type:
                continue
            if workspace and event.get("workspace") != workspace:
                continue
            if project and project.lower() not in str(event.get("project", "")).lower():
                continue
            if scan_id and scan_id not in str(event.get("scan_id", "")):
                continue

            # Date filter - parse timestamp to UTC-aware datetime
            ts_str = event.get("ts", "")
            ts = _parse_audit_timestamp(ts_str)
            if ts is not None:
                if ts < date_from or ts >= date_to:
                    continue
            # If timestamp parsing fails, don't filter by date (preserve existing safe behavior)

            filtered.append(event)

        self._render_table(filtered)

    def _render_table(self, events: List[Dict[str, Any]]) -> None:
        """Render events to the table."""
        self._table.setRowCount(0)
        if not events:
            self._empty.show()
            self._table.hide()
            self._events_count.setText("0 events")
            return

        self._empty.hide()
        self._table.show()
        self._table.setRowCount(len(events))
        self._events_count.setText(f"{len(events)} event(s)")

        for row, event in enumerate(events):
            # Timestamp
            ts = event.get("ts", "")
            dt = _parse_audit_timestamp(ts)
            if dt is not None:
                ts_display = dt.strftime("%Y-%m-%d %H:%M:%S")
            else:
                ts_display = ts
            self._table.setItem(row, 0, QTableWidgetItem(ts_display))

            # Event type
            event_type = event.get("event", "")
            self._table.setItem(row, 1, QTableWidgetItem(event_type))

            # Workspace
            workspace = event.get("workspace", "") or "—"
            self._table.setItem(row, 2, QTableWidgetItem(workspace))

            # Project
            project = event.get("project", "") or "—"
            self._table.setItem(row, 3, QTableWidgetItem(project))

            # Scan ID
            scan_id = event.get("scan_id", "") or "—"
            self._table.setItem(row, 4, QTableWidgetItem(scan_id))

            # Details - format key fields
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
            self._table.setItem(row, 5, QTableWidgetItem(details))

    @Slot()
    def _verify_integrity(self) -> None:
        """Verify hash chain integrity of all audit files."""
        result = verify_integrity()
        if result["valid"]:
            self._integrity_badge.setText(f"Valid ({result['files_checked']} files)")
            self._integrity_badge.set_level("ok")
            self._integrity_detail.setText("All audit files passed hash chain verification.")
        else:
            self._integrity_badge.setText("Integrity Compromised")
            self._integrity_badge.set_level("error")
            self._integrity_detail.setText("; ".join(result["errors"]))
