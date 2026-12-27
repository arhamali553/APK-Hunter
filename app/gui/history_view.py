"""Scan History and Scan Comparison view for APK Hunter (Phase 5)."""

from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QAbstractItemView, QComboBox, QFrame, QHBoxLayout, QHeaderView, QLabel,
    QMessageBox, QScrollArea, QTableWidget, QTableWidgetItem, QTreeWidget,
    QTreeWidgetItem, QVBoxLayout, QWidget,
)

from app.core import theme
from app.core.scan_history import compare_scans
from app.gui.components import (
    BentoPanel, Button, EmptyState, NoticeLabel,
    CyberTableView, CyberTreeWidget
)


class ScanHistoryView(QWidget):
    """Persistent scan history list + deterministic scan comparison panel."""

    open_scan_requested = Signal(str)       # scan_id
    export_scan_requested = Signal(str)     # scan_id
    delete_scan_requested = Signal(str)     # scan_id
    clear_history_requested = Signal()

    def __init__(
        self,
        confirm_fn: Optional[Callable[[], bool]] = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._records: List[Dict[str, Any]] = []
        self._confirm_enabled_fn = confirm_fn or (lambda: True)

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

        # --- History Table Panel ---
        hist_panel = BentoPanel("Scan History")
        self._count_lbl = QLabel("0 scans")
        self._count_lbl.setObjectName("Muted")
        hist_panel.add_header_widget(self._count_lbl)

        self._btn_open = Button("Open Scan", "primary", "play")
        self._btn_open.clicked.connect(self._on_open_clicked)
        self._btn_export = Button("Export Report...", "default", "report")
        self._btn_export.clicked.connect(self._on_export_clicked)
        self._btn_delete = Button("Delete", "ghost", "close")
        self._btn_delete.clicked.connect(self._on_delete_clicked)
        self._btn_clear = Button("Clear History", "danger")
        self._btn_clear.clicked.connect(self._on_clear_clicked)
        hist_panel.add_header_widget(self._btn_open)
        hist_panel.add_header_widget(self._btn_export)
        hist_panel.add_header_widget(self._btn_delete)
        hist_panel.add_header_widget(self._btn_clear)

        self._empty = EmptyState(
            "No scan history yet",
            "Completed APK and project ZIP scans are saved here automatically.",
            artwork=True,
        )
        hist_panel.body.addWidget(self._empty)

        self._table = CyberTableView([
            "Date / Time", "File Name", "Type", "Mode", "Duration",
            "Severity Summary", "Status",
        ])
        self._table.configure_columns([
            {"index": 0, "mode": QHeaderView.ResizeMode.ResizeToContents},
            {"index": 1, "mode": QHeaderView.ResizeMode.Stretch},
            {"index": 2, "mode": QHeaderView.ResizeMode.ResizeToContents},
            {"index": 3, "mode": QHeaderView.ResizeMode.ResizeToContents},
            {"index": 4, "mode": QHeaderView.ResizeMode.ResizeToContents},
            {"index": 5, "mode": QHeaderView.ResizeMode.Stretch},
            {"index": 6, "mode": QHeaderView.ResizeMode.ResizeToContents},
        ])
        self._table.setMinimumHeight(220)
        self._table.itemSelectionChanged.connect(self._update_buttons)
        self._table.cellDoubleClicked.connect(lambda _r, _c: self._on_open_clicked())
        hist_panel.body.addWidget(self._table)
        root.addWidget(hist_panel)

        # --- Scan Comparison Panel ---
        cmp_panel = BentoPanel("Scan Comparison")
        cmp_controls = QHBoxLayout()
        cmp_controls.setSpacing(theme.SP_2)

        lbl_base = QLabel("Base Scan:")
        lbl_base.setObjectName("Muted")
        self._combo_base = QComboBox()
        self._combo_base.setMinimumWidth(220)

        lbl_target = QLabel("Target Scan:")
        lbl_target.setObjectName("Muted")
        self._combo_target = QComboBox()
        self._combo_target.setMinimumWidth(220)

        self._btn_compare = Button("Compare Scans", "default")
        self._btn_compare.clicked.connect(self.run_comparison)

        cmp_controls.addWidget(lbl_base)
        cmp_controls.addWidget(self._combo_base, 1)
        cmp_controls.addWidget(lbl_target)
        cmp_controls.addWidget(self._combo_target, 1)
        cmp_controls.addWidget(self._btn_compare)
        cmp_panel.body.addLayout(cmp_controls)

        self._cmp_notice = NoticeLabel()
        cmp_panel.body.addWidget(self._cmp_notice)

        self._cmp_summary = QLabel("Select two completed scans of the same APK or project to compare.")
        self._cmp_summary.setObjectName("Muted")
        self._cmp_summary.setWordWrap(True)
        cmp_panel.body.addWidget(self._cmp_summary)

        # Project metadata display
        self._metadata_lbl = QLabel("")
        self._metadata_lbl.setObjectName("Muted")
        self._metadata_lbl.setWordWrap(True)
        self._metadata_lbl.hide()
        cmp_panel.body.addWidget(self._metadata_lbl)

        self._cmp_tree = CyberTreeWidget(["Category / Finding", "Details"])
        self._cmp_tree.setMinimumHeight(200)
        self._cmp_tree.header().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self._cmp_tree.header().setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        self._cmp_tree.hide()
        cmp_panel.body.addWidget(self._cmp_tree)

        root.addWidget(cmp_panel)
        root.addStretch(1)
        self._update_buttons()

    @staticmethod
    def _format_sev_summary(rec: Dict[str, Any]) -> str:
        sev = rec.get("severity_counts") or {}
        parts = []
        for short, key in (("C", "Critical"), ("H", "High"), ("M", "Medium"), ("L", "Low"), ("I", "Informational")):
            cnt = int(sev.get(key, 0) or 0)
            if cnt > 0:
                parts.append(f"{short}:{cnt}")
        total = int(rec.get("total_findings", 0) or 0)
        return f"{total} total ({', '.join(parts)})" if parts else f"{total} total"

    def set_history(self, records: List[Dict[str, Any]]) -> None:
        """Populate history table and comparison selectors."""
        self._records = list(records or [])
        n = len(self._records)
        self._count_lbl.setText(f"{n} scan{'s' if n != 1 else ''}")

        self._empty.setVisible(n == 0)
        self._table.setVisible(n > 0)

        self._table.setSortingEnabled(False)
        self._table.setRowCount(n)
        self._combo_base.clear()
        self._combo_target.clear()

        for row_idx, rec in enumerate(self._records):
            sid = str(rec.get("scan_id") or "")
            label = f"{rec.get('file_name', '')} — {rec.get('display_time', '')} ({rec.get('scan_mode', '')})"
            self._combo_base.addItem(label, sid)
            self._combo_target.addItem(label, sid)

            # Create items with proper severity coloring for status column
            time_item = QTableWidgetItem(str(rec.get("display_time") or ""))
            time_item.setData(Qt.ItemDataRole.UserRole, sid)

            file_item = QTableWidgetItem(str(rec.get("file_name") or ""))
            type_item = QTableWidgetItem(str(rec.get("input_type") or ""))
            mode_item = QTableWidgetItem(str(rec.get("scan_mode") or ""))
            duration_item = QTableWidgetItem(f"{float(rec.get('duration', 0.0)):.2f}s")
            sev_item = QTableWidgetItem(self._format_sev_summary(rec))
            status_item = QTableWidgetItem(str(rec.get("status") or ""))

            if str(rec.get("status") or "") == "Completed":
                status_item.setForeground(QColor(theme.GREEN))

            self._table.setItem(row_idx, 0, time_item)
            self._table.setItem(row_idx, 1, file_item)
            self._table.setItem(row_idx, 2, type_item)
            self._table.setItem(row_idx, 3, mode_item)
            self._table.setItem(row_idx, 4, duration_item)
            self._table.setItem(row_idx, 5, sev_item)
            self._table.setItem(row_idx, 6, status_item)

        self._table.setSortingEnabled(True)

        if n >= 2:
            # Default: older scan as base (index 1), newer scan as target (index 0)
            self._combo_base.setCurrentIndex(1)
            self._combo_target.setCurrentIndex(0)

        self._btn_compare.setEnabled(n >= 2)
        self._cmp_notice.clear_notice()
        self._cmp_tree.clear()
        self._cmp_tree.hide()
        self._cmp_summary.setText(
            "Select two completed scans of the same APK or project to compare."
            if n >= 2 else "At least two completed scans are required for comparison."
        )
        self._update_buttons()

    def _selected_scan_id(self) -> Optional[str]:
        # Primary: use selection model which reflects selectRow() calls
        selection_model = self._table.selectionModel()
        if selection_model is not None:
            selected_rows = selection_model.selectedRows()  # all selected rows (uses column 0)
            if selected_rows:
                model_index = selected_rows[0]
                row = model_index.row()
                item = self._table.item(row, 0)
                if item is not None:
                    sid = item.data(Qt.ItemDataRole.UserRole)
                    if sid:
                        return str(sid)

        # Fallback: currentRow (for keyboard navigation, etc.)
        row = self._table.currentRow()
        if row >= 0:
            item = self._table.item(row, 0)
            if item is not None:
                sid = item.data(Qt.ItemDataRole.UserRole)
                if sid:
                    return str(sid)

        return None

    def _update_buttons(self) -> None:
        sid = self._selected_scan_id()
        has_sel = sid is not None
        has_records = len(self._records) > 0
        self._btn_open.setEnabled(has_sel)
        self._btn_export.setEnabled(has_sel)
        self._btn_delete.setEnabled(has_sel)
        self._btn_clear.setEnabled(has_records)

    def _on_open_clicked(self) -> None:
        sid = self._selected_scan_id()
        if sid:
            self.open_scan_requested.emit(sid)

    def _on_export_clicked(self) -> None:
        sid = self._selected_scan_id()
        if sid:
            self.export_scan_requested.emit(sid)

    def _on_delete_clicked(self) -> None:
        sid = self._selected_scan_id()
        if not sid:
            return
        if self._confirm_enabled_fn():
            reply = QMessageBox.question(
                self,
                "Delete Scan Record",
                "Delete the selected scan history record? This cannot be undone.",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if reply != QMessageBox.StandardButton.Yes:
                return
        self.delete_scan_requested.emit(sid)

    def _on_clear_clicked(self) -> None:
        if not self._records:
            return
        if self._confirm_enabled_fn():
            reply = QMessageBox.question(
                self,
                "Clear Scan History",
                "Clear all saved scan history records? This cannot be undone.",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if reply != QMessageBox.StandardButton.Yes:
                return
        self.clear_history_requested.emit()

    def _record_by_id(self, scan_id: str) -> Optional[Dict[str, Any]]:
        for rec in self._records:
            if rec.get("scan_id") == scan_id:
                return rec
        return None

    def run_comparison(self) -> Dict[str, Any]:
        """Compare the currently selected Base and Target scans."""
        base_id = self._combo_base.currentData()
        target_id = self._combo_target.currentData()
        base_rec = self._record_by_id(str(base_id)) if base_id else None
        target_rec = self._record_by_id(str(target_id)) if target_id else None

        diff = compare_scans(base_rec, target_rec)
        self._cmp_tree.clear()

        # Show project metadata if available
        if base_rec and base_rec.get("project_metadata"):
            meta = base_rec["project_metadata"]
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
                self._metadata_lbl.setText(" | ".join(parts))
                self._metadata_lbl.show()
            else:
                self._metadata_lbl.hide()
        else:
            self._metadata_lbl.hide()

        if not diff.get("comparable"):
            reason = diff.get("reason") or "Comparison unavailable."
            self._cmp_notice.show_notice(reason, "warn")
            self._cmp_summary.setText(reason)
            self._cmp_tree.hide()
            return diff

        warnings = diff.get("warnings") or []
        if warnings:
            self._cmp_notice.show_notice(" | ".join(warnings), "warn")
        else:
            self._cmp_notice.clear_notice()
        new_f = diff["new_findings"]
        res_f = diff["resolved_findings"]
        unc_f = diff["unchanged_findings"]
        sev_c = diff["severity_changes"]
        fp_c = diff["false_positive_changes"]

        self._cmp_summary.setText(
            f"New: {len(new_f)}  |  Resolved: {len(res_f)}  |  "
            f"Unchanged: {len(unc_f)}  |  Severity Changes: {len(sev_c)}  |  "
            f"False-Positive Changes: {len(fp_c)}"
        )

        groups = [
            ("New Findings", [
                (f"[{f.get('severity', '')}] {f.get('title', '')}", f"{f.get('id', '')} — {f.get('affected_file', '')}")
                for f in new_f
            ], theme.RED),
            ("Resolved Findings", [
                (f"[{f.get('severity', '')}] {f.get('title', '')}", f"{f.get('id', '')} — {f.get('affected_file', '')}")
                for f in res_f
            ], theme.GREEN),
            ("Unchanged Findings", [
                (f"[{f.get('severity', '')}] {f.get('title', '')}", f"{f.get('id', '')} — {f.get('affected_file', '')}")
                for f in unc_f
            ], theme.GRAY_5),
            ("Severity Changes", [
                (f"{c['title']}", f"{c['id']}: {c['from_severity']} -> {c['to_severity']}")
                for c in sev_c
            ], theme.AMBER),
            ("False-Positive Status Changes", [
                (
                    f"{c['title']}",
                    f"{c['id']}: {'False Positive' if c['was_false_positive'] else 'Active'} -> "
                    f"{'False Positive' if c['is_false_positive'] else 'Active'}",
                )
                for c in fp_c
            ], theme.ACCENT),
        ]

        for label, entries, color in groups:
            parent = self._cmp_tree.add_group(label, len(entries), color)
            for title, detail in entries:
                self._cmp_tree.add_child(parent, [title, detail])
            if entries:
                parent.setExpanded(True)

        self._cmp_tree.show()
        return diff

