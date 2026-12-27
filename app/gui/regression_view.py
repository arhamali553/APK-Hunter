"""Security Regression Analyzer & Fix Verification GUI page for APK Hunter."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QTableWidgetItem,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from app.core.remediation import list_remediation_records
from app.core.security_regression import (
    RegressionReport,
    analyze_security_regression,
    export_regression_html,
    export_regression_json,
)
from app.core.theme import ACCENT, AMBER, GRAY_2, GRAY_4, GRAY_5, GREEN, ORANGE, RED, SP_2, SP_3, SP_4
from app.gui.components import BentoPanel, Button, DataTable, EmptyState, MetricTile, NoticeLabel


class RegressionView(QWidget):
    """Compare two scans of the same project/APK to verify fixes and detect security regressions."""

    def __init__(self, parent: Optional[QWidget] = None):
        super().__init__(parent)
        self._records: List[Dict[str, Any]] = []
        self._fp_ids: set[str] = set()
        self._last_report: Optional[RegressionReport] = None
        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(SP_4, SP_4, SP_4, SP_4)
        root.setSpacing(SP_3)

        hdr = QHBoxLayout()
        tbox = QVBoxLayout()
        title = QLabel("Fix Verification & Security Regression Analyzer")
        title.setObjectName("PageTitle")
        sub = QLabel(
            "Compare a baseline scan with a newer re-scan of the same APK or Source/Backend project "
            "to verify resolved fixes, track remaining/changed/new findings, and review verification confidence & limitations."
        )
        sub.setWordWrap(True)
        sub.setObjectName("Muted")
        tbox.addWidget(title)
        tbox.addWidget(sub)
        hdr.addLayout(tbox, 1)

        self._export_json_btn = Button("Export JSON", variant="secondary")
        self._export_html_btn = Button("Export HTML", variant="secondary")
        self._export_json_btn.clicked.connect(lambda: self._export("json"))
        self._export_html_btn.clicked.connect(lambda: self._export("html"))
        hdr.addWidget(self._export_json_btn)
        hdr.addWidget(self._export_html_btn)
        root.addLayout(hdr)

        sel_row = QHBoxLayout()
        sel_row.setSpacing(SP_2)
        self._base_combo = QComboBox()
        self._target_combo = QComboBox()
        self._compare_btn = Button("Verify & Compare Scans", variant="primary")
        self._compare_btn.clicked.connect(self.run_comparison)
        sel_row.addWidget(QLabel("Original Baseline:"))
        sel_row.addWidget(self._base_combo, 1)
        sel_row.addWidget(QLabel("Re-scan Target:"))
        sel_row.addWidget(self._target_combo, 1)
        sel_row.addWidget(self._compare_btn)
        root.addLayout(sel_row)

        self._notice = NoticeLabel()
        root.addWidget(self._notice)

        kpi = QHBoxLayout()
        kpi.setSpacing(SP_2)
        self._tile_new = MetricTile("New Findings", "0")
        self._tile_fixed = MetricTile("Resolved", "0")
        self._tile_persist = MetricTile("Remaining", "0")
        self._tile_unverified = MetricTile("Unable to Verify", "0")
        self._tile_delta = MetricTile("Net Risk Delta", "0", divider=False)
        for t in (self._tile_new, self._tile_fixed, self._tile_persist, self._tile_unverified, self._tile_delta):
            kpi.addWidget(t)
        root.addLayout(kpi)

        self._empty = EmptyState(
            "Need at Least Two Scans to Verify Fixes",
            "Scan your project, apply fixes manually, then re-scan the same APK or Source/Backend project to verify results.",
            artwork=True,
        )
        root.addWidget(self._empty, 1)

        self._content_box = QWidget()
        clay = QVBoxLayout(self._content_box)
        clay.setContentsMargins(0, 0, 0, 0)
        clay.setSpacing(SP_3)

        self._table = DataTable(["Verification Status", "Severity", "Rule ID", "Title", "File"])
        clay.addWidget(self._table, 1)

        summary_panel = BentoPanel("Verification Confidence, Limitations & Deltas")
        self._delta_text = QTextEdit()
        self._delta_text.setReadOnly(True)
        self._delta_text.setMaximumHeight(175)
        summary_panel.body.addWidget(self._delta_text)
        clay.addWidget(summary_panel)

        self._content_box.hide()
        root.addWidget(self._content_box, 1)

    def set_history(self, records: List[Dict[str, Any]], *, fp_ids: Optional[set[str]] = None) -> None:
        self._records = [
            r for r in (records or [])
            if str(r.get("status") or "").strip().lower() == "completed"
        ]
        self._fp_ids = set(fp_ids or set())
        self._base_combo.clear()
        self._target_combo.clear()
        for r in self._records:
            label = (
                f"{r.get('project_name') or r.get('file_name') or r.get('scan_id')} "
                f"| {r.get('scan_mode', '')} | {r.get('display_time') or r.get('timestamp', '')}"
            )
            self._base_combo.addItem(label, r)
            self._target_combo.addItem(label, r)
        if len(self._records) >= 2:
            self._base_combo.setCurrentIndex(1)
            self._target_combo.setCurrentIndex(0)
            self._empty.hide()
            self._content_box.show()
        else:
            self._empty.show()
            self._content_box.hide()

    def run_comparison(self) -> None:
        base = self._base_combo.currentData()
        target = self._target_combo.currentData()
        if not base or not target:
            self._notice.show_notice("Select both original baseline and re-scan target.", level="warn")
            return

        rem_records = list_remediation_records()
        suppressed_ids = {
            str(r.get("finding_id") or "")
            for r in rem_records
            if r.get("status") in ("Accepted Risk", "Not Applicable")
        }
        declared_fixed_ids = {
            str(r.get("finding_id") or "")
            for r in rem_records
            if r.get("status") in ("Fixed", "In Progress")
        }

        rep = analyze_security_regression(
            base,
            target,
            fp_ids=self._fp_ids,
            suppressed_ids=suppressed_ids,
            resolved_declared_ids=declared_fixed_ids,
            record_audit=True,
        )
        self._last_report = rep
        if not rep.compatible:
            self._notice.show_notice(rep.reason, level="warn")
            self._tile_new.set_value("0")
            self._tile_fixed.set_value("0")
            self._tile_persist.set_value("0")
            self._tile_unverified.set_value(str(len(rep.unable_to_verify_findings)))
            self._tile_delta.set_value("0")
            self._table.setRowCount(0)
            for r_idx, f in enumerate(rep.unable_to_verify_findings):
                self._table.insertRow(r_idx)
                vals = [
                    "UNABLE TO VERIFY",
                    str(f.get("severity") or ""),
                    str(f.get("rule_id") or ""),
                    str(f.get("title") or ""),
                    str(f.get("affected_file") or f.get("file") or ""),
                ]
                for c_idx, val in enumerate(vals):
                    cell = QTableWidgetItem(val)
                    if c_idx == 0:
                        cell.setForeground(QColor(ORANGE))
                    self._table.setItem(r_idx, c_idx, cell)
            self._delta_text.setPlainText(
                f"{rep.reason}\nVerification Confidence: {rep.verification_confidence}\n"
                + "\n".join(f"• {l}" for l in rep.verification_limitations)
            )
            return

        self._notice.show_notice(
            f"Verification complete (Confidence: {rep.verification_confidence}).",
            level="success" if not rep.coverage_warnings else "warn",
        )
        self._tile_new.set_value(str(len(rep.new_findings)))
        self._tile_fixed.set_value(str(len(rep.fixed_findings)))
        self._tile_persist.set_value(str(len(rep.persistent_findings)))
        self._tile_unverified.set_value(str(len(rep.unable_to_verify_findings)))
        self._tile_delta.set_value(f"{rep.net_risk_delta:+d}")

        not_det_ids = {str(f.get("id") or f.get("finding_id") or "") for f in rep.not_detected_findings}
        changed_ids = {str(c.get("finding_id") or "") for c in rep.changed_findings}

        self._table.setRowCount(0)
        entries: List[tuple[str, str, Dict[str, Any]]] = []
        for f in rep.new_findings:
            entries.append(("NEW", RED, f))
        for f in rep.fixed_findings:
            fid = str(f.get("id") or f.get("finding_id") or "")
            tag = "NOT DETECTED" if fid in not_det_ids else "RESOLVED"
            entries.append((tag, GREEN, f))
        for f in rep.persistent_findings:
            fid = str(f.get("id") or f.get("finding_id") or "")
            tag = "CHANGED (REMAINING)" if fid in changed_ids else "REMAINING"
            entries.append((tag, AMBER, f))
        for f in rep.suppressed_findings:
            entries.append(("SUPPRESSED", GRAY_5, f))
        for f in rep.unable_to_verify_findings:
            entries.append(("UNABLE TO VERIFY", ORANGE, f))

        for r_idx, (tag, color, f) in enumerate(entries):
            self._table.insertRow(r_idx)
            vals = [
                tag,
                str(f.get("severity") or ""),
                str(f.get("rule_id") or ""),
                str(f.get("title") or ""),
                str(f.get("affected_file") or f.get("file") or ""),
            ]
            for c_idx, val in enumerate(vals):
                cell = QTableWidgetItem(val)
                if c_idx == 0:
                    cell.setForeground(QColor(color))
                self._table.setItem(r_idx, c_idx, cell)

        lines = [
            f"Verification Confidence: {rep.verification_confidence}",
            f"Resolved: {len(rep.fixed_findings)} | Not Detected (unmarked): {len(rep.not_detected_findings)} | "
            f"Remaining: {len(rep.persistent_findings)} | Changed/Shifted: {len(rep.changed_findings)} | "
            f"Suppressed: {len(rep.suppressed_findings)} | Unable to Verify: {len(rep.unable_to_verify_findings)}",
        ]
        if rep.coverage_warnings:
            lines.append("Coverage Warnings:")
            lines.extend(f"  • {w}" for w in rep.coverage_warnings)
        if rep.verification_limitations:
            lines.append("Verification Limitations:")
            lines.extend(f"  • {lim}" for lim in rep.verification_limitations)
        lines.append(f"Added Permissions ({len(rep.added_permissions)}): {', '.join(rep.added_permissions) or 'None'}")
        lines.append(f"Removed Permissions ({len(rep.removed_permissions)}): {', '.join(rep.removed_permissions) or 'None'}")
        lines.append(f"Added Dependencies ({len(rep.added_dependencies)}): {', '.join(rep.added_dependencies) or 'None'}")
        lines.append(f"Removed Dependencies ({len(rep.removed_dependencies)}): {', '.join(rep.removed_dependencies) or 'None'}")
        lines.append(f"Severity Increases: {len(rep.severity_increases)} | Severity Decreases: {len(rep.severity_decreases)} | Confidence Shifts: {len(rep.confidence_changes)}")
        self._delta_text.setPlainText("\n".join(lines))

    def _export(self, fmt: str) -> None:
        if not self._last_report or not self._last_report.compatible:
            self._notice.show_notice("Run a compatible comparison first.", level="warn")
            return
        ext = "json" if fmt == "json" else "html"
        path, _ = QFileDialog.getSaveFileName(self, f"Export Regression ({ext.upper()})", f"regression_report.{ext}")
        if not path:
            return
        out = Path(path)
        if fmt == "json":
            export_regression_json(self._last_report, out)
        else:
            export_regression_html(self._last_report, out)
        self._notice.show_notice(f"Exported regression report to {out.name}.", level="success")
