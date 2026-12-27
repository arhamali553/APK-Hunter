"""Remediation Center & Security Learning Mode GUI workspace for APK Hunter."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QComboBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QSplitter,
    QTableWidgetItem,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from app.core.remediation import (
    REMEDIATION_STATUSES,
    build_remediation_guidance,
    get_remediation_record,
    list_remediation_records,
    upsert_remediation_status,
)
from app.core.risk_prioritization import score_finding
from app.core.security_assistant import (
    build_learning_module,
    classify_finding_context,
    get_context_info,
    redact_secrets,
)
from app.gui.motion import MotionTabs
from app.core import theme
from app.gui.components import BentoPanel, Button, DataTable, EmptyState, MetricTile, NoticeLabel

_STATUS_COLORS = {
    "Open": theme.RED,
    "In Progress": theme.AMBER,
    "Fixed": theme.GREEN,
    "Accepted Risk": theme.ORANGE,
    "Not Applicable": theme.GRAY_4,
    "Reopened": theme.RED,
}


class RemediationView(QWidget):
    """Interactive Remediation Center tracking status, smart guidance, learning mode, and rescan verification."""

    def __init__(self, parent: Optional[QWidget] = None):
        super().__init__(parent)
        self._findings: List[Dict[str, Any]] = []
        self._project_identity: str = ""
        self._selected_finding: Optional[Dict[str, Any]] = None
        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(theme.SP_4, theme.SP_4, theme.SP_4, theme.SP_4)
        root.setSpacing(theme.SP_3)

        hdr = QHBoxLayout()
        tbox = QVBoxLayout()
        title = QLabel("Remediation Center & Learning Assistant")
        title.setObjectName("PageTitle")
        sub = QLabel(
            "Understand root causes, follow step-by-step fix instructions, learn security concepts, "
            "and verify fixes via re-scan without ever modifying analyzed source files automatically."
        )
        sub.setWordWrap(True)
        sub.setObjectName("Muted")
        tbox.addWidget(title)
        tbox.addWidget(sub)
        hdr.addLayout(tbox, 1)
        self._reload_btn = Button("Refresh Store", variant="secondary")
        self._reload_btn.clicked.connect(self.refresh)
        hdr.addWidget(self._reload_btn)
        root.addLayout(hdr)

        self._context_banner = QLabel(
            "Analysis Scope: Select a finding to view its context (APK, Source Code, or Backend/API) and limitations."
        )
        self._context_banner.setObjectName("Muted")
        self._context_banner.setWordWrap(True)
        root.addWidget(self._context_banner)

        kpi = QHBoxLayout()
        kpi.setSpacing(theme.SP_2)
        self._tile_total = MetricTile("Tracked Items", "0")
        self._tile_open = MetricTile("Open / Reopened", "0")
        self._tile_inprog = MetricTile("In Progress", "0")
        self._tile_fixed = MetricTile("Fixed", "0", divider=False)
        for t in (self._tile_total, self._tile_open, self._tile_inprog, self._tile_fixed):
            kpi.addWidget(t)
        root.addLayout(kpi)

        filters = QHBoxLayout()
        filters.setSpacing(theme.SP_2)
        self._search = QLineEdit()
        self._search.setPlaceholderText("Filter by title, rule ID, file, or project...")
        self._search.textChanged.connect(self._populate_table)
        self._status_filter = QComboBox()
        self._status_filter.addItems(["All Statuses", *REMEDIATION_STATUSES])
        self._status_filter.currentTextChanged.connect(self._populate_table)
        self._sev_filter = QComboBox()
        self._sev_filter.addItems(["All Severities", "Critical", "High", "Medium", "Low", "Informational"])
        self._sev_filter.currentTextChanged.connect(self._populate_table)
        filters.addWidget(self._search, 1)
        filters.addWidget(self._status_filter)
        filters.addWidget(self._sev_filter)
        root.addLayout(filters)

        self._notice = NoticeLabel()
        root.addWidget(self._notice)

        self._empty = EmptyState(
            "No Findings Loaded for Remediation",
            "Run a scan or load scan results to manage remediation workflows and verification.",
            artwork=True,
        )
        root.addWidget(self._empty, 1)

        self._splitter = QSplitter(Qt.Horizontal)
        self._table = DataTable(["Status", "Priority", "Severity", "Rule ID", "Title", "File", "Verification"])
        self._table.itemSelectionChanged.connect(self._on_selection_changed)
        self._splitter.addWidget(self._table)

        right = BentoPanel("Smart Remediation & Learning Mode")
        rlay = right.body

        self._detail_tabs = MotionTabs()
        self._guidance_box = QTextEdit()
        self._guidance_box.setReadOnly(True)
        self._guidance_box.setMinimumHeight(200)
        self._detail_tabs.addTab(self._guidance_box, "Remediation Guide")

        self._learning_box = QTextEdit()
        self._learning_box.setReadOnly(True)
        self._learning_box.setMinimumHeight(200)
        self._detail_tabs.addTab(self._learning_box, "Learning Mode")
        rlay.addWidget(self._detail_tabs, 1)

        ctrl_row = QHBoxLayout()
        self._status_combo = QComboBox()
        self._status_combo.addItems(list(REMEDIATION_STATUSES))
        self._save_btn = Button("Save Status", variant="primary")
        self._save_btn.clicked.connect(self._on_save_status)
        ctrl_row.addWidget(QLabel("New Status:"))
        ctrl_row.addWidget(self._status_combo, 1)
        ctrl_row.addWidget(self._save_btn)
        rlay.addLayout(ctrl_row)

        self._notes_input = QTextEdit()
        self._notes_input.setPlaceholderText("Add remediation notes, PR/commit reference, or justification...")
        self._notes_input.setMaximumHeight(85)
        rlay.addWidget(self._notes_input)

        self._splitter.addWidget(right)
        self._splitter.setSizes([580, 440])
        self._splitter.hide()
        root.addWidget(self._splitter, 1)

    def set_findings(self, findings: List[Dict[str, Any]], *, project_identity: str = "") -> None:
        new_identity = project_identity or ""
        if new_identity != self._project_identity:
            self._detail_tabs.setCurrentIndex(0)
        self._findings = list(findings or [])
        self._project_identity = new_identity
        self.refresh()

    def select_finding(self, finding: Dict[str, Any]) -> bool:
        """Select a finding in the table by ID if present."""
        fid = str(finding.get("id") or finding.get("finding_id") or "").strip()
        if not fid:
            return False
        for row in range(self._table.rowCount()):
            cell = self._table.item(row, 0)
            if cell is None:
                continue
            data = cell.data(Qt.UserRole)
            if isinstance(data, dict) and data.get("finding_id") == fid:
                self._table.selectRow(row)
                return True
        return False

    def refresh(self) -> None:
        has_items = bool(self._findings) or bool(list_remediation_records())
        self._empty.setVisible(not has_items)
        self._splitter.setVisible(has_items)
        self._populate_table()

    def _populate_table(self) -> None:
        q = self._search.text().strip().lower()
        st_f = self._status_filter.currentText()
        sv_f = self._sev_filter.currentText()

        rows: List[Dict[str, Any]] = []
        seen_ids = set()
        for f in self._findings:
            fid = str(f.get("finding_id") or f.get("id") or f.get("rule_id") or "")
            if not fid:
                continue
            seen_ids.add(fid)
            rec = get_remediation_record(fid) or {}
            prio = score_finding(f)
            file_val = str(f.get("affected_file") or f.get("file_path") or f.get("file") or "")
            rows.append(
                {
                    "finding": f,
                    "finding_id": fid,
                    "status": rec.get("status", "Open"),
                    "priority": prio["priority_category"],
                    "severity": str(f.get("severity") or "Informational"),
                    "rule_id": str(f.get("rule_id") or ""),
                    "title": str(f.get("title") or ""),
                    "file": file_val,
                    "verification": rec.get("verification_state", "Unverified"),
                    "record": rec,
                }
            )
        for rec in list_remediation_records():
            fid = str(rec.get("finding_id") or "")
            if fid and fid not in seen_ids:
                file_val = str(rec.get("affected_file") or rec.get("file_path") or "")
                rows.append(
                    {
                        "finding": {
                            "finding_id": fid,
                            "id": fid,
                            "rule_id": rec.get("rule_id", ""),
                            "title": rec.get("title", fid),
                            "severity": rec.get("severity", "Medium"),
                            "affected_file": file_val,
                            "line_number": rec.get("line_number"),
                            "code_snippet": rec.get("code_snippet", ""),
                            "evidence": rec.get("evidence", ""),
                        },
                        "finding_id": fid,
                        "status": rec.get("status", "Open"),
                        "priority": rec.get("severity", "Medium"),
                        "severity": rec.get("severity", "Medium"),
                        "rule_id": rec.get("rule_id", ""),
                        "title": rec.get("title", fid),
                        "file": file_val,
                        "verification": rec.get("verification_state", "Unverified"),
                        "record": rec,
                    }
                )

        # Update KPI tiles on unfiltered set
        self._tile_total.set_value(str(len(rows)))
        self._tile_open.set_value(str(sum(1 for r in rows if r["status"] in ("Open", "Reopened"))))
        self._tile_inprog.set_value(str(sum(1 for r in rows if r["status"] == "In Progress")))
        self._tile_fixed.set_value(str(sum(1 for r in rows if r["status"] == "Fixed")))

        self._table.setRowCount(0)
        shown = 0
        for item in rows:
            if st_f != "All Statuses" and item["status"] != st_f:
                continue
            if sv_f != "All Severities" and item["severity"] != sv_f:
                continue
            if q:
                hay = f"{item['title']} {item['rule_id']} {item['file']} {item['finding_id']}".lower()
                if q not in hay:
                    continue
            self._table.insertRow(shown)
            vals = [
                item["status"],
                item["priority"],
                item["severity"],
                item["rule_id"],
                item["title"],
                item["file"],
                item["verification"],
            ]
            for cidx, val in enumerate(vals):
                cell = QTableWidgetItem(str(val))
                if cidx == 0:
                    cell.setForeground(QColor(_STATUS_COLORS.get(item["status"], theme.GRAY_4)))
                cell.setData(Qt.UserRole, item)
                self._table.setItem(shown, cidx, cell)
            shown += 1

        if shown > 0:
            self._table.selectRow(0)
        else:
            self._guidance_box.clear()
            self._learning_box.clear()
            self._selected_finding = None

    def _on_selection_changed(self) -> None:
        items = self._table.selectedItems()
        if not items:
            return
        data = items[0].data(Qt.UserRole)
        if not isinstance(data, dict):
            return
        self._selected_finding = data["finding"]
        rec = data.get("record") or {}
        guidance = build_remediation_guidance(self._selected_finding)
        learn = build_learning_module(self._selected_finding)
        ctx_id = classify_finding_context(self._selected_finding)
        ctx_info = get_context_info(ctx_id)
        self._context_banner.setText(f"{ctx_info['label']} — {ctx_info['does_not_prove']}")

        idx = self._status_combo.findText(data["status"])
        if idx >= 0:
            self._status_combo.setCurrentIndex(idx)
        self._notes_input.setPlainText(str(rec.get("notes") or ""))

        history_lines = []
        for h in (rec.get("history") or [])[-5:]:
            ts = h.get("ts") or h.get("timestamp") or ""
            who = h.get("user") or h.get("source") or "local"
            history_lines.append(f"  • [{ts}] {h.get('from_status', '')} -> {h.get('to_status', '')} ({who})")

        title = str(data.get("title") or self._selected_finding.get("title") or "Finding")
        rule_id = str(data.get("rule_id") or self._selected_finding.get("rule_id") or "")
        file_path = str(guidance.get("file_path") or data.get("file") or "—")
        line_num = guidance.get("line")
        line_str = str(line_num) if line_num not in (None, "", 0) else "—"
        standards = ", ".join(guidance.get("security_standards") or []) or "—"
        steps = guidance.get("steps") or []
        val_steps = guidance.get("how_to_validate") or []

        lines = [
            f"Finding: {title} ({rule_id})" if rule_id else f"Finding: {title}",
            f"Location: {file_path}:{line_str}",
            f"Context: {ctx_info['label']} | Verification State: {data.get('verification', 'Unverified')}",
            f"Standards: {standards}",
            "",
            "Problem Summary:",
            f"  {redact_secrets(guidance.get('problem_explanation') or '—')}",
            "",
            "Root Cause:",
            f"  {guidance.get('root_cause') or '—'}",
            "",
            "Why Current Implementation Is Unsafe:",
            f"  {guidance.get('why_unsafe') or '—'}",
            "",
            "Recommended Remediation:",
            f"  {redact_secrets(guidance.get('recommended_remediation') or '—')}",
            "",
            "Step-by-Step Instructions:",
            *[f"  {i + 1}. {s}" for i, s in enumerate(steps)],
            "",
            "Where to Apply the Fix:",
            f"  {guidance.get('where_to_apply') or '—'}",
            "",
            "Safe Code-Level Example:",
            str(guidance.get("safe_code_example") or ""),
            "",
            "How to Validate the Fix:",
            *[f"  • {v}" for v in val_steps],
            "",
            "Secure Coding Notes:",
            f"  {guidance.get('secure_coding_notes') or '—'}",
        ]
        if history_lines:
            lines.extend(["", "Recent History:", *history_lines])
        self._guidance_box.setPlainText("\n".join(lines))

        learn_lines = [
            f"Learning Topic: {title}",
            f"Standards: {standards}",
            "",
            "1. What Is This Security Issue?",
            f"  Simple: {(learn.get('what_is_it') or {}).get('simple', '')}",
            f"  Technical: {(learn.get('what_is_it') or {}).get('technical', '')}",
            "",
            "2. Why Does It Happen?",
            f"  Simple: {(learn.get('why_does_it_happen') or {}).get('simple', '')}",
            f"  Technical: {(learn.get('why_does_it_happen') or {}).get('technical', '')}",
            "",
            "3. How Could It Affect the Project?",
            f"  Simple: {(learn.get('project_impact') or {}).get('simple', '')}",
            f"  Technical: {(learn.get('project_impact') or {}).get('technical', '')}",
            "",
            "4. How Can a Developer Prevent It?",
            f"  Simple: {(learn.get('how_to_prevent') or {}).get('simple', '')}",
            f"  Technical: {(learn.get('how_to_prevent') or {}).get('technical', '')}",
            "",
            "5. What Should You Learn From It?",
            f"  {learn.get('key_takeaway', '')}",
        ]
        self._learning_box.setPlainText("\n".join(learn_lines))

    def _on_save_status(self) -> None:
        if not self._selected_finding:
            self._notice.show_notice("Select a finding first.", level="warn")
            return
        new_status = self._status_combo.currentText()
        notes = self._notes_input.toPlainText().strip()
        try:
            upsert_remediation_status(
                self._selected_finding,
                new_status,
                notes=notes,
                project_identity=self._project_identity,
            )
            self._notice.show_notice(
                f"Updated remediation status to '{new_status}'. Re-scan the project to independently verify any fix.",
                level="success",
            )
            self._populate_table()
        except Exception as exc:
            self._notice.show_notice(f"Failed to update remediation status: {exc}", level="error")
