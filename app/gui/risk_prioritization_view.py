"""Intelligent Risk Prioritization GUI page for APK Hunter."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from PySide6.QtCore import Qt, Signal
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

from app.core.risk_prioritization import (
    PRIORITY_CATEGORIES,
    prioritize_findings,
    summarize_priorities,
)
from app.core.theme import ACCENT, AMBER, GRAY_2, GRAY_4, GRAY_5, GRAY_6, GREEN, ORANGE, RED, SP_2, SP_3, SP_4
from app.gui.components import BentoPanel, Button, DataTable, EmptyState, MetricTile

_CAT_COLORS = {
    "Critical": RED,
    "High": ORANGE,
    "Medium": AMBER,
    "Low": ACCENT,
    "Informational": GRAY_4,
}


class RiskPrioritizationView(QWidget):
    """Displays deterministic risk prioritization scores, breakdown, and policy weighting."""

    finding_selected = Signal(dict)

    def __init__(self, parent: Optional[QWidget] = None):
        super().__init__(parent)
        self._findings: List[Dict[str, Any]] = []
        self._assessments: List[Any] = []
        self._active_policy: Optional[Dict[str, Any]] = None
        self._component_criticality: str = ""
        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(SP_4, SP_4, SP_4, SP_4)
        root.setSpacing(SP_3)

        header = QHBoxLayout()
        title_box = QVBoxLayout()
        title_lbl = QLabel("Intelligent Risk Prioritization")
        title_lbl.setObjectName("PageTitle")
        sub_lbl = QLabel(
            "Deterministic priority scoring combining severity, confidence, proof level, "
            "evidence strength, exploitability indicators, and policy context. "
            "Scores never mutate original findings or convert Potential to Confirmed."
        )
        sub_lbl.setWordWrap(True)
        sub_lbl.setObjectName("Muted")
        title_box.addWidget(title_lbl)
        title_box.addWidget(sub_lbl)
        header.addLayout(title_box, 1)

        self._refresh_btn = Button("Recalculate", variant="secondary")
        self._refresh_btn.clicked.connect(self.recalculate)
        header.addWidget(self._refresh_btn)
        root.addLayout(header)

        # Summary KPI row
        kpi_row = QHBoxLayout()
        kpi_row.setSpacing(SP_2)
        self._tile_total = MetricTile("Assessed", "0")
        self._tile_crit = MetricTile("Critical Priority", "0")
        self._tile_high = MetricTile("High Priority", "0")
        self._tile_med = MetricTile("Medium Priority", "0")
        self._tile_low = MetricTile("Low / Info", "0", divider=False)
        for t in (self._tile_total, self._tile_crit, self._tile_high, self._tile_med, self._tile_low):
            kpi_row.addWidget(t)
        root.addLayout(kpi_row)

        # Filters
        filter_row = QHBoxLayout()
        filter_row.setSpacing(SP_2)
        self._search_input = QLineEdit()
        self._search_input.setPlaceholderText("Filter by title, rule ID, or file...")
        self._search_input.textChanged.connect(self._apply_filters)
        self._cat_filter = QComboBox()
        self._cat_filter.addItems(["All Priorities", *PRIORITY_CATEGORIES])
        self._cat_filter.currentTextChanged.connect(self._apply_filters)
        filter_row.addWidget(self._search_input, 1)
        filter_row.addWidget(self._cat_filter)
        root.addLayout(filter_row)

        self._empty = EmptyState(
            "No Prioritized Findings Yet",
            "Run an APK or Source/Backend scan to compute deterministic risk prioritization scores.",
            artwork=True,
        )
        root.addWidget(self._empty, 1)

        self._splitter = QSplitter(Qt.Horizontal)
        self._table = DataTable(["Score", "Priority", "Severity", "Confidence", "Proof", "Title", "File"])
        self._table.itemSelectionChanged.connect(self._on_row_selected)
        self._table.cellDoubleClicked.connect(self._on_row_activated)
        self._splitter.addWidget(self._table)

        detail_panel = BentoPanel("Scoring Breakdown & Rationale")
        self._detail_text = QTextEdit()
        self._detail_text.setReadOnly(True)
        self._detail_text.setStyleSheet(f"background: transparent; color: {GRAY_6}; border: none;")
        detail_panel.body.addWidget(self._detail_text)
        self._splitter.addWidget(detail_panel)
        self._splitter.setSizes([640, 360])
        self._splitter.hide()
        root.addWidget(self._splitter, 1)

    def set_data(
        self,
        findings: List[Dict[str, Any]],
        *,
        policy: Optional[Dict[str, Any]] = None,
        component_criticality: str = "",
    ) -> None:
        self._findings = list(findings or [])
        self._active_policy = policy
        self._component_criticality = component_criticality or ""
        self.recalculate()

    def recalculate(self) -> None:
        self._assessments = prioritize_findings(
            self._findings,
            policy=self._active_policy,
            component_criticality=self._component_criticality,
        )
        summary = summarize_priorities(self._assessments)
        counts = summary.get("counts", {})
        self._tile_total.set_value(str(summary.get("total", 0)))
        self._tile_crit.set_value(str(counts.get("Critical", 0)))
        self._tile_high.set_value(str(counts.get("High", 0)))
        self._tile_med.set_value(str(counts.get("Medium", 0)))
        low_info = counts.get("Low", 0) + counts.get("Informational", 0)
        self._tile_low.set_value(str(low_info))

        has_data = bool(self._assessments)
        self._empty.setVisible(not has_data)
        self._splitter.setVisible(has_data)
        self._apply_filters()

    def _apply_filters(self) -> None:
        q = self._search_input.text().strip().lower()
        cat = self._cat_filter.currentText()
        filtered = []
        for a in self._assessments:
            if cat != "All Priorities" and a["priority_category"] != cat:
                continue
            if q:
                hay = f"{a.get('title', '')} {a.get('rule_id', '')} {a.get('file_path', '')}".lower()
                if q not in hay:
                    continue
            filtered.append(a)

        self._table.setRowCount(0)
        for row_idx, a in enumerate(filtered):
            self._table.insertRow(row_idx)
            vals = [
                f"{a.get('priority_score', 0.0):.1f}",
                a.get("priority_category", "Informational"),
                a.get("original_severity", "Informational"),
                a.get("confidence", "Medium"),
                a.get("proof_level", "Potential"),
                a.get("title", ""),
                a.get("file_path", ""),
            ]
            for col_idx, val in enumerate(vals):
                item = QTableWidgetItem(str(val))
                if col_idx == 1:
                    item.setForeground(QColor(_CAT_COLORS.get(a["priority_category"], GRAY_4)))
                item.setData(Qt.UserRole, a)
                self._table.setItem(row_idx, col_idx, item)
        if filtered:
            self._table.selectRow(0)
        else:
            self._detail_text.clear()

    def _on_row_selected(self) -> None:
        items = self._table.selectedItems()
        if not items:
            return
        a = items[0].data(Qt.UserRole)
        if not isinstance(a, dict):
            return
        lines = [
            f"Finding ID: {a.get('finding_id', '')}",
            f"Rule ID: {a.get('rule_id', '')}",
            f"Priority Score: {a.get('priority_score', 0.0):.2f} / 100.0 ({a.get('priority_category', '')})",
            f"Original Severity: {a.get('original_severity', '')}",
            f"Confidence: {a.get('confidence', '')} | Proof Level: {a.get('proof_level', '')}",
            f"Affected File: {a.get('file_path') or '—'}",
            "",
            f"Rationale: {a.get('explanation', '')}",
            "",
            "Component Breakdown:",
            *[f"  • {k}: {v}" for k, v in (a.get("breakdown") or {}).items()],
        ]
        self._detail_text.setPlainText("\n".join(lines))

    def _on_row_activated(self, row: int, _col: int) -> None:
        cell = self._table.item(row, 0)
        if cell is None:
            return
        assessment = cell.data(Qt.UserRole)
        if not isinstance(assessment, dict):
            return
        fid = str(assessment.get("finding_id") or assessment.get("id") or "").strip()
        match = next(
            (
                f for f in self._findings
                if str(f.get("id") or f.get("finding_id") or "").strip() == fid
            ),
            None,
        )
        self.finding_selected.emit(match or assessment)
