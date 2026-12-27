"""Project Management Reports Center view reusing APK Hunter reporting engine."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QVBoxLayout,
    QWidget,
)

from app.core import theme
from app.core.reporting import SEVERITIES, ReportConfig
from app.gui.components import BentoPanel, Button, EmptyState, MetricTile, NoticeLabel


_FORMAT_OPTIONS = [
    ("HTML Report (.html) — Offline Self-Contained", "html"),
    ("JSON Export (.json) — Structured Schema", "json"),
    ("SARIF 2.1.0 (.sarif) — CI / Static Analysis Standard", "sarif"),
    ("PDF Report (.pdf) — Executive & Technical Document", "pdf"),
    ("CSV Spreadsheet (.csv) — Formula-Safe Table", "csv"),
]


class ReportsView(QWidget):
    """Centralized report configuration and export page under Project Management."""

    export_requested = Signal(dict, object)  # (scan_result_dict, ReportConfig)

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self._active_apk: Optional[Dict[str, Any]] = None
        self._active_sb: Optional[Dict[str, Any]] = None
        self._history: List[Dict[str, Any]] = []
        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(theme.SP_4, theme.SP_4, theme.SP_4, theme.SP_4)
        root.setSpacing(theme.SP_3)

        title = QLabel("Reports Center")
        title.setObjectName("PageTitle")
        sub = QLabel(
            "Generate offline security reports (HTML, JSON, SARIF 2.1.0, PDF, CSV) with beginner-friendly "
            "explanations, redacted evidence, remediation guidance, verification status, and analysis limitations."
        )
        sub.setWordWrap(True)
        sub.setObjectName("Muted")
        root.addWidget(title)
        root.addWidget(sub)

        kpi = QHBoxLayout()
        kpi.setSpacing(theme.SP_2)
        self._tile_sources = MetricTile("Available Scan Reports", "0", divider=False)
        self._tile_findings = MetricTile("Selected Scan Findings", "0")
        self._tile_mode = MetricTile("Selected Scan Mode", "—")
        for t in (self._tile_sources, self._tile_findings, self._tile_mode):
            kpi.addWidget(t)
        root.addLayout(kpi)

        self._notice = NoticeLabel()
        root.addWidget(self._notice)

        self._empty = EmptyState(
            "No Scans Available to Export",
            "Run an APK or Source/Backend scan (or load one from Analysis History) to generate security reports.",
            artwork=True,
        )
        root.addWidget(self._empty)

        self._config_panel = BentoPanel("Report Target & Export Configuration")
        lay = self._config_panel.body

        form = QFormLayout()
        self._source_combo = QComboBox()
        self._source_combo.currentIndexChanged.connect(self._on_source_changed)
        self._format_combo = QComboBox()
        for label, fmt in _FORMAT_OPTIONS:
            self._format_combo.addItem(label, fmt)
        form.addRow("Scan Source:", self._source_combo)
        form.addRow("Output Format:", self._format_combo)
        lay.addLayout(form)

        sev_box = QGroupBox("Include Severity Levels")
        sev_lay = QHBoxLayout(sev_box)
        self._sev_checks: Dict[str, QCheckBox] = {}
        for sev in SEVERITIES:
            chk = QCheckBox(sev)
            chk.setChecked(True)
            self._sev_checks[sev] = chk
            sev_lay.addWidget(chk)
        lay.addWidget(sev_box)

        sec_box = QGroupBox("Report Sections & Options")
        sec_lay = QVBoxLayout(sec_box)
        self._chk_summary = QCheckBox("Include Executive Summary & Verification Overview")
        self._chk_summary.setChecked(True)
        self._chk_beginner = QCheckBox("Include Beginner-Friendly Explanations & Why It Matters")
        self._chk_beginner.setChecked(True)
        self._chk_details = QCheckBox("Include Technical Details, Redacted Evidence & Limitations")
        self._chk_details.setChecked(True)
        self._chk_remediation = QCheckBox("Include Remediation Guidance & Validation Steps")
        self._chk_remediation.setChecked(True)
        self._chk_metadata = QCheckBox("Include Scan & Target Metadata")
        self._chk_metadata.setChecked(True)
        self._chk_fp = QCheckBox("Include findings marked as False Positive")
        self._chk_fp.setChecked(False)
        for w in (
            self._chk_summary,
            self._chk_beginner,
            self._chk_details,
            self._chk_remediation,
            self._chk_metadata,
            self._chk_fp,
        ):
            sec_lay.addWidget(w)
        lay.addWidget(sec_box)

        btns = QHBoxLayout()
        btns.addStretch(1)
        self._btn_export = Button("Export Report...", "primary", "report")
        self._btn_export.clicked.connect(self._on_export_clicked)
        btns.addWidget(self._btn_export)
        lay.addLayout(btns)

        root.addWidget(self._config_panel)
        root.addStretch(1)
        self._rebuild_sources()

    def set_sources(
        self,
        *,
        active_apk: Optional[Dict[str, Any]] = None,
        active_sb: Optional[Dict[str, Any]] = None,
        history: Optional[List[Dict[str, Any]]] = None,
    ) -> None:
        self._active_apk = active_apk if isinstance(active_apk, dict) and not active_apk.get("canceled") and active_apk.get("success") is not False else None
        self._active_sb = active_sb if isinstance(active_sb, dict) and not active_sb.get("canceled") and active_sb.get("success") is not False else None
        self._history = list(history or [])
        self._rebuild_sources()

    def _rebuild_sources(self) -> None:
        self._source_combo.blockSignals(True)
        self._source_combo.clear()

        if self._active_apk:
            meta = self._active_apk.get("metadata") or {}
            name = meta.get("package_name") or meta.get("file_name") or "Active APK Scan"
            self._source_combo.addItem(f"[Active APK] {name}", self._active_apk)

        if self._active_sb:
            meta = self._active_sb.get("metadata") or {}
            name = meta.get("file_name") or "Active Source/Backend Scan"
            self._source_combo.addItem(f"[Active Source/Backend] {name}", self._active_sb)

        for rec in self._history:
            snap = rec.get("result_snapshot")
            if isinstance(snap, dict):
                label = f"[History] {rec.get('file_name', 'Scan')} — {rec.get('display_time', '')} ({rec.get('scan_mode', '')})"
                res = dict(snap)
                res.setdefault("_history_scan_id", rec.get("scan_id"))
                self._source_combo.addItem(label, res)

        self._source_combo.blockSignals(False)
        count = self._source_combo.count()
        self._tile_sources.set_value(str(count))
        has_sources = count > 0
        self._empty.setVisible(not has_sources)
        self._config_panel.setVisible(has_sources)
        self._on_source_changed()

    def _on_source_changed(self) -> None:
        res = self._source_combo.currentData()
        if not isinstance(res, dict):
            self._tile_findings.set_value("0")
            self._tile_mode.set_value("—")
            return
        findings = res.get("findings") or []
        self._tile_findings.set_value(str(len(findings)))
        self._tile_mode.set_value(str(res.get("scan_mode") or "Standard Scan"))

    def build_config(self) -> ReportConfig:
        selected_sevs = {sev for sev, chk in self._sev_checks.items() if chk.isChecked()}
        return ReportConfig(
            format=str(self._format_combo.currentData() or "html"),
            severities=selected_sevs,
            include_false_positives=self._chk_fp.isChecked(),
            include_executive_summary=self._chk_summary.isChecked(),
            include_beginner_explanations=self._chk_beginner.isChecked(),
            include_technical_details=self._chk_details.isChecked(),
            include_remediation=self._chk_remediation.isChecked(),
            include_metadata=self._chk_metadata.isChecked(),
        )

    def _on_export_clicked(self) -> None:
        res = self._source_combo.currentData()
        if not isinstance(res, dict):
            self._notice.show_notice("Select a scan source first.", "warn")
            return
        cfg = self.build_config()
        if not cfg.severities:
            self._notice.show_notice("Select at least one severity level.", "warn")
            return
        self._notice.clear_notice()
        self.export_requested.emit(res, cfg)
