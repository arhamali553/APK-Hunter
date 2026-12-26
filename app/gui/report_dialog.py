"""Report configuration dialog for APK Hunter (Phase 6)."""

from __future__ import annotations

from typing import Dict

from PySide6.QtWidgets import (
    QCheckBox, QComboBox, QDialog, QFormLayout, QGroupBox, QHBoxLayout,
    QLabel, QVBoxLayout, QWidget,
)

from app.core import theme
from app.core.reporting import SEVERITIES, ReportConfig
from app.gui.components import (
    Button, CyberComboBox
)


_FORMAT_OPTIONS = [
    ("HTML Report (.html)", "html"),
    ("JSON Export (.json)", "json"),
    ("SARIF 2.1.0 (.sarif)", "sarif"),
    ("PDF Report (.pdf)", "pdf"),
    ("CSV Spreadsheet (.csv)", "csv"),
]


class ReportConfigDialog(QDialog):
    """Modal dialog to customize report format, severities, and sections."""

    def __init__(
        self,
        default_format: str = "html",
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle("Export Security Report")
        self.setModal(True)
        self.setMinimumWidth(440)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(theme.SP_4, theme.SP_4, theme.SP_4, theme.SP_4)
        layout.setSpacing(theme.SP_3)

        hdr = QLabel("Configure Report Export")
        hdr.setObjectName("PanelTitle")
        layout.addWidget(hdr)

        form = QFormLayout()
        self._format_combo = CyberComboBox()
        for label, fmt in _FORMAT_OPTIONS:
            self._format_combo.addItem(label, fmt)
        idx = next(
            (i for i, (_, fmt) in enumerate(_FORMAT_OPTIONS) if fmt == default_format.lower()),
            0,
        )
        self._format_combo.setCurrentIndex(idx)
        form.addRow("Format", self._format_combo)
        layout.addLayout(form)

        # Severity filters
        sev_box = QGroupBox("Include Severity Levels")
        sev_layout = QHBoxLayout(sev_box)
        self._sev_checks: Dict[str, QCheckBox] = {}
        for sev in SEVERITIES:
            chk = QCheckBox(sev)
            chk.setChecked(True)
            self._sev_checks[sev] = chk
            sev_layout.addWidget(chk)
        layout.addWidget(sev_box)

        # Content sections & FP toggle
        sec_box = QGroupBox("Report Sections & Options")
        sec_layout = QVBoxLayout(sec_box)
        self._chk_fp = QCheckBox("Include findings marked as False Positive")
        self._chk_fp.setChecked(False)
        self._chk_summary = QCheckBox("Include Executive Summary")
        self._chk_summary.setChecked(True)
        self._chk_beginner = QCheckBox("Include Beginner-Friendly Explanations")
        self._chk_beginner.setChecked(True)
        self._chk_details = QCheckBox("Include Technical Details & Evidence")
        self._chk_details.setChecked(True)
        self._chk_remediation = QCheckBox("Include Remediation Guidance")
        self._chk_remediation.setChecked(True)
        self._chk_metadata = QCheckBox("Include Scan & Target Metadata")
        self._chk_metadata.setChecked(True)
        for w in (
            self._chk_fp,
            self._chk_summary,
            self._chk_beginner,
            self._chk_details,
            self._chk_remediation,
            self._chk_metadata,
        ):
            sec_layout.addWidget(w)
        layout.addWidget(sec_box)

        # Actions
        btns = QHBoxLayout()
        btns.addStretch(1)
        self._btn_cancel = Button("Cancel", "ghost")
        self._btn_cancel.clicked.connect(self.reject)
        self._btn_export = Button("Export Report", "primary")
        self._btn_export.clicked.connect(self.accept)
        btns.addWidget(self._btn_cancel)
        btns.addWidget(self._btn_export)
        layout.addLayout(btns)

    def build_config(self) -> ReportConfig:
        """Build a ReportConfig from current dialog selections."""
        selected_sevs = {
            sev for sev, chk in self._sev_checks.items() if chk.isChecked()
        }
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

