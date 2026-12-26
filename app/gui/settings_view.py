"""Settings and Preferences view for APK Hunter (Phase 5)."""

from __future__ import annotations

import os
from typing import Any, Dict

from PySide6.QtCore import QSettings, Qt, Signal
from PySide6.QtWidgets import (
    QCheckBox, QComboBox, QFileDialog, QFrame, QGridLayout, QHBoxLayout, QLabel,
    QLineEdit, QScrollArea, QSpinBox, QVBoxLayout, QWidget,
)

from app.core import theme
from app.core.policy import get_active_policy, list_policies
from app.core.resource_manager import load_resource_budget, save_resource_budget
from app.core.scan_history import DEFAULT_MAX_HISTORY
from app.gui.components import (
    BentoPanel, Button,
    CyberComboBox, CyberSpinBox, CyberLineEdit
)


class SettingsView(QWidget):
    """Practical preferences panel backed by QSettings."""

    settings_applied = Signal(dict)

    def __init__(self, parent: QWidget | None = None) -> None:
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

        panel = BentoPanel("Workspace & Export Preferences")
        grid = QGridLayout()
        grid.setHorizontalSpacing(theme.SP_4)
        grid.setVerticalSpacing(theme.SP_3)

        # Default export directory
        self._export_dir_edit = CyberLineEdit("Uses last-used directory when empty")
        self._btn_browse_export = Button("Browse", "default")
        self._btn_browse_export.clicked.connect(self._browse_export_dir)
        self._btn_clear_export = Button("Clear", "ghost")
        self._btn_clear_export.clicked.connect(lambda: self._export_dir_edit.setText(""))
        exp_row = QHBoxLayout()
        exp_row.setSpacing(theme.SP_2)
        exp_row.addWidget(self._export_dir_edit, 1)
        exp_row.addWidget(self._btn_browse_export)
        exp_row.addWidget(self._btn_clear_export)
        grid.addWidget(QLabel("Default Export Directory"), 0, 0)
        grid.addLayout(exp_row, 0, 1)

        # Last-used directory behavior
        self._chk_remember_dir = QCheckBox("Remember last-used directory when browsing files")
        self._chk_remember_dir.setChecked(True)
        grid.addWidget(QLabel("Directory Behavior"), 1, 0)
        grid.addWidget(self._chk_remember_dir, 1, 1)

        # Scan log visibility
        self._chk_scan_log_visible = QCheckBox("Expand scan log panel by default")
        self._chk_scan_log_visible.setChecked(False)
        grid.addWidget(QLabel("Scan Logs"), 2, 0)
        grid.addWidget(self._chk_scan_log_visible, 2, 1)

        # Confirmation preferences
        self._chk_confirm_delete = QCheckBox("Ask for confirmation before deleting or clearing scan history")
        self._chk_confirm_delete.setChecked(True)
        grid.addWidget(QLabel("Confirmations"), 3, 0)
        grid.addWidget(self._chk_confirm_delete, 3, 1)

        # Scan history retention
        self._spin_retention = CyberSpinBox()
        self._spin_retention.setRange(5, 500)
        self._spin_retention.setValue(DEFAULT_MAX_HISTORY)
        self._spin_retention.setSuffix(" scans")
        grid.addWidget(QLabel("Scan History Retention"), 4, 0)
        grid.addWidget(self._spin_retention, 4, 1)

        # Theme (built-in Cyber Command theme)
        lbl_theme = QLabel("Cyber Intelligence Command Center (built-in)")
        lbl_theme.setObjectName("Muted")
        grid.addWidget(QLabel("Appearance"), 5, 0)
        grid.addWidget(lbl_theme, 5, 1)

        # Reduced motion accessibility toggle
        self._chk_reduced_motion = QCheckBox("Reduce UI & radar animations (accessibility / low-power mode)")
        self._chk_reduced_motion.setChecked(theme.is_reduced_motion())
        grid.addWidget(QLabel("Animations"), 6, 0)
        grid.addWidget(self._chk_reduced_motion, 6, 1)

        grid.setColumnStretch(1, 1)
        panel.body.addLayout(grid)

        actions = QHBoxLayout()
        actions.setSpacing(theme.SP_2)
        self._btn_save = Button("Save Preferences", "primary")
        self._btn_save.clicked.connect(self._on_save_clicked)
        self._btn_defaults = Button("Reset Defaults", "ghost")
        self._btn_defaults.clicked.connect(self._reset_defaults)
        actions.addWidget(self._btn_save)
        actions.addWidget(self._btn_defaults)
        actions.addStretch(1)
        panel.body.addLayout(actions)

        root.addWidget(panel)

        # --- Governance & Audit Preferences ---
        gov_panel = BentoPanel("Governance & Audit Preferences")
        gov_grid = QGridLayout()
        gov_grid.setHorizontalSpacing(theme.SP_4)
        gov_grid.setVerticalSpacing(theme.SP_3)

        self._policy_combo = CyberComboBox()
        gov_grid.addWidget(QLabel("Active Security Policy"), 0, 0)
        gov_grid.addWidget(self._policy_combo, 0, 1)

        self._chk_audit_logging = QCheckBox("Record tamper-evident audit trail events")
        self._chk_audit_logging.setChecked(True)
        gov_grid.addWidget(QLabel("Audit Trail"), 1, 0)
        gov_grid.addWidget(self._chk_audit_logging, 1, 1)

        self._chk_auto_policy_eval = QCheckBox("Automatically evaluate active policy after scans")
        self._chk_auto_policy_eval.setChecked(True)
        gov_grid.addWidget(QLabel("Policy Evaluation"), 2, 0)
        gov_grid.addWidget(self._chk_auto_policy_eval, 2, 1)

        gov_grid.setColumnStretch(1, 1)
        gov_panel.body.addLayout(gov_grid)
        root.addWidget(gov_panel)
        self.refresh_policies()

        # --- Extreme-Scale & Resource Budget Preferences ---
        res_panel = BentoPanel("Adaptive Resource & Large-Scale Preferences")
        res_grid = QGridLayout()
        res_grid.setHorizontalSpacing(theme.SP_4)
        res_grid.setVerticalSpacing(theme.SP_3)

        self._chk_allow_large_uploads = QCheckBox(
            "Enable Adaptive Large-Scale Uploads (allow APKs/ZIPs up to 2 GB within safe RAM/disk limits)"
        )
        self._chk_allow_large_uploads.setChecked(True)
        res_grid.addWidget(QLabel("Large Files"), 0, 0)
        res_grid.addWidget(self._chk_allow_large_uploads, 0, 1)

        self._spin_mem_limit = CyberSpinBox()
        self._spin_mem_limit.setRange(256, 16384)
        self._spin_mem_limit.setValue(1024)
        self._spin_mem_limit.setSuffix(" MB")
        res_grid.addWidget(QLabel("Memory Budget"), 1, 0)
        res_grid.addWidget(self._spin_mem_limit, 1, 1)

        self._spin_workers = CyberSpinBox()
        self._spin_workers.setRange(0, 16)
        self._spin_workers.setValue(0)
        self._spin_workers.setSpecialValueText("Auto (Adaptive CPU/RAM)")
        res_grid.addWidget(QLabel("Scan Concurrency"), 2, 0)
        res_grid.addWidget(self._spin_workers, 2, 1)

        res_grid.setColumnStretch(1, 1)
        res_panel.body.addLayout(res_grid)
        root.addWidget(res_panel)

        root.addStretch(1)

    def refresh_policies(self) -> None:
        """Reload available policies into the settings selector."""
        self._policy_combo.blockSignals(True)
        self._policy_combo.clear()
        self._policy_combo.addItem("None (Disabled)", "")
        active = get_active_policy()
        active_id = active.id if active else ""
        selected_idx = 0
        for idx, pol in enumerate(list_policies(), 1):
            self._policy_combo.addItem(pol.name, pol.id)
            if pol.id == active_id:
                selected_idx = idx
        self._policy_combo.setCurrentIndex(selected_idx)
        self._policy_combo.blockSignals(False)

    def _browse_export_dir(self) -> None:
        current = self._export_dir_edit.text().strip()
        start = current if current and os.path.isdir(current) else ""
        chosen = QFileDialog.getExistingDirectory(self, "Select Default Export Directory", start)
        if chosen:
            self._export_dir_edit.setText(chosen)

    def load_from_settings(self, s: QSettings) -> None:
        export_dir = s.value("default_export_dir", "", type=str)
        self._export_dir_edit.setText(export_dir if isinstance(export_dir, str) else "")
        self._chk_remember_dir.setChecked(s.value("remember_last_dir", True, type=bool))
        self._chk_scan_log_visible.setChecked(s.value("scan_log_expanded", False, type=bool))
        self._chk_confirm_delete.setChecked(s.value("confirm_history_delete", True, type=bool))
        retention = s.value("history_retention", DEFAULT_MAX_HISTORY, type=int)
        self._spin_retention.setValue(max(5, min(500, int(retention or DEFAULT_MAX_HISTORY))))
        self._chk_audit_logging.setChecked(s.value("audit_logging_enabled", True, type=bool))
        self._chk_auto_policy_eval.setChecked(s.value("auto_policy_eval", True, type=bool))
        reduced = s.value("reduced_motion", False, type=bool)
        self._chk_reduced_motion.setChecked(bool(reduced))
        theme.set_reduced_motion(bool(reduced))
        budget = load_resource_budget()
        self._chk_allow_large_uploads.setChecked(bool(budget.allow_large_uploads))
        self._spin_mem_limit.setValue(max(256, min(16384, int(budget.memory_limit_mb or 1024))))
        self._spin_workers.setValue(max(0, min(16, int(budget.max_workers or 0))))
        self.refresh_policies()

    def save_to_settings(self, s: QSettings) -> Dict[str, Any]:
        values = self.current_values()
        s.setValue("default_export_dir", values["default_export_dir"])
        s.setValue("remember_last_dir", values["remember_last_dir"])
        s.setValue("scan_log_expanded", values["scan_log_expanded"])
        s.setValue("confirm_history_delete", values["confirm_history_delete"])
        s.setValue("history_retention", values["history_retention"])
        s.setValue("audit_logging_enabled", values["audit_logging_enabled"])
        s.setValue("auto_policy_eval", values["auto_policy_eval"])
        s.setValue("reduced_motion", values["reduced_motion"])
        theme.set_reduced_motion(bool(values["reduced_motion"]))
        budget = load_resource_budget()
        budget.allow_large_uploads = bool(values["allow_large_uploads"])
        budget.memory_limit_mb = int(values["memory_limit_mb"])
        budget.max_workers = int(values["max_workers"])
        save_resource_budget(budget)
        s.sync()
        return values

    def current_values(self) -> Dict[str, Any]:
        return {
            "default_export_dir": self._export_dir_edit.text().strip(),
            "remember_last_dir": self._chk_remember_dir.isChecked(),
            "scan_log_expanded": self._chk_scan_log_visible.isChecked(),
            "confirm_history_delete": self._chk_confirm_delete.isChecked(),
            "history_retention": int(self._spin_retention.value()),
            "audit_logging_enabled": self._chk_audit_logging.isChecked(),
            "auto_policy_eval": self._chk_auto_policy_eval.isChecked(),
            "reduced_motion": self._chk_reduced_motion.isChecked(),
            "active_policy_id": str(self._policy_combo.currentData() or ""),
            "allow_large_uploads": self._chk_allow_large_uploads.isChecked(),
            "memory_limit_mb": int(self._spin_mem_limit.value()),
            "max_workers": int(self._spin_workers.value()),
        }

    def _on_save_clicked(self) -> None:
        theme.set_reduced_motion(self._chk_reduced_motion.isChecked())
        self.settings_applied.emit(self.current_values())

    def _reset_defaults(self) -> None:
        self._export_dir_edit.setText("")
        self._chk_remember_dir.setChecked(True)
        self._chk_scan_log_visible.setChecked(False)
        self._chk_confirm_delete.setChecked(True)
        self._spin_retention.setValue(DEFAULT_MAX_HISTORY)
        self._chk_audit_logging.setChecked(True)
        self._chk_auto_policy_eval.setChecked(True)
        self._chk_reduced_motion.setChecked(False)
        theme.set_reduced_motion(False)
        self.settings_applied.emit(self.current_values())

