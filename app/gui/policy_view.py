"""Policy Management & Compliance Evaluation view for APK Hunter (Phase 9 — Milestone 4)."""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QAbstractItemView, QCheckBox, QComboBox, QDialog, QFormLayout, QFrame,
    QGridLayout, QHBoxLayout, QHeaderView, QLabel, QLineEdit, QListWidget,
    QListWidgetItem, QMessageBox, QPlainTextEdit, QScrollArea, QSpinBox,
    QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget,
)

from app.core import theme
from app.core.policy import (
    SecurityPolicy,
    VALID_SEVERITIES,
    create_policy,
    delete_policy,
    evaluate_policy,
    get_active_policy,
    get_policy,
    list_policies,
    set_active_policy,
    update_policy,
)
from app.gui.components import (
    Badge, BentoPanel, Button, EmptyState, NoticeLabel,
    CyberTableView, CyberComboBox, CyberSpinBox, CyberLineEdit, CyberFormField
)


class PolicyEditorDialog(QDialog):
    """Modal dialog for creating or editing a SecurityPolicy."""

    def __init__(
        self,
        policy: Optional[SecurityPolicy] = None,
        parent: Optional[QWidget] = None,
    ) -> None:
        super().__init__(parent)
        self._editing = policy is not None
        self.setWindowTitle("Edit Security Policy" if self._editing else "Create Security Policy")
        self.setModal(True)
        self.setMinimumSize(540, 520)

        root = QVBoxLayout(self)
        root.setContentsMargins(theme.SP_6, theme.SP_6, theme.SP_6, theme.SP_6)
        root.setSpacing(theme.SP_4)

        # Policy name and description
        self._name_edit = CyberLineEdit("e.g. Strict Production Policy")
        if policy:
            self._name_edit.setText(policy.name)
        self._name_edit.setMaxLength(100)
        root.addWidget(CyberFormField("Policy Name", self._name_edit))

        self._desc_edit = CyberLineEdit("Optional policy description")
        if policy:
            self._desc_edit.setText(policy.description)
        root.addWidget(CyberFormField("Description", self._desc_edit))

        # Severity thresholds
        thresh_panel = BentoPanel("Severity Thresholds (Max Allowed Active Findings)")
        t_grid = QGridLayout()
        t_grid.setSpacing(theme.SP_2)
        self._thresh_checks: Dict[str, QCheckBox] = {}
        self._thresh_spins: Dict[str, QSpinBox] = {}

        existing_thresh = policy.severity_thresholds if policy else {"Critical": 0, "High": 5, "Medium": 20}
        for row, sev in enumerate(VALID_SEVERITIES):
            chk = QCheckBox(sev)
            has_limit = sev in existing_thresh
            chk.setChecked(has_limit)
            spin = CyberSpinBox()
            spin.setRange(0, 10000)
            spin.setValue(int(existing_thresh.get(sev, 0)))
            spin.setEnabled(has_limit)
            chk.toggled.connect(spin.setEnabled)
            self._thresh_checks[sev] = chk
            self._thresh_spins[sev] = spin
            t_grid.addWidget(chk, row, 0)
            t_grid.addWidget(spin, row, 1)
        t_grid.setColumnStretch(2, 1)
        thresh_panel.body.addLayout(t_grid)
        root.addWidget(thresh_panel)

        # Rule overrides JSON
        lbl_ovr = QLabel("Rule Overrides (JSON object: {\"RULE_ID\": {\"severity\": \"Critical\"}})")
        lbl_ovr.setObjectName("Muted")
        root.addWidget(lbl_ovr)
        self._overrides_edit = QPlainTextEdit()
        self._overrides_edit.setMaximumHeight(96)
        self._overrides_edit.setPlainText(
            json.dumps(policy.rule_overrides if policy else {}, indent=2)
        )
        root.addWidget(self._overrides_edit)

        # Acceptance rules JSON
        lbl_acc = QLabel("Acceptance / Suppression Rules (JSON array)")
        lbl_acc.setObjectName("Muted")
        root.addWidget(lbl_acc)
        self._acceptance_edit = QPlainTextEdit()
        self._acceptance_edit.setMaximumHeight(96)
        self._acceptance_edit.setPlainText(
            json.dumps(policy.finding_acceptance_rules if policy else [], indent=2)
        )
        root.addWidget(self._acceptance_edit)

        self._notice = NoticeLabel()
        root.addWidget(self._notice)

        # Action buttons
        btns = QHBoxLayout()
        btns.setSpacing(theme.SP_2)
        btns.addStretch(1)
        self._btn_cancel = Button("Cancel", "ghost")
        self._btn_cancel.clicked.connect(self.reject)
        self._btn_save = Button("Save Policy" if self._editing else "Create Policy", "primary")
        self._btn_save.setDefault(True)
        self._btn_save.clicked.connect(self._on_accept)
        btns.addWidget(self._btn_cancel)
        btns.addWidget(self._btn_save)
        root.addLayout(btns)

    def _on_accept(self) -> None:
        name = self._name_edit.text().strip()
        if not name:
            self._notice.show_notice("Policy name cannot be empty.", "error")
            return
        try:
            ovr = json.loads(self._overrides_edit.toPlainText().strip() or "{}")
            if not isinstance(ovr, dict):
                raise ValueError("Rule overrides must be a JSON object.")
            acc = json.loads(self._acceptance_edit.toPlainText().strip() or "[]")
            if not isinstance(acc, list):
                raise ValueError("Acceptance rules must be a JSON array.")
        except (ValueError, TypeError) as exc:
            self._notice.show_notice(f"Invalid JSON: {exc}", "error")
            return
        self._parsed_overrides = ovr
        self._parsed_acceptance = acc
        self.accept()

    def get_payload(self) -> Dict[str, Any]:
        thresholds = {
            sev: self._thresh_spins[sev].value()
            for sev in VALID_SEVERITIES
            if self._thresh_checks[sev].isChecked()
        }
        return {
            "name": self._name_edit.text().strip(),
            "description": self._desc_edit.text().strip(),
            "severity_thresholds": thresholds,
            "rule_overrides": getattr(self, "_parsed_overrides", {}),
            "finding_acceptance_rules": getattr(self, "_parsed_acceptance", []),
        }


class PolicyView(QWidget):
    """Security policy management and read-only compliance evaluation page."""

    policy_changed = Signal(str)  # active policy_id or "" if disabled
    policy_created = Signal(str, str)  # policy_id, policy_name
    policy_edited = Signal(str, list)  # policy_id, changes list

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self._last_findings: List[Dict[str, Any]] = []
        self._last_evaluation: Optional[Dict[str, Any]] = None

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

        # --- Policy Selection & Management Panel ---
        pol_panel = BentoPanel("Security Policies")
        self._active_badge = Badge("No Active Policy", "neutral")
        pol_panel.add_header_widget(self._active_badge)

        self._btn_new = Button("New Policy", "primary", "add")
        self._btn_new.clicked.connect(self._on_new_policy)
        self._btn_activate = Button("Activate", "default", "play")
        self._btn_activate.clicked.connect(self._on_activate_selected)
        self._btn_disable = Button("Disable Active", "ghost")
        self._btn_disable.clicked.connect(self._on_disable_policy)
        self._btn_edit = Button("Edit", "default")
        self._btn_edit.clicked.connect(self._on_edit_selected)
        self._btn_delete = Button("Delete", "danger", "close")
        self._btn_delete.clicked.connect(self._on_delete_selected)

        for btn in (
            self._btn_new,
            self._btn_activate,
            self._btn_disable,
            self._btn_edit,
            self._btn_delete,
        ):
            pol_panel.add_header_widget(btn)

        self._list = QListWidget()
        self._list.setAlternatingRowColors(True)
        self._list.setMinimumHeight(140)
        self._list.itemSelectionChanged.connect(self._update_details_and_buttons)
        self._list.itemDoubleClicked.connect(lambda _item: self._on_activate_selected())
        pol_panel.body.addWidget(self._list)

        self._detail_lbl = QLabel("Select a policy to inspect thresholds and rules.")
        self._detail_lbl.setObjectName("Muted")
        self._detail_lbl.setWordWrap(True)
        pol_panel.body.addWidget(self._detail_lbl)

        root.addWidget(pol_panel)

        # --- Policy Compliance Evaluation Panel (Read-only) ---
        eval_panel = BentoPanel("Policy Compliance Evaluation (Read-Only)")
        self._compliance_badge = Badge("Not Evaluated", "neutral")
        eval_panel.add_header_widget(self._compliance_badge)

        self._eval_summary_lbl = QLabel(
            "Run a scan or load scan results to evaluate findings against the active policy."
        )
        self._eval_summary_lbl.setObjectName("Muted")
        self._eval_summary_lbl.setWordWrap(True)
        eval_panel.body.addWidget(self._eval_summary_lbl)

        self._eval_empty = EmptyState(
            "No policy violations",
            "Active policy compliance results and threshold breaches appear here.",
        )
        eval_panel.body.addWidget(self._eval_empty)

        self._violations_table = CyberTableView([
            "Rule ID", "Finding", "Original Severity", "Effective Severity", "Reason"
        ])
        self._violations_table.configure_columns([
            {"index": 0, "mode": QHeaderView.ResizeMode.ResizeToContents},
            {"index": 1, "mode": QHeaderView.ResizeMode.Stretch},
            {"index": 2, "mode": QHeaderView.ResizeMode.ResizeToContents},
            {"index": 3, "mode": QHeaderView.ResizeMode.ResizeToContents},
            {"index": 4, "mode": QHeaderView.ResizeMode.Stretch},
        ])
        self._violations_table.setMinimumHeight(180)
        self._violations_table.hide()
        eval_panel.body.addWidget(self._violations_table)

        root.addWidget(eval_panel)
        root.addStretch(1)

        self.refresh()

    def refresh(self) -> None:
        """Reload policies from persistence and refresh UI."""
        selected_id = self._selected_policy_id()
        self._list.clear()

        active = get_active_policy()
        active_id = active.id if active else None
        if active:
            self._active_badge.setText(f"Active: {active.name}")
            self._active_badge.set_level("ok")
        else:
            self._active_badge.setText("No Active Policy")
            self._active_badge.set_level("neutral")

        policies = list_policies()
        for pol in policies:
            prefix = "[Active] " if pol.id == active_id else ""
            item = QListWidgetItem(f"{prefix}{pol.name}")
            item.setData(Qt.ItemDataRole.UserRole, pol.id)
            item.setToolTip(pol.description or pol.id)
            self._list.addItem(item)
            if pol.id == (selected_id or active_id):
                self._list.setCurrentItem(item)

        self._btn_disable.setEnabled(active_id is not None)
        self._update_details_and_buttons()
        self.evaluate_findings(self._last_findings)

    def _selected_policy_id(self) -> Optional[str]:
        item = self._list.currentItem()
        if not item:
            return None
        val = item.data(Qt.ItemDataRole.UserRole)
        return str(val) if val else None

    def _update_details_and_buttons(self) -> None:
        pid = self._selected_policy_id()
        pol = get_policy(pid) if pid else None
        has_sel = pol is not None
        self._btn_activate.setEnabled(has_sel)
        self._btn_edit.setEnabled(has_sel)
        self._btn_delete.setEnabled(has_sel)

        if not pol:
            self._detail_lbl.setText("Select a policy to inspect thresholds and rules.")
            return

        thresh_str = (
            ", ".join(f"{k} <= {v}" for k, v in pol.severity_thresholds.items())
            or "No thresholds"
        )
        self._detail_lbl.setText(
            f"{pol.description or 'No description'}  |  "
            f"Thresholds: {thresh_str}  |  "
            f"Rule Overrides: {len(pol.rule_overrides)}  |  "
            f"Acceptance Rules: {len(pol.finding_acceptance_rules)}"
        )

    def _on_new_policy(self) -> None:
        dlg = PolicyEditorDialog(None, self)
        if dlg.exec() != QDialog.DialogCode.Accepted:
            return
        payload = dlg.get_payload()
        try:
            pol = create_policy(**payload)
        except ValueError as exc:
            QMessageBox.warning(self, "Invalid Policy", str(exc))
            return
        if pol:
            self.policy_created.emit(pol.id, pol.name)
            self.refresh()
            self.policy_changed.emit(get_active_policy().id if get_active_policy() else "")

    def _on_edit_selected(self) -> None:
        pid = self._selected_policy_id()
        pol = get_policy(pid) if pid else None
        if not pol:
            return
        dlg = PolicyEditorDialog(pol, self)
        if dlg.exec() != QDialog.DialogCode.Accepted:
            return
        payload = dlg.get_payload()
        try:
            update_policy(pid, **payload)
        except ValueError as exc:
            QMessageBox.warning(self, "Invalid Policy", str(exc))
            return
        self.policy_edited.emit(pid, [{"field": k, "new": v} for k, v in sorted(payload.items())])
        self.refresh()
        active = get_active_policy()
        self.policy_changed.emit(active.id if active else "")

    def _on_activate_selected(self) -> None:
        pid = self._selected_policy_id()
        if not pid:
            return
        if set_active_policy(pid):
            self.refresh()
            self.policy_changed.emit(pid)

    def _on_disable_policy(self) -> None:
        if set_active_policy(None):
            self.refresh()
            self.policy_changed.emit("")

    def _on_delete_selected(self) -> None:
        pid = self._selected_policy_id()
        pol = get_policy(pid) if pid else None
        if not pol:
            return
        ans = QMessageBox.question(
            self,
            "Delete Policy",
            f"Delete policy '{pol.name}'? Existing scan findings will not be modified.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        )
        if ans != QMessageBox.StandardButton.Yes:
            return
        if delete_policy(pid):
            self.refresh()
            active = get_active_policy()
            self.policy_changed.emit(active.id if active else "")

    def evaluate_findings(self, findings: Optional[List[Dict[str, Any]]]) -> Dict[str, Any]:
        """Run read-only evaluation of findings against the active policy."""
        self._last_findings = list(findings or [])
        active = get_active_policy()
        result = evaluate_policy(self._last_findings, active)
        self._last_evaluation = result

        status = result["compliance_status"]
        score_pct = int(round(result["compliance_score"] * 100))
        summary = result["summary"]

        status_map = {
            "compliant": ("Compliant", "ok"),
            "non_compliant": ("Non-Compliant", "error"),
            "review_required": ("Review Required", "warn"),
            "not_applicable": ("Not Applicable", "neutral"),
        }
        label, level = status_map.get(status, ("Unknown", "neutral"))
        self._compliance_badge.setText(f"{label} ({score_pct}%)")
        self._compliance_badge.set_level(level)

        self._eval_summary_lbl.setText(
            f"Evaluated: {summary['evaluated_findings']}  |  "
            f"Violations: {summary['violation_count']}  |  "
            f"Suppressed: {summary['suppressed_count']}  |  "
            f"Requires Review: {summary['requires_review_count']}  |  "
            f"False Positives Ignored: {summary['false_positives_ignored']}"
        )

        violations = result["violations"]
        self._violations_table.setRowCount(0)
        if not violations:
            self._violations_table.hide()
            self._eval_empty.show()
        else:
            self._eval_empty.hide()
            self._violations_table.show()
            self._violations_table.setRowCount(len(violations))
            for row, v in enumerate(violations):
                self._violations_table.setItem(row, 0, QTableWidgetItem(str(v.get("rule_id") or "")))
                self._violations_table.setItem(row, 1, QTableWidgetItem(str(v.get("title") or v.get("finding_id") or "")))
                self._violations_table.set_severity_item(row, 2, str(v.get("original_severity") or ""))
                self._violations_table.set_severity_item(row, 3, str(v.get("effective_severity") or ""))
                self._violations_table.setItem(row, 4, QTableWidgetItem(str(v.get("reason") or "")))

        return result

