"""Workspace selector view for APK Hunter (Phase 9 — Milestone 2).

Provides a UI for managing workspaces: list, create, rename, delete, and select
the active workspace. Integrates with app.core.workspace for persistence.
"""

from __future__ import annotations

from typing import Optional, List

from PySide6.QtCore import Qt, Signal, QTimer
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton,
    QListWidget, QListWidgetItem, QMessageBox, QDialog,
    QLineEdit, QInputDialog, QMenu, QScrollArea, QFrame,
)

from app.core.workspace import (
    list_workspaces,
    get_active_workspace,
    set_active_workspace,
    create_workspace,
    rename_workspace,
    delete_workspace,
    get_workspace,
    Workspace,
)
from app.core.project_metadata import (
    get_project_metadata,
    set_project_metadata,
    delete_project_metadata,
)
from app.gui.components import BentoPanel, Button, EmptyState
from app.core import theme


class WorkspaceDialog(QDialog):
    """Dialog for creating/renaming a workspace."""

    def __init__(
        self,
        parent: Optional[QWidget] = None,
        title: str = "Create Workspace",
        initial_name: str = "",
        initial_description: str = "",
    ):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.setModal(True)
        self.setMinimumWidth(420)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(theme.SP_6, theme.SP_6, theme.SP_6, theme.SP_6)
        layout.setSpacing(theme.SP_4)

        # Name field
        name_lbl = QLabel("Workspace Name")
        name_lbl.setObjectName("Muted")
        self._name_edit = QLineEdit()
        self._name_edit.setPlaceholderText("Enter workspace name")
        self._name_edit.setText(initial_name)
        self._name_edit.setMaxLength(100)
        layout.addWidget(name_lbl)
        layout.addWidget(self._name_edit)

        # Description field
        desc_lbl = QLabel("Description (optional)")
        desc_lbl.setObjectName("Muted")
        self._desc_edit = QLineEdit()
        self._desc_edit.setPlaceholderText("Enter description")
        self._desc_edit.setText(initial_description)
        self._desc_edit.setMaxLength(500)
        layout.addWidget(desc_lbl)
        layout.addWidget(self._desc_edit)

        # Buttons
        btns = QHBoxLayout()
        btns.setSpacing(theme.SP_2)
        btns.addStretch(1)
        self._btn_cancel = Button("Cancel", "ghost")
        self._btn_cancel.clicked.connect(self.reject)
        self._btn_ok = Button("Save" if initial_name else "Create Workspace", "primary")
        self._btn_ok.setDefault(True)
        self._btn_ok.clicked.connect(self.accept)
        btns.addWidget(self._btn_cancel)
        btns.addWidget(self._btn_ok)
        layout.addLayout(btns)

        # Focus name field
        self._name_edit.setFocus()
        if initial_name:
            self._name_edit.selectAll()

    def get_values(self) -> tuple[str, str]:
        """Return (name, description)."""
        return self._name_edit.text().strip(), self._desc_edit.text().strip()


class WorkspaceView(QWidget):
    """Workspace management panel integrated into the sidebar."""

    workspace_changed = Signal(str)  # workspace_id or "" for All Workspaces
    workspace_created = Signal(str)  # workspace_id
    workspace_deleted = Signal(str)  # workspace_id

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

        # Panel
        self._panel = BentoPanel("Workspaces")

        # Header actions
        self._btn_new = Button("New", "ghost", "add")
        self._btn_new.setToolTip("Create a new workspace")
        self._btn_new.clicked.connect(self._on_new_workspace)
        self._panel.add_header_widget(self._btn_new)

        # Workspace list
        self._list = QListWidget()
        self._list.setAlternatingRowColors(True)
        self._list.setSelectionMode(QListWidget.SelectionMode.SingleSelection)
        self._list.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self._list.customContextMenuRequested.connect(self._show_context_menu)
        self._list.itemClicked.connect(self._on_item_clicked)
        self._list.itemDoubleClicked.connect(self._on_item_double_clicked)
        self._panel.body.addWidget(self._list)

        # Empty state
        self._empty = EmptyState(
            "No workspaces yet",
            "Create a workspace to organize related projects.",
            artwork=True,
        )
        self._panel.body.addWidget(self._empty)

        root.addWidget(self._panel)
        root.addStretch(1)

        # All Workspaces action (always available)
        self._all_workspaces_item = QListWidgetItem("All Workspaces")
        self._all_workspaces_item.setData(Qt.ItemDataRole.UserRole, "")
        self._all_workspaces_item.setToolTip("Show all projects from all workspaces")

        self._workspace_items: dict[str, QListWidgetItem] = {}  # workspace_id -> item

        self.refresh()

    def refresh(self) -> None:
        """Reload workspaces from persistence and update UI."""
        self._list.clear()
        self._workspace_items.clear()

        # Recreate "All Workspaces" item (since clear() deletes it)
        self._all_workspaces_item = QListWidgetItem("All Workspaces")
        self._all_workspaces_item.setData(Qt.ItemDataRole.UserRole, "")
        self._all_workspaces_item.setToolTip("Show all projects from all workspaces")
        self._list.addItem(self._all_workspaces_item)

        workspaces = list_workspaces()
        for ws in workspaces:
            self._add_workspace_item(ws)

        active_ws = get_active_workspace()
        active_id = active_ws.id if active_ws else ""

        # Select the active workspace (or All Workspaces if none)
        if active_id and active_id in self._workspace_items:
            self._workspace_items[active_id].setSelected(True)
        else:
            self._all_workspaces_item.setSelected(True)

        self._update_empty_state()

    def _add_workspace_item(self, ws: Workspace) -> None:
        """Add a workspace to the list."""
        item = QListWidgetItem(ws.name)
        item.setData(Qt.ItemDataRole.UserRole, ws.id)
        item.setToolTip(f"{ws.name}\n{ws.description or 'No description'}\n{len(ws.project_ids)} project(s)")
        self._list.addItem(item)
        self._workspace_items[ws.id] = item

    def _update_empty_state(self) -> None:
        """Show/hide empty state based on workspace count."""
        has_workspaces = len(self._workspace_items) > 0
        self._empty.setVisible(not has_workspaces)
        self._list.setVisible(has_workspaces or True)  # Always show list (has All Workspaces)

    def _on_new_workspace(self) -> None:
        """Create a new workspace via dialog."""
        dlg = WorkspaceDialog(self, "Create Workspace")
        if dlg.exec() != QDialog.DialogCode.Accepted:
            return

        name, description = dlg.get_values()
        if not name:
            return

        try:
            ws = create_workspace(name, description)
            if ws:
                self.refresh()
                # Select the newly created workspace
                if ws.id in self._workspace_items:
                    self._workspace_items[ws.id].setSelected(True)
                self.workspace_created.emit(ws.id)
        except ValueError as e:
            QMessageBox.warning(self, "Create Workspace", str(e))

    def _on_item_clicked(self, item: QListWidgetItem) -> None:
        """Handle single click - select workspace."""
        ws_id = item.data(Qt.ItemDataRole.UserRole) or ""
        if ws_id == "":
            # All Workspaces selected
            if set_active_workspace(None):
                self.workspace_changed.emit("")
        else:
            # Specific workspace selected
            if set_active_workspace(ws_id):
                self.workspace_changed.emit(ws_id)

    def _on_item_double_clicked(self, item: QListWidgetItem) -> None:
        """Handle double click - rename workspace (except All Workspaces)."""
        ws_id = item.data(Qt.ItemDataRole.UserRole) or ""
        if not ws_id:
            return  # Can't rename "All Workspaces"
        self._rename_workspace(ws_id)

    def _show_context_menu(self, pos) -> None:
        """Show context menu for workspace items."""
        item = self._list.itemAt(pos)
        if not item:
            return

        ws_id = item.data(Qt.ItemDataRole.UserRole) or ""
        if not ws_id:
            return  # No context menu for "All Workspaces"

        menu = QMenu(self)

        act_rename = menu.addAction("Rename")
        act_rename.triggered.connect(lambda: self._rename_workspace(ws_id))

        act_metadata = menu.addAction("Project Metadata...")
        act_metadata.triggered.connect(lambda: self._show_project_metadata_dialog(ws_id))

        act_delete = menu.addAction("Delete")
        act_delete.triggered.connect(lambda: self._delete_workspace(ws_id))

        menu.exec(self._list.viewport().mapToGlobal(pos))

    def _rename_workspace(self, ws_id: str) -> None:
        """Rename a workspace via dialog."""
        ws = get_workspace(ws_id)
        if not ws:
            return

        dlg = WorkspaceDialog(
            self,
            "Rename Workspace",
            initial_name=ws.name,
            initial_description=ws.description,
        )
        if dlg.exec() != QDialog.DialogCode.Accepted:
            return

        new_name, new_description = dlg.get_values()
        if not new_name or new_name == ws.name:
            return

        try:
            if rename_workspace(ws_id, new_name):
                self.refresh()
                # Re-select the renamed workspace
                if ws_id in self._workspace_items:
                    self._workspace_items[ws_id].setSelected(True)
        except ValueError as e:
            QMessageBox.warning(self, "Rename Workspace", str(e))

    def _delete_workspace(self, ws_id: str) -> None:
        """Delete a workspace with confirmation."""
        ws = get_workspace(ws_id)
        if not ws:
            return

        reply = QMessageBox.question(
            self,
            "Delete Workspace",
            f"Delete workspace '{ws.name}'?\n\n"
            "This will remove the workspace but will NOT delete any projects, "
            "APK files, scan history, or findings. Projects associated with "
            "this workspace will simply become unassigned.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return

        if delete_workspace(ws_id):
            self.refresh()
            self.workspace_deleted.emit(ws_id)

    def _show_project_metadata_dialog(self, ws_id: str) -> None:
        """Show dialog to manage project metadata for workspace projects."""
        ws = get_workspace(ws_id)
        if not ws:
            return

        # Get projects in this workspace
        from app.core.scan_history import load_scan_history
        from app.core.workspace import filter_history_by_workspace
        from app.core.project_metadata import list_project_metadata

        history = load_scan_history()
        filtered = filter_history_by_workspace(history, ws_id)
        project_ids = set()
        project_names = {}
        for rec in filtered:
            pid = rec.get("project_identity")
            if pid:
                project_ids.add(pid)
                project_names[pid] = rec.get("file_name", "Unknown")

        if not project_ids:
            QMessageBox.information(self, "Project Metadata", "No projects in this workspace.")
            return

        # Get existing metadata
        all_meta = list_project_metadata()

        # Show selection dialog
        from PySide6.QtWidgets import QComboBox, QDialog, QVBoxLayout, QFormLayout, QLineEdit, QTextEdit, QHBoxLayout, QPushButton
        dlg = QDialog(self)
        dlg.setWindowTitle("Project Metadata")
        dlg.setMinimumWidth(500)
        layout = QVBoxLayout(dlg)

        # Project selector
        selector_layout = QHBoxLayout()
        selector_layout.addWidget(QLabel("Project:"))
        project_combo = QComboBox()
        for pid in sorted(project_ids):
            project_combo.addItem(f"{project_names.get(pid, 'Unknown')} ({pid})", pid)
        selector_layout.addWidget(project_combo, 1)
        layout.addLayout(selector_layout)

        # Metadata fields
        form = QFormLayout()
        owner_edit = QLineEdit()
        contact_edit = QLineEdit()
        business_unit_edit = QLineEdit()
        criticality_combo = QComboBox()
        criticality_combo.addItems(["", "Critical", "High", "Medium", "Low"])
        compliance_edit = QTextEdit()
        compliance_edit.setMaximumHeight(80)
        tags_edit = QTextEdit()
        tags_edit.setMaximumHeight(80)

        form.addRow("Owner:", owner_edit)
        form.addRow("Contact:", contact_edit)
        form.addRow("Business Unit:", business_unit_edit)
        form.addRow("Criticality:", criticality_combo)
        form.addRow("Compliance Frameworks (one per line):", compliance_edit)
        form.addRow("Tags (one per line):", tags_edit)
        layout.addLayout(form)

        def load_project_metadata(pid: str):
            meta = all_meta.get(pid, {})
            owner_edit.setText(meta.get("owner", ""))
            contact_edit.setText(meta.get("contact", ""))
            business_unit_edit.setText(meta.get("business_unit", ""))
            idx = criticality_combo.findText(meta.get("criticality", ""))
            if idx >= 0:
                criticality_combo.setCurrentIndex(idx)
            compliance_edit.setPlainText("\n".join(meta.get("compliance_frameworks", [])))
            tags_edit.setPlainText("\n".join(meta.get("tags", [])))

        # Load initial
        initial_pid = project_combo.currentData()
        if initial_pid:
            load_project_metadata(initial_pid)

        project_combo.currentIndexChanged.connect(lambda: load_project_metadata(project_combo.currentData()))

        # Buttons
        btns = QHBoxLayout()
        btns.addStretch(1)
        btn_save = Button("Save", "primary")
        btn_save.clicked.connect(lambda: save_metadata())
        btn_clear = Button("Clear", "ghost")
        btn_clear.clicked.connect(lambda: clear_metadata())
        btn_close = Button("Close", "ghost")
        btn_close.clicked.connect(dlg.accept)
        btns.addWidget(btn_save)
        btns.addWidget(btn_clear)
        btns.addWidget(btn_close)
        layout.addLayout(btns)

        def save_metadata():
            pid = project_combo.currentData()
            if not pid:
                return
            set_project_metadata(
                pid,
                owner=owner_edit.text().strip() or None,
                contact=contact_edit.text().strip() or None,
                business_unit=business_unit_edit.text().strip() or None,
                criticality=criticality_combo.currentText().strip() or None,
                compliance_frameworks=[line.strip() for line in compliance_edit.toPlainText().splitlines() if line.strip()] or None,
                tags=[line.strip() for line in tags_edit.toPlainText().splitlines() if line.strip()] or None,
            )
            QMessageBox.information(dlg, "Project Metadata", "Metadata saved.")

        def clear_metadata():
            pid = project_combo.currentData()
            if not pid:
                return
            reply = QMessageBox.question(dlg, "Clear Metadata", "Clear all metadata for this project?")
            if reply == QMessageBox.StandardButton.Yes:
                delete_project_metadata(pid)
                load_project_metadata(pid)
                QMessageBox.information(dlg, "Project Metadata", "Metadata cleared.")

        dlg.exec()

    def get_active_workspace_id(self) -> str:
        """Return the currently active workspace ID (empty string for All Workspaces)."""
        active_ws = get_active_workspace()
        return active_ws.id if active_ws else ""

    def set_active_workspace(self, ws_id: str) -> bool:
        """Programmatically set the active workspace."""
        if ws_id == "":
            success = set_active_workspace(None)
        else:
            success = set_active_workspace(ws_id)
        if success:
            self.refresh()
            self.workspace_changed.emit(ws_id)
        return success