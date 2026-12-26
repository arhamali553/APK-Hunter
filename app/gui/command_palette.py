"""Command Palette dialog (Ctrl+K) for APK Hunter (Phase 5)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, List, Optional

from PySide6.QtCore import QEvent, Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QDialog, QLabel, QLineEdit, QListWidget, QListWidgetItem, QVBoxLayout, QWidget,
)

from app.core import theme
from app.gui.components import CyberLineEdit


@dataclass
class PaletteCommand:
    """Actionable command shown in the Command Palette."""

    command_id: str
    title: str
    category: str
    callback: Callable[[], None]
    shortcut: str = ""
    enabled: bool = True
    disabled_reason: str = ""


class CommandPaletteDialog(QDialog):
    """Keyboard-driven Ctrl+K command palette with filtering and disabled states."""

    def __init__(
        self,
        commands: List[PaletteCommand],
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle("Command Palette")
        self.setModal(True)
        self.setMinimumWidth(520)
        self.setMaximumWidth(640)
        self._commands = list(commands)
        self._filtered: List[PaletteCommand] = []

        layout = QVBoxLayout(self)
        layout.setContentsMargins(theme.SP_4, theme.SP_4, theme.SP_4, theme.SP_4)
        layout.setSpacing(theme.SP_2)

        hdr = QLabel("Command Palette")
        hdr.setObjectName("PanelTitle")
        layout.addWidget(hdr)

        self._search = CyberLineEdit("Type a command (e.g. Open APK, Quick Scan, History)...")
        self._search.textChanged.connect(self._apply_filter)
        self._search.installEventFilter(self)
        layout.addWidget(self._search)

        self._list = QListWidget()
        self._list.setMinimumHeight(260)
        self._list.itemActivated.connect(self._execute_item)
        layout.addWidget(self._list, 1)

        self._hint = QLabel("Up/Down to navigate  |  Enter to execute  |  Esc to close")
        self._hint.setObjectName("Muted")
        layout.addWidget(self._hint)

        self._apply_filter("")
        self._search.setFocus()

    def eventFilter(self, obj, event) -> bool:
        if obj is self._search and event.type() == QEvent.Type.KeyPress:
            key = event.key()
            if key == Qt.Key.Key_Down:
                self._move_selection(1)
                return True
            if key == Qt.Key.Key_Up:
                self._move_selection(-1)
                return True
            if key in (Qt.Key.Key_Return, Qt.Key.Key_Enter):
                self._execute_current()
                return True
            if key == Qt.Key.Key_Escape:
                self.reject()
                return True
        return super().eventFilter(obj, event)

    def keyPressEvent(self, event) -> None:
        if event.key() == Qt.Key.Key_Escape:
            self.reject()
            return
        if event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter):
            self._execute_current()
            return
        super().keyPressEvent(event)

    def _move_selection(self, delta: int) -> None:
        count = self._list.count()
        if count == 0:
            return
        cur = self._list.currentRow()
        if cur < 0:
            nxt = 0
        else:
            nxt = max(0, min(count - 1, cur + delta))
        self._list.setCurrentRow(nxt)

    def _apply_filter(self, text: str) -> None:
        query = (text or "").strip().lower()
        self._list.clear()
        self._filtered = []

        for cmd in self._commands:
            hay = f"{cmd.category} {cmd.title} {cmd.shortcut}".lower()
            if query and query not in hay:
                continue
            self._filtered.append(cmd)
            label = f"[{cmd.category}]  {cmd.title}"
            if cmd.shortcut:
                label += f"   ({cmd.shortcut})"
            if not cmd.enabled and cmd.disabled_reason:
                label += f"  — {cmd.disabled_reason}"

            item = QListWidgetItem(label)
            item.setData(Qt.ItemDataRole.UserRole, cmd.command_id)
            if not cmd.enabled:
                item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsEnabled)
                item.setForeground(QColor(theme.GRAY_5))
            self._list.addItem(item)

        if self._list.count() > 0:
            # Prefer selecting the first enabled command
            first_enabled = 0
            for i, cmd in enumerate(self._filtered):
                if cmd.enabled:
                    first_enabled = i
                    break
            self._list.setCurrentRow(first_enabled)

    def _execute_item(self, item: QListWidgetItem) -> None:
        row = self._list.row(item)
        if 0 <= row < len(self._filtered):
            cmd = self._filtered[row]
            if not cmd.enabled:
                return
            self.accept()
            cmd.callback()

    def _execute_current(self) -> None:
        item = self._list.currentItem()
        if item is not None:
            self._execute_item(item)

    def command_count(self) -> int:
        return self._list.count()

    def filtered_commands(self) -> List[PaletteCommand]:
        return list(self._filtered)

