"""Reusable PySide6 components for APK Hunter - Cyber SOC Design System."""
import platform
import weakref
from typing import Optional

from PySide6.QtCore import (
    QEasingCurve, QPropertyAnimation, Qt, QSize, QTimer, Signal,
)
from PySide6.QtGui import QColor, QFont, QBrush
from PySide6.QtWidgets import (
    QAbstractItemView, QButtonGroup, QComboBox, QDateTimeEdit, QDialog, QFrame, QGraphicsOpacityEffect,
    QHBoxLayout, QHeaderView, QLabel, QLineEdit, QProgressBar, QPushButton, QScrollArea,
    QSpinBox, QTableWidget, QTableWidgetItem, QTreeWidget, QTreeWidgetItem,
    QVBoxLayout, QWidget,
)

from app.gui.motion import Counter, MotionButton, MotionTabs, RevealLabel
from app.core import theme
from app.gui.icons import make_icon
from app.gui.security_art import CircuitShield


def repolish(widget):
    """Re-apply Qt stylesheet rules after dynamic property changes."""
    widget.style().unpolish(widget)
    widget.style().polish(widget)


def _repolish(widget):
    repolish(widget)


class Button(MotionButton):
    """variant: default | primary | ghost | danger | nav"""

    def __init__(self, text, variant="default", icon=None, parent=None):
        super().__init__(text, parent)
        self.setProperty("variant", variant)
        self.setMouseTracking(variant == "primary")
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFocusPolicy(Qt.FocusPolicy.TabFocus)  # focus ring for keyboard
        if icon:
            if variant == "primary":
                self.setIcon(make_icon(icon, theme.ACCENT_ON))
            elif variant == "danger":
                self.setIcon(make_icon(icon, theme.RED))
            elif variant == "nav":
                self.setIcon(make_icon(icon, theme.GRAY_5, theme.ACCENT))
            else:
                self.setIcon(make_icon(icon, theme.GRAY_6))
            self.setIconSize(QSize(16, 16))


class Badge(QLabel):
    def __init__(self, text, level="neutral", parent=None):
        super().__init__(text, parent)
        self.setProperty("badge", "true")
        self.setMaximumHeight(30)
        self.set_level(level)

    def set_level(self, level):
        self.setProperty("level", level)
        _repolish(self)


class NoticeLabel(QLabel):
    """Short operational message (error / warning / success)."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWordWrap(True)
        self.setProperty("notice", "true")
        self.setProperty("level", "idle")
        self.hide()

    def show_notice(self, text, level="warn"):
        self.setText(text)
        self.setProperty("level", level)
        _repolish(self)
        self.show()

    def clear_notice(self):
        self.setText("")
        self.hide()


class StatusIndicator(QWidget):
    def __init__(self, text="", level="idle", parent=None):
        super().__init__(parent)
        row = QHBoxLayout(self)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(theme.SP_2)

        self.dot = QLabel()
        self.dot.setObjectName("Dot")
        self.dot.setFixedSize(8, 8)
        self.label = QLabel()

        row.addWidget(self.dot, 0, Qt.AlignmentFlag.AlignVCenter)
        row.addWidget(self.label)
        self.set_status(text, level)

    def set_status(self, text, level):
        self.label.setText(text)
        self.dot.setProperty("level", level)
        _repolish(self.dot)


def section_symbol(title):
    """Match recurring panel topics to the same glyph across views."""
    text = title.lower()
    for icon, keywords in (
        ("vault", ("quarantine", "vault")),
        ("network", ("topology", "graph", "dependenc")),
        ("settings", ("preference", "setting", "filter", "configuration", "tools")),
        ("book", ("lesson", "learn")),
        ("folder", ("workspace", "project")),
        ("history", ("history", "recent", "audit", "log")),
        ("pulse", ("trend", "activity", "comparison", "delta", "coverage")),
        ("warning", ("severity", "threat", "finding", "violation")),
        ("scanner", ("scan", "analysis", "detection")),
        ("report", ("report", "export", "evidence")),
    ):
        if any(word in text for word in keywords):
            return icon
    return "shield"


class BentoPanel(QFrame):
    """Titled panel. Add content to `self.body`."""

    def __init__(self, title, parent=None):
        super().__init__(parent)
        self.setObjectName("Panel")

        outer = QVBoxLayout(self)
        outer.setContentsMargins(theme.SP_4, theme.SP_4, theme.SP_4, theme.SP_4)
        outer.setSpacing(theme.SP_3)

        self.header = QHBoxLayout()
        self.header.setSpacing(theme.SP_2)
        self.title_label = QLabel(title)
        self.title_label.setObjectName("PanelTitle")
        section_icon = {
            "APK Analysis Workspace": "scanner", "Scan Controls": "settings",
            "Security Findings": "warning", "Scan Progress": "play",
            "Scan Logs": "report", "APK Manifest & Permissions": "shield",
            "Security overview": "dashboard", "Getting Started": "upload",
            "Severity Distribution": "warning", "Scan Summary": "report",
            "Project Overview": "code",
        }.get(title) or section_symbol(title)
        if section_icon:
            icon = QLabel()
            icon.setPixmap(make_icon(section_icon, theme.ACCENT, size=18).pixmap(18, 18))
            self.header.addWidget(icon)
        self.title_label.setWordWrap(True)
        self.header.addWidget(self.title_label, 1)
        outer.addLayout(self.header)

        self.body = QVBoxLayout()
        self.body.setSpacing(theme.SP_3)
        outer.addLayout(self.body, 1)

    def add_header_widget(self, widget):
        self.header.addWidget(widget)


class EmptyState(QFrame):
    def __init__(self, title, text, parent=None, *, artwork=False):
        super().__init__(parent)
        self.setObjectName("EmptyState")
        if artwork:
            row = QHBoxLayout(self)
            row.setContentsMargins(18, 10, 10, 10)
            layout = QVBoxLayout()
            layout.setAlignment(Qt.AlignVCenter)
            row.addLayout(layout, 3)
            emblem = CircuitShield()
            emblem.setMaximumHeight(120)
            row.addWidget(emblem, 2)
        else:
            layout = QVBoxLayout(self)
            layout.setAlignment(Qt.AlignVCenter)
            layout.setContentsMargins(theme.SP_4, theme.SP_4, theme.SP_4, theme.SP_4)
        layout.setSpacing(theme.SP_1)

        self.title_label = QLabel(title)
        self.title_label.setObjectName("PanelTitle")
        self.title_label.setWordWrap(True)
        self.text_label = QLabel(text)
        self.text_label.setObjectName("Muted")
        self.text_label.setWordWrap(True)
        self.body = layout

        layout.addWidget(self.title_label)
        layout.addWidget(self.text_label)


class MetricTile(QFrame):
    def __init__(self, label, value="0", divider=True, parent=None):
        super().__init__(parent)
        self.setObjectName("MetricTile")
        self.setProperty("divider", "true" if divider else "false")

        layout = QVBoxLayout(self)
        self.setProperty("summaryTile", "true")
        self.setMaximumHeight(104)
        layout.setContentsMargins(12, 9, 12, 9)
        layout.setSpacing(theme.SP_1)

        caption = QLabel(label)
        caption.setWordWrap(True)
        caption.setObjectName("Muted")
        self.value_label = Counter(value)
        self.value_label.setObjectName("Metric")

        layout.addWidget(caption)
        layout.addWidget(self.value_label)

    def set_value(self, value):
        self.value_label.setText(str(value))


class DataTable(QTableWidget):
    def __init__(self, headers, parent=None):
        super().__init__(0, len(headers), parent)
        self.setHorizontalHeaderLabels(headers)
        self.verticalHeader().setVisible(False)
        self.verticalHeader().setDefaultSectionSize(32)
        self.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.setShowGrid(False)
        self.setWordWrap(False)
        self.setSortingEnabled(True)
        self.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )

    def set_rows(self, rows):
        self.setSortingEnabled(False)
        self.setRowCount(len(rows))
        for r, row in enumerate(rows):
            for c, value in enumerate(row):
                self.setItem(r, c, QTableWidgetItem(str(value)))
        self.setSortingEnabled(True)


class ProgressPanel(BentoPanel):
    def __init__(self, parent=None):
        super().__init__("Scan Progress", parent)

        self.status = StatusIndicator("Idle", "idle")
        self.add_header_widget(self.status)

        self.stage = QLabel("No scan running.")
        self.stage.setObjectName("Muted")

        self.bar = QProgressBar()
        self.bar.setRange(0, 100)
        self.bar.setValue(0)
        self.bar.setTextVisible(False)

        self.notice = NoticeLabel()

        self.body.addWidget(self.stage)
        self.body.addWidget(self.bar)
        self.body.addWidget(self.notice)

    def reset(self):
        self.bar.setValue(0)
        self.stage.setText("No scan running.")
        self.status.set_status("Idle", "idle")
        self.notice.clear_notice()

    def show_progress(self, value, stage, status_text="Running"):
        self.bar.setValue(value)
        self.stage.setText(stage)
        self.status.set_status(status_text, "busy")

    def show_notice(self, text, level="warn"):
        self.notice.show_notice(text, level)


class Sidebar(QFrame):
    page_selected = Signal(int)

    EXPANDED_WIDTH = 220
    COLLAPSED_WIDTH = 56
    ITEMS = [
        ("Dashboard", "dashboard"),              # 0  - COMMAND CENTER
        ("APK Analysis", "scanner"),             # 1  - SECURITY ANALYSIS
        ("Source / Backend", "code"),          # 2
        ("Findings", "warning"),                 # 3
        ("Remediation Center", "report"),        # 4
        ("Security Learning", "book"),           # 5
        ("Analysis History", "history"),         # 6
        ("Security Graph", "network"),         # 7  - SECURITY INTELLIGENCE
        ("SBOM & Dependencies", "layers"),       # 8
        ("Malware Analysis", "shield"),          # 9
        ("Security Regression", "pulse"),      # 10
        ("Workspaces", "folder"),                # 11 - PROJECT MANAGEMENT
        ("Reports", "report"),                   # 12
        ("Policies", "shield"),                  # 13 - ADVANCED
        ("Audit & Governance", "history"),       # 14
        ("Settings", "settings"),                # 15
        ("Overview", "shield"),                  # 16 - VIRUS & MALWARE PROTECTION
        ("Quick Scan", "play"),                  # 17
        ("Full Scan", "scanner"),                # 18
        ("Custom Scan", "upload"),               # 19
        ("Threat Results", "warning"),           # 20
        ("Quarantine", "vault"),                # 21
        ("Scan History", "history"),             # 22
        ("Protection Settings", "settings"),     # 23
    ]

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("Sidebar")
        self.setFixedWidth(self.EXPANDED_WIDTH)
        self._collapsed = False

        layout = QVBoxLayout(self)
        layout.setContentsMargins(theme.SP_2, theme.SP_4, theme.SP_2, theme.SP_3)
        layout.setSpacing(theme.SP_1)

        self.brand = QLabel("APK Hunter")
        self.brand.setObjectName("Brand")
        identity = QHBoxLayout()
        identity.setContentsMargins(4, 0, 0, 0)
        self._mark = CircuitShield(compact=True)
        identity.addWidget(self._mark)
        names = QVBoxLayout()
        names.setSpacing(0)
        names.addWidget(self.brand)
        self._brand_sub = QLabel("ANDROID SECURITY")
        self._brand_sub.setObjectName("SectionHeader")
        self._brand_sub.setStyleSheet(f"padding:0; color:{theme.ACCENT};")
        names.addWidget(self._brand_sub)
        identity.addLayout(names, 1)
        layout.addLayout(identity)
        layout.addSpacing(theme.SP_2)

        # Navigation section inside scroll area so all items fit on any screen height
        self._nav_scroll = QScrollArea(self)
        self._nav_scroll.setWidgetResizable(True)
        self._nav_scroll.setFrameShape(QFrame.Shape.NoFrame)
        self._nav_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self._nav_scroll.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        self._nav_scroll.setStyleSheet("QScrollArea { background: transparent; border: none; }")
        nav_container = QWidget()
        nav_container.setObjectName("NavBody")
        nav_container.setStyleSheet("QWidget#NavBody { background: transparent; }")
        nav_layout = QVBoxLayout(nav_container)
        nav_layout.setContentsMargins(0, 0, 0, 0)
        nav_layout.setSpacing(theme.SP_1)

        _section_starts = {
            0: "COMMAND CENTER",
            1: "SECURITY ANALYSIS",
            7: "SECURITY INTELLIGENCE",
            11: "PROJECT MANAGEMENT",
            13: "ADVANCED",
            16: "VIRUS & MALWARE PROTECTION",
        }
        self._section_headers = []
        self.group = QButtonGroup(self)
        self.group.setExclusive(True)
        self._buttons = []
        for index, (label, icon) in enumerate(self.ITEMS):
            if index in _section_starts:
                sh = QLabel(_section_starts[index])
                sh.setObjectName("SectionHeader")
                nav_layout.addWidget(sh)
                self._section_headers.append(sh)
            button = Button(label.replace("&", "&&"), "nav", icon)
            button.setCheckable(True)
            button.setToolTip(label)
            self.group.addButton(button, index)
            nav_layout.addWidget(button)
            self._buttons.append(button)
        nav_layout.addStretch(1)
        self._nav_scroll.setWidget(nav_container)
        layout.addWidget(self._nav_scroll, 1)
        self.group.idClicked.connect(self.page_selected)
        self._buttons[0].setChecked(True)

        # Workspace selector section (shown only when expanded)
        self._workspace_section = QWidget()
        self._workspace_section.setVisible(not self._collapsed)
        ws_layout = QVBoxLayout(self._workspace_section)
        ws_layout.setContentsMargins(theme.SP_3, 0, theme.SP_3, 0)
        ws_layout.setSpacing(theme.SP_2)

        self._workspace_label = QLabel("WORKSPACE")
        self._workspace_label.setObjectName("Muted")
        self._workspace_label.setContentsMargins(0, theme.SP_2, 0, theme.SP_1)
        ws_layout.addWidget(self._workspace_label)

        self._workspace_combo = QComboBox()
        self._workspace_combo.setMinimumHeight(32)
        self._workspace_combo.setToolTip("Select workspace to filter projects")
        self._workspace_combo.currentIndexChanged.connect(self._on_workspace_changed)
        ws_layout.addWidget(self._workspace_combo)

        layout.addWidget(self._workspace_section)

        self.toggle = Button("Collapse", "nav", "chevron_left")
        self.toggle.clicked.connect(self._toggle)
        layout.addWidget(self.toggle)

    def set_current(self, index):
        if 0 <= index < len(self._buttons):
            self._buttons[index].setChecked(True)

    def is_collapsed(self) -> bool:
        """Return whether the sidebar is currently collapsed."""
        return self._collapsed

    def set_collapsed(self, collapsed: bool) -> None:
        """Explicitly set sidebar collapsed state."""
        collapsed = bool(collapsed)
        if self._collapsed != collapsed:
            self._toggle()

    def _toggle(self):
        self._collapsed = not self._collapsed
        collapsed = self._collapsed

        self.setFixedWidth(
            self.COLLAPSED_WIDTH if collapsed else self.EXPANDED_WIDTH
        )
        self.brand.setText("AH" if collapsed else "APK Hunter")
        self._mark.setVisible(not collapsed)
        if hasattr(self, "_brand_sub"):
            self._brand_sub.setVisible(not collapsed)
        for sh in getattr(self, "_section_headers", []):
            sh.setVisible(not collapsed)
        for button, (label, _) in zip(self._buttons, self.ITEMS):
            button.setAccessibleName(label)
            button.setText("" if collapsed else label.replace("&", "&&"))
            button.setToolTip(label if collapsed else "")
        self.toggle.setText("" if collapsed else "Collapse")
        self.toggle.setAccessibleName("Expand" if collapsed else "Collapse")
        self.toggle.flip_icon(make_icon(
            "chevron_right" if collapsed else "chevron_left",
            theme.GRAY_5, theme.ACCENT,
        ))
        self._workspace_section.setVisible(not collapsed)

    def set_workspace_combo(self, combo_widget) -> None:
        """Replace the internal combo with an external one (for WorkspaceView integration)."""
        if hasattr(self, '_workspace_combo') and self._workspace_combo.parent():
            ws_layout = self._workspace_combo.parent().layout()
            if ws_layout:
                ws_layout.removeWidget(self._workspace_combo)
                self._workspace_combo.deleteLater()
        self._workspace_combo = combo_widget
        ws_layout = self._workspace_section.layout()
        if ws_layout:
            ws_layout.insertWidget(1, self._workspace_combo)

    def _on_workspace_changed(self, index: int) -> None:
        """Handle workspace combo change - to be overridden by MainWindow."""
        # Check if "Create Workspace..." was selected (last item with special data)
        if index >= 0:
            data = self._workspace_combo.itemData(index)
            if data == "__CREATE__":
                self.create_workspace_requested.emit()
                # Do NOT reset combo here - let MainWindow handle navigation
                # which will refresh the selector and rebuild the combo properly

    create_workspace_requested = Signal()

    def update_workspace_list(self, workspaces: list[tuple[str, str]], active_id: str) -> None:
        """Update the workspace combo box with the list of workspaces.

        Args:
            workspaces: List of (workspace_id, name) tuples
            active_id: Currently active workspace ID (empty string for All Workspaces)
        """
        self._workspace_combo.blockSignals(True)
        self._workspace_combo.clear()

        # Add "All Workspaces" as first option
        self._workspace_combo.addItem("All Workspaces", "")

        # Add workspaces
        active_index = 0
        for i, (ws_id, name) in enumerate(workspaces, 1):
            self._workspace_combo.addItem(name, ws_id)
            if ws_id == active_id:
                active_index = i

        # Add "Create Workspace..." option at the end
        self._workspace_combo.addItem("Create Workspace...", "__CREATE__")

        self._workspace_combo.setCurrentIndex(active_index)
        self._workspace_combo.blockSignals(False)


class TopBar(QFrame):
    palette_requested = Signal()
    settings_requested = Signal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("TopBar")
        self.setFixedHeight(58)

        row = QHBoxLayout(self)
        row.setContentsMargins(theme.SP_6, 0, theme.SP_6, 0)
        row.setSpacing(theme.SP_3)

        self.page_icon = QLabel()
        self.page_icon.setObjectName("PageIcon")
        self.page_icon.setFixedSize(34, 34)
        self.page_icon.setAlignment(Qt.AlignCenter)
        row.addWidget(self.page_icon)
        self.title = QLabel("Dashboard")
        self.set_title("Dashboard")
        self.title.setObjectName("PageTitle")
        row.addWidget(self.title)
        row.addStretch(1)

        self._actions = QHBoxLayout()
        self._actions.setSpacing(theme.SP_2)
        row.addLayout(self._actions)
        self._current_actions = []

        self.project_badge = Badge("Target: None", "neutral")
        self.project_badge.setToolTip("Current active APK or Source/Backend target")
        row.addWidget(self.project_badge)

        self.workspace_badge = Badge("Workspace: All", "busy")
        row.addWidget(self.workspace_badge)
        for badge in (self.workspace_badge, self.project_badge):
            badge.setFixedHeight(28)
            badge.setAlignment(Qt.AlignCenter)

        self.status = StatusIndicator("Ready", "ok")
        row.addWidget(self.status)

        self._btn_palette = Button("Ctrl+K", "ghost")
        self._btn_palette.setToolTip("Open Command Palette (Ctrl+K)")
        self._btn_palette.clicked.connect(self.palette_requested)
        row.addWidget(self._btn_palette)

        self._btn_settings = Button("", "ghost", "settings")
        self._btn_settings.setToolTip("Open Settings")
        self._btn_settings.clicked.connect(self.settings_requested)
        row.addWidget(self._btn_settings)
        self.settings_hint = RevealLabel(self._btn_settings, "Open Settings")

        info = QLabel(
            f"Py {platform.python_version()} | {platform.system()}"
        )
        info.setObjectName("Muted")
        row.addWidget(info)

    def set_title(self, text):
        self.title.setText(text)
        icon = dict(Sidebar.ITEMS).get(text, "shield")
        self.page_icon.setPixmap(make_icon(icon, theme.ACCENT, size=20).pixmap(20, 20))

    def set_project(self, name: str):
        label = name.strip() if isinstance(name, str) and name.strip() else "None"
        if len(label) > 28:
            label = label[:25] + "..."
        self.project_badge.setText(f"Target: {label}")

    def set_workspace(self, name: str):
        label = name.strip() if isinstance(name, str) and name.strip() else "All Workspaces"
        self.workspace_badge.setText(f"Workspace: {label}")

    def set_status(self, text, level):
        self.status.set_status(text, level)

    def set_actions(self, widgets):
        for widget in self._current_actions:
            self._actions.removeWidget(widget)
            widget.hide()
        self._current_actions = list(widgets)
        for widget in self._current_actions:
            self._actions.addWidget(widget)
            widget.show()


# ---------------------------------------------------------------------------
# Toast notification
# ---------------------------------------------------------------------------

class ToastNotification(QFrame):
    """Non-blocking notification that auto-dismisses.

    Levels: success / ok, warning / warn, error, info.
    """

    closed = Signal()

    DURATION_MS = 3500
    WIDTH = 360
    HEIGHT = 48

    def __init__(
        self,
        message: str,
        level: str = "info",
        action_text: str | None = None,
        action_callback=None,
        duration: int = DURATION_MS,
        parent=None,
    ):
        super().__init__(parent)
        self._dismissed = False
        self._anim = None
        self._action_callback = action_callback
        self.level = level

        self.setObjectName("Toast")
        self.setProperty("level", level)
        self.setFixedWidth(self.WIDTH)
        self.setMinimumHeight(self.HEIGHT)

        layout = QHBoxLayout(self)
        layout.setContentsMargins(theme.SP_3, theme.SP_2, theme.SP_2, theme.SP_2)
        layout.setSpacing(theme.SP_2)

        self._label = QLabel(message)
        self._label.setObjectName("ToastLabel")
        self._label.setWordWrap(True)
        layout.addWidget(self._label, 1)

        if action_text and action_callback:
            action_btn = QPushButton(action_text)
            action_btn.setObjectName("ToastAction")
            action_btn.setCursor(Qt.CursorShape.PointingHandCursor)
            action_btn.clicked.connect(self._on_action_clicked)
            layout.addWidget(action_btn)

        close_btn = QPushButton("✕")
        close_btn.setObjectName("ToastClose")
        close_btn.setFixedSize(20, 20)
        close_btn.setToolTip("Dismiss")
        close_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        close_btn.clicked.connect(self._dismiss)
        layout.addWidget(close_btn)

        repolish(self)

        # Opacity effect for fade-out
        self._opacity = QGraphicsOpacityEffect(self)
        self._opacity.setOpacity(1.0)
        self.setGraphicsEffect(self._opacity)

        # Auto-dismiss timer
        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.setInterval(max(100, int(duration)))
        self._timer.timeout.connect(self._fade_out)

    @property
    def message(self) -> str:
        return self._label.text()

    def _on_action_clicked(self):
        if self._action_callback is not None:
            self._trigger_action(self._action_callback)

    def _trigger_action(self, callback):
        try:
            callback()
        finally:
            self._dismiss()

    def showEvent(self, event):
        super().showEvent(event)
        if not self._dismissed and not self._timer.isActive():
            self._timer.start()

    def _fade_out(self):
        if self._dismissed:
            return
        if theme.is_reduced_motion():
            self._dismiss()
            return
        self._anim = QPropertyAnimation(self._opacity, b"opacity", self)
        self._anim.setDuration(250)
        self._anim.setStartValue(1.0)
        self._anim.setEndValue(0.0)
        self._anim.setEasingCurve(QEasingCurve.Type.InQuad)
        self._anim.finished.connect(self._dismiss)
        self._anim.start()

    def _dismiss(self):
        if self._dismissed:
            return
        self._dismissed = True
        self._timer.stop()
        if self._anim is not None:
            self._anim.stop()
        self.closed.emit()
        self.close()
        self.deleteLater()


class ToastManager:
    """Manages stacking and positioning of toasts within a parent widget."""

    MARGIN = 16
    SPACING = 8
    MAX_VISIBLE = 5

    def __init__(self, parent: QWidget):
        self._parent = parent
        self._toasts: list[ToastNotification] = []

    def show_toast(
        self,
        message: str,
        level: str = "info",
        action_text: str | None = None,
        action_callback=None,
        duration: int = ToastNotification.DURATION_MS,
    ) -> ToastNotification:
        while len(self._toasts) >= self.MAX_VISIBLE:
            oldest = self._toasts[0]
            oldest._dismiss()

        toast = ToastNotification(
            message, level, action_text, action_callback, duration, self._parent,
        )
        toast_ref = weakref.ref(toast)
        toast.closed.connect(lambda ref=toast_ref: self._on_closed_ref(ref))
        self._toasts.append(toast)
        self._reposition()
        toast.show()
        toast.raise_()
        return toast

    def dismiss_all(self) -> None:
        """Dismiss all currently visible toast notifications."""
        for toast in list(self._toasts):
            toast._dismiss()

    def active_count(self) -> int:
        return len(self._toasts)

    @property
    def toasts(self) -> list[ToastNotification]:
        return list(self._toasts)

    def _on_closed_ref(self, toast_ref: weakref.ref[ToastNotification]):
        toast = toast_ref()
        if toast is not None:
            self._on_closed(toast)
        else:
            self._toasts = [t for t in self._toasts if not t._dismissed]
            self._reposition()

    def _on_closed(self, toast: ToastNotification):
        if toast in self._toasts:
            self._toasts.remove(toast)
        self._reposition()

    def _reposition(self):
        parent = self._parent
        y = parent.height() - self.MARGIN
        for toast in reversed(self._toasts):
            toast.adjustSize()
            h = max(toast.minimumHeight(), toast.sizeHint().height())
            y -= h
            x = max(self.MARGIN, parent.width() - toast.width() - self.MARGIN)
            toast.move(x, max(self.MARGIN, y))
            y -= self.SPACING


# ---------------------------------------------------------------------------
# Cyber SOC Unified Components
# ---------------------------------------------------------------------------

class SeverityBadge(QLabel):
    """Specialized badge for severity levels with consistent coloring."""

    SEVERITY_LEVELS = {
        "Critical": ("Critical", "critical", theme.RED),
        "High": ("High", "high", theme.ORANGE),
        "Medium": ("Medium", "medium", theme.AMBER),
        "Low": ("Low", "low", "#4DA6FF"),
        "Informational": ("Info", "info", theme.GRAY_5),
    }

    def __init__(self, severity: str = "Informational", parent=None):
        super().__init__(parent)
        self.setProperty("badge", "true")
        self.setMaximumHeight(30)
        self.set_severity(severity)

    def set_severity(self, severity: str) -> None:
        """Set severity and update appearance."""
        if severity in self.SEVERITY_LEVELS:
            label, level, color = self.SEVERITY_LEVELS[severity]
        else:
            label, level, color = severity, "info", theme.GRAY_5
        self.setText(label)
        self.setProperty("level", level)
        _repolish(self)


class StatusBadge(QLabel):
    """Badge for operational status (idle, running, completed, failed, cancelled)."""

    STATUS_LEVELS = {
        "idle": ("Idle", "idle", theme.GRAY_5),
        "running": ("Running", "busy", theme.ACCENT),
        "completed": ("Completed", "ok", theme.GREEN),
        "failed": ("Failed", "error", theme.RED),
        "cancelled": ("Cancelled", "warn", theme.AMBER),
        "pending": ("Pending", "warn", theme.AMBER),
        "verified": ("Verified", "ok", theme.GREEN),
        "warning": ("Warning", "warn", theme.AMBER),
    }

    def __init__(self, status: str = "idle", parent=None):
        super().__init__(parent)
        self.setProperty("badge", "true")
        self.setMaximumHeight(30)
        self.set_status(status)

    def set_status(self, status: str) -> None:
        if status in self.STATUS_LEVELS:
            label, level, color = self.STATUS_LEVELS[status]
        else:
            label, level, color = status.capitalize(), "idle", theme.GRAY_5
        self.setText(label)
        self.setProperty("level", level)
        _repolish(self)


class CyberTableView(QTableWidget):
    """Unified cyber-styled table with severity coloring, sorting, and filtering support."""

    def __init__(self, headers: list[str], parent=None):
        super().__init__(0, len(headers), parent)
        self.setHorizontalHeaderLabels(headers)
        self.verticalHeader().setVisible(False)
        self.verticalHeader().setDefaultSectionSize(30)
        self.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.setShowGrid(False)
        self.setWordWrap(False)
        self.setSortingEnabled(True)
        self.setAlternatingRowColors(True)
        self.setMinimumHeight(200)

        hdr = self.horizontalHeader()
        hdr.setHighlightSections(False)
        hdr.setStretchLastSection(False)

    def configure_columns(self, column_specs: list[dict] = None) -> None:
        """Configure column resize modes.

        Args:
            column_specs: List of dicts with keys: index, mode (ResizeToContents|Stretch|Fixed), width (for Fixed)
        """
        hdr = self.horizontalHeader()
        if column_specs:
            for spec in column_specs:
                idx = spec.get("index", 0)
                mode = spec.get("mode", QHeaderView.ResizeMode.ResizeToContents)
                hdr.setSectionResizeMode(idx, mode)
                if mode == QHeaderView.ResizeMode.Fixed and "width" in spec:
                    hdr.resizeSection(idx, spec["width"])
        else:
            # Default: first column ResizeToContents, last Stretch, others ResizeToContents
            if hdr.count() > 0:
                hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
                for i in range(1, hdr.count() - 1):
                    hdr.setSectionResizeMode(i, QHeaderView.ResizeMode.ResizeToContents)
                hdr.setSectionResizeMode(hdr.count() - 1, QHeaderView.ResizeMode.Stretch)

    def set_severity_item(self, row: int, col: int, severity: str) -> QTableWidgetItem:
        """Set a table item with severity-based coloring."""
        item = QTableWidgetItem(severity)
        sev_colors = {
            "Critical": theme.RED,
            "High": theme.ORANGE,
            "Medium": theme.AMBER,
            "Low": "#4DA6FF",
            "Informational": theme.GRAY_5,
        }
        color = sev_colors.get(severity, theme.GRAY_6)
        item.setForeground(QColor(color))
        item.setFont(QFont(theme.FONT_SANS, theme.FS_CAPTION, QFont.Weight.DemiBold))
        self.setItem(row, col, item)
        return item

    def set_status_item(self, row: int, col: int, status: str) -> QTableWidgetItem:
        """Set a table item with status-based coloring."""
        item = QTableWidgetItem(status)
        status_colors = {
            "Completed": theme.GREEN,
            "Running": theme.ACCENT,
            "Failed": theme.RED,
            "Cancelled": theme.AMBER,
            "Pending": theme.AMBER,
            "Idle": theme.GRAY_5,
        }
        color = status_colors.get(status, theme.GRAY_6)
        item.setForeground(QColor(color))
        self.setItem(row, col, item)
        return item


class CyberTreeWidget(QTreeWidget):
    """Unified cyber-styled tree widget with group headers and color coding."""

    def __init__(self, headers: list[str], parent=None):
        super().__init__(parent)
        self.setHeaderLabels(headers)
        self.setAlternatingRowColors(True)
        self.setMinimumHeight(200)
        self.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        # QTreeWidget doesn't have setShowGrid; we style via stylesheet

        hdr = self.header()
        hdr.setHighlightSections(False)
        hdr.setStretchLastSection(False)

    def add_group(self, title: str, count: int, color: str = theme.ACCENT) -> QTreeWidgetItem:
        """Add a group header item with count and color."""
        group = QTreeWidgetItem(self, [f"{title} ({count})", "", "", "", ""])
        bold_font = QFont(group.font(0))
        bold_font.setBold(True)
        group.setFont(0, bold_font)
        group.setForeground(0, QColor(color))
        group.setExpanded(True)
        return group

    def add_child(self, parent: QTreeWidgetItem, columns: list[str],
                  color: str = None, user_data: any = None) -> QTreeWidgetItem:
        """Add a child item to a group."""
        child = QTreeWidgetItem(parent, columns)
        if color:
            for i in range(min(len(columns), child.columnCount())):
                child.setForeground(i, QColor(color))
        if user_data is not None:
            child.setData(0, Qt.ItemDataRole.UserRole, user_data)
        return child


class CyberComboBox(QComboBox):
    """Styled combo box with consistent cyber theme."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setMinimumHeight(32)


class CyberSpinBox(QSpinBox):
    """Styled spin box with consistent cyber theme."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setMinimumHeight(32)


class CyberDateEdit(QDateTimeEdit):
    """Styled date/time edit with consistent cyber theme."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setMinimumHeight(32)
        self.setCalendarPopup(True)
        self.setDisplayFormat("yyyy-MM-dd HH:mm")


class CyberLineEdit(QLineEdit):
    """Styled line edit with consistent cyber theme."""

    def __init__(self, placeholder: str = "", parent=None):
        super().__init__(parent)
        if placeholder:
            self.setPlaceholderText(placeholder)
        self.setClearButtonEnabled(True)
        self.setMinimumHeight(32)


class CyberFormField(QWidget):
    """Labeled form field with consistent spacing and styling."""

    def __init__(self, label: str, widget: QWidget, parent=None):
        super().__init__(parent)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(theme.SP_3)

        lbl = QLabel(label)
        lbl.setObjectName("Muted")
        lbl.setFixedWidth(140)
        layout.addWidget(lbl)
        layout.addWidget(widget, 1)


class CyberCard(QFrame):
    """Elevated card panel variant."""

    def __init__(self, title: str = "", parent=None):
        super().__init__(parent)
        self.setObjectName("Panel")
        self.setProperty("elevated", "true")

        layout = QVBoxLayout(self)
        layout.setContentsMargins(theme.SP_4, theme.SP_4, theme.SP_4, theme.SP_4)
        layout.setSpacing(theme.SP_3)

        if title:
            self.title_label = QLabel(title)
            self.title_label.setObjectName("PanelTitle")
            layout.addWidget(self.title_label)

        self.body = QVBoxLayout()
        self.body.setSpacing(theme.SP_3)
        layout.addLayout(self.body, 1)

    def add_widget(self, widget: QWidget) -> None:
        self.body.addWidget(widget)

    def add_layout(self, layout: QVBoxLayout) -> None:
        self.body.addLayout(layout)


class CyberTabs(MotionTabs):
    """Styled tab widget with cyber theme."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setDocumentMode(False)


class CyberDialog(QDialog):
    """Base dialog with consistent cyber styling."""

    def __init__(self, title: str = "", parent=None, minimum_width: int = 440):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.setModal(True)
        self.setMinimumWidth(minimum_width)

        self.root_layout = QVBoxLayout(self)
        self.root_layout.setContentsMargins(theme.SP_6, theme.SP_6, theme.SP_6, theme.SP_6)
        self.root_layout.setSpacing(theme.SP_4)

    def add_header(self, text: str) -> QLabel:
        hdr = QLabel(text)
        hdr.setObjectName("PanelTitle")
        self.root_layout.addWidget(hdr)
        return hdr

    def add_button_row(self, buttons: list[tuple[str, str, callable]],
                       stretch_first: bool = True) -> QHBoxLayout:
        """Add a row of buttons.

        Args:
            buttons: List of (text, variant, callback) tuples
            stretch_first: Whether to add stretch before buttons
        """
        btns = QHBoxLayout()
        btns.setSpacing(theme.SP_2)
        if stretch_first:
            btns.addStretch(1)
        for text, variant, callback in buttons:
            btn = Button(text, variant)
            btn.clicked.connect(callback)
            btns.addWidget(btn)
        self.root_layout.addLayout(btns)
        return btns