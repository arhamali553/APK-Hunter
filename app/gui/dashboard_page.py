"""Dashboard screen: staggered Bento layout."""
from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QApplication, QFrame, QGridLayout, QHBoxLayout, QLabel,
    QProgressBar, QScrollArea, QVBoxLayout, QWidget
)

from app.core import theme
from app.core.tools import check_tools
from app.gui.components import (
    Badge, BentoPanel, Button, DataTable, EmptyState, MetricTile,
    NoticeLabel, ProgressPanel
)

SEVERITIES = [
    ("Critical", "critical"),
    ("High", "high"),
    ("Medium", "medium"),
    ("Low", "low"),
    ("Informational", "info"),
]


class DashboardPage(QWidget):
    browse_requested = Signal()
    reset_requested = Signal()
    scan_requested = Signal(str)

    def __init__(self, parent=None):
        super().__init__(parent)
        self._has_apk = False
        self._hash_ready = False
        self._busy = False
        self._hash = ""

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        outer.addWidget(scroll)

        canvas = QWidget()
        canvas.setObjectName("Canvas")
        scroll.setWidget(canvas)

        columns = QHBoxLayout(canvas)
        columns.setContentsMargins(theme.SP_6, theme.SP_6, theme.SP_6, theme.SP_6)
        columns.setSpacing(theme.SP_4)

        left = QVBoxLayout()
        left.setSpacing(theme.SP_4)
        right = QVBoxLayout()
        right.setSpacing(theme.SP_4)
        columns.addLayout(left, 3)
        columns.addLayout(right, 2)

        left.addWidget(self._build_overview())
        left.addWidget(self._build_workspace())
        left.addWidget(self._build_activity())
        left.addStretch(1)

        right.addWidget(self._build_severity())
        self.progress = ProgressPanel()
        right.addWidget(self.progress)
        right.addWidget(self._build_tools())
        right.addStretch(1)

        self.refresh_tools()
        self._update_buttons()

    # ---------- panels ----------
    def _build_overview(self):
        panel = BentoPanel("Security Overview")
        row = QHBoxLayout()
        row.setSpacing(theme.SP_4)

        self.tile_apk = MetricTile("APK loaded", "0", divider=False)
        self.tile_scans = MetricTile("Scans completed", "0")
        self.tile_findings = MetricTile("Total findings", "0")
        self.tile_high = MetricTile("Critical / High", "0")

        for tile in (self.tile_apk, self.tile_scans,
                     self.tile_findings, self.tile_high):
            row.addWidget(tile, 1)
        panel.body.addLayout(row)
        return panel

    def _build_workspace(self):
        panel = BentoPanel("APK Analysis Workspace")

        self.empty = EmptyState(
            "No APK selected",
            "Select an .apk file to begin analysis.",
        )
        panel.body.addWidget(self.empty)

        self.info = QWidget()
        grid = QGridLayout(self.info)
        grid.setContentsMargins(0, 0, 0, 0)
        grid.setHorizontalSpacing(theme.SP_4)
        grid.setVerticalSpacing(theme.SP_2)

        self.name_value = QLabel()
        self.name_value.setWordWrap(True)
        self.size_value = QLabel()
        self.hash_value = QLabel()
        self.hash_value.setObjectName("Mono")
        self.hash_value.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
        )

        rows = [("File name", self.name_value),
                ("Size", self.size_value),
                ("SHA-256", self.hash_value)]
        for index, (caption, widget) in enumerate(rows):
            label = QLabel(caption)
            label.setObjectName("Muted")
            grid.addWidget(label, index, 0, Qt.AlignmentFlag.AlignTop)
            grid.addWidget(widget, index, 1)
        grid.setColumnStretch(1, 1)
        panel.body.addWidget(self.info)
        self.info.hide()

        self.error = NoticeLabel()
        panel.body.addWidget(self.error)

        actions = QHBoxLayout()
        actions.setSpacing(theme.SP_2)

        self.browse_button = Button("Browse APK", "default", "upload")
        self.browse_button.clicked.connect(lambda _=False: self.browse_requested.emit())
        self.reset_button = Button("Reset", "ghost", "close")
        self.reset_button.clicked.connect(lambda _=False: self.reset_requested.emit())
        self.copy_button = Button("Copy SHA-256", "ghost", "copy")
        self.copy_button.clicked.connect(self._copy_hash)

        self.quick_button = Button("Quick Scan", "default", "play")
        self.quick_button.clicked.connect(
            lambda _=False: self.scan_requested.emit("Quick Scan")
        )
        self.full_button = Button("Full Scan", "primary", "play")
        self.full_button.clicked.connect(
            lambda _=False: self.scan_requested.emit("Full Scan")
        )

        actions.addWidget(self.browse_button)
        actions.addWidget(self.reset_button)
        actions.addWidget(self.copy_button)
        actions.addStretch(1)
        actions.addWidget(self.quick_button)
        actions.addWidget(self.full_button)
        panel.body.addLayout(actions)
        return panel

    def _build_activity(self):
        panel = BentoPanel("Recent Scan Activity")
        self.history_empty = EmptyState(
            "No scans yet", "Completed scans will be listed here."
        )
        self.history_table = DataTable(
            ["Time", "APK", "Mode", "Findings", "Status"]
        )
        self.history_table.setMinimumHeight(160)
        self.history_table.hide()
        panel.body.addWidget(self.history_empty)
        panel.body.addWidget(self.history_table)
        return panel

    def _build_severity(self):
        panel = BentoPanel("Severity Distribution")
        self._sev_bars = {}
        self._sev_counts = {}

        for name, key in SEVERITIES:
            row = QHBoxLayout()
            row.setSpacing(theme.SP_3)

            label = QLabel(name)
            label.setFixedWidth(100)

            bar = QProgressBar()
            bar.setRange(0, 1)
            bar.setValue(0)
            bar.setTextVisible(False)
            bar.setProperty("level", key)

            count = QLabel("0")
            count.setFixedWidth(32)
            count.setAlignment(Qt.AlignmentFlag.AlignRight)

            row.addWidget(label)
            row.addWidget(bar, 1)
            row.addWidget(count)
            panel.body.addLayout(row)

            self._sev_bars[key] = bar
            self._sev_counts[key] = count

        self.sev_hint = QLabel("No scan results yet.")
        self.sev_hint.setObjectName("Muted")
        panel.body.addWidget(self.sev_hint)
        return panel

    def _build_tools(self):
        panel = BentoPanel("Analysis Tools Status")
        refresh = Button("Refresh", "ghost")
        refresh.clicked.connect(lambda _=False: self.refresh_tools())
        panel.add_header_widget(refresh)

        self.tools_layout = QVBoxLayout()
        self.tools_layout.setSpacing(theme.SP_2)
        panel.body.addLayout(self.tools_layout)
        return panel

    # ---------- public API ----------
    def set_apk(self, name, size_text):
        self._has_apk = True
        self._hash_ready = False
        self._hash = ""
        self.name_value.setText(name)
        self.size_value.setText(size_text)
        self.hash_value.setText("Calculating...")
        self.empty.hide()
        self.info.show()
        self.error.clear_notice()
        self.browse_button.setText("Replace APK")
        self.tile_apk.set_value(1)
        self._update_buttons()

    def set_hash(self, digest):
        self._hash = digest
        self._hash_ready = True
        self.hash_value.setText(f"{digest[:32]}\n{digest[32:]}")
        self._update_buttons()

    def clear_apk(self):
        self._has_apk = False
        self._hash_ready = False
        self._hash = ""
        self.info.hide()
        self.empty.show()
        self.error.clear_notice()
        self.browse_button.setText("Browse APK")
        self.tile_apk.set_value(0)
        self._update_buttons()

    def show_error(self, message):
        self.error.show_notice(message, "error")

    def set_busy(self, busy):
        self._busy = busy
        self._update_buttons()

    def set_severity_counts(self, counts):
        total = sum(counts.get(key, 0) for _, key in SEVERITIES)
        for _, key in SEVERITIES:
            value = counts.get(key, 0)
            self._sev_bars[key].setRange(0, max(total, 1))
            self._sev_bars[key].setValue(value)
            self._sev_counts[key].setText(str(value))
        self.sev_hint.setVisible(total == 0)

    def set_history(self, rows):
        if rows:
            self.history_table.set_rows(rows)
            self.history_empty.hide()
            self.history_table.show()
        else:
            self.history_table.hide()
            self.history_empty.show()

    def refresh_tools(self):
        while self.tools_layout.count():
            item = self.tools_layout.takeAt(0)
            if item.widget():
                item.widget().deleteLater()

        for tool in check_tools():
            row = QWidget()
            row_layout = QHBoxLayout(row)
            row_layout.setContentsMargins(0, 0, 0, 0)
            name = QLabel(tool.name)
            badge = Badge(tool.label, "ok" if tool.available else "warn")
            row.setToolTip(tool.detail)
            row_layout.addWidget(name)
            row_layout.addStretch(1)
            row_layout.addWidget(badge)
            self.tools_layout.addWidget(row)

    # ---------- internals ----------
    def _copy_hash(self):
        if self._hash:
            QApplication.clipboard().setText(self._hash)

    def _update_buttons(self):
        idle = not self._busy
        self.browse_button.setEnabled(idle)
        self.reset_button.setEnabled(idle and self._has_apk)
        self.copy_button.setEnabled(self._hash_ready)
        self.copy_button.setVisible(self._has_apk)
        self.reset_button.setVisible(self._has_apk)
        self.quick_button.setEnabled(idle and self._hash_ready)
        self.full_button.setEnabled(idle and self._hash_ready)