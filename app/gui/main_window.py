"""
APK Hunter — Main Window (upgraded).

This is the complete main window implementation. It wires together:
  - The existing theme, component, and icon systems (unchanged)
  - The new scan engine (quick_scan / standard_scan / deep_scan)
  - The new ScanWorker and HashWorker (background threads)
  - The new scan cache
  - Scan mode selector (Quick / Standard / Deep)
  - Live progress display
  - Live findings table (populated as scan completes)
  - Performance breakdown panel
  - Scan summary panel
  - Working CSV export (preserved from original)
  - Working PDF export using ReportLab (new, was stub before)
  - Cancellation support

Design: preserved dark neutral theme, amber accent, no decorative changes.
"""


from __future__ import annotations

import csv
import datetime
import os
import time

from PySide6.QtCore import (
    QModelIndex, QSettings, Qt, QThread, QTimer, QUrl, Signal, Slot
)

from PySide6.QtGui import QDesktopServices, QKeySequence, QShortcut

from PySide6.QtWidgets import (
    QApplication, QButtonGroup, QFileDialog, QFrame, QGridLayout,
    QHBoxLayout, QLabel, QLineEdit, QMainWindow, QMenu, QMessageBox,
    QPlainTextEdit, QProgressBar, QPushButton, QScrollArea,
    QStackedWidget, QTextEdit, QVBoxLayout, QWidget
)

from app.gui.motion import DropOutline, MotionTabs, RowMotion
from app.core import theme
from app.core.theme import build_stylesheet, load_fonts
from app.core.file_utils import (
    classify_file,
    format_size,
    validate_apk,
    validate_project_archive,
    validate_upload,
    get_archive_symlinks,
    SUPPORTED_EXTENSIONS,
    SPECIAL_FILENAMES,
)
from app.core.tools import check_tools

from app.gui.workers import ExportWorker, HashWorker, ScanWorker
from app.gui.project_worker import ProjectScanWorker
from app.gui.source_backend_worker import SourceBackendScanWorker

from app.gui.components import (
    Badge, BentoPanel, Button, EmptyState, NoticeLabel,
    Sidebar, StatusIndicator, ToastManager, TopBar, repolish,
    SeverityBadge, StatusBadge, CyberTableView, CyberComboBox,
    CyberSpinBox, CyberDateEdit, CyberLineEdit, CyberFormField,
    CyberCard, CyberTabs
)
from app.gui.findings_view import (
    FindingDetailsDialog, FindingsFilterProxyModel,
    FindingsTableModel, FindingsTableView, is_finding_false_positive,
)
from app.gui.workspace_panels import (
    CollapsibleScanLogPanel, ManifestViewerPanel, PermissionAnalysisPanel,
    extract_manifest_summary,
)
from app.gui.audit_view import AuditView
from app.gui.command_palette import CommandPaletteDialog, PaletteCommand
from app.gui.cyber_widgets import AnimatedStackedWidget
from app.gui.dashboard_view import DashboardView
from app.gui.governance_dashboard import GovernanceDashboard
from app.gui.history_view import ScanHistoryView
from app.gui.learning_view import SecurityLearningView
from app.gui.policy_view import PolicyView
from app.gui.radar_widget import ScanningRadarWidget
from app.gui.regression_view import RegressionView
from app.gui.remediation_view import RemediationView
from app.gui.report_dialog import ReportConfigDialog
from app.gui.reports_view import ReportsView
from app.gui.risk_prioritization_view import RiskPrioritizationView
from app.gui.sbom_view import SBOMView
from app.gui.security_graph_view import SecurityGraphView
from app.gui.settings_view import SettingsView
from app.gui.virus_scanner_view import VirusScannerView
from app.gui.protection_center_view import ProtectionCenterView
from app.gui.workspace_view import WorkspaceView
from app.core.reporting import ReportConfig, export_report
from app.core.scan_history import (
    DEFAULT_MAX_HISTORY,
    apply_history_retention,
    clear_scan_history,
    delete_scan_record,
    load_scan_history,
    record_completed_scan,
)
from app.core.project_metadata import get_project_metadata
from app.core.policy import get_active_policy, set_active_policy
from app.core.audit import (
    log_export_report,
    log_fp_toggled,
    log_policy_activated,
    log_policy_changed,
    log_policy_created,
    log_scan_cancelled,
    log_scan_completed,
    log_scan_failed,
    log_scan_started,
    log_settings_changed,
    log_workspace_created,
    log_workspace_switched,
)
from app.core.workspace import (
    filter_history_by_workspace,
    get_active_workspace,
    list_workspaces,
    set_active_workspace,
)
from app.core.file_utils import get_archive_symlinks

from app.gui.icons import make_icon



# ---------------------------------------------------------------------------
# Scan mode definitions
# ---------------------------------------------------------------------------

_SEVERITIES_DISPLAY = [
    ("Critical", "critical"),
    ("High", "high"),
    ("Medium", "medium"),
    ("Low", "low"),
    ("Informational", "info"),
]

_SCAN_MODES = [
    (
        "Quick Scan",
        "Manifest + permissions + exported components only.\n"
        "No DEX analysis. Fast: typically < 5 seconds.",
    ),
    (
        "Standard Scan",
        "Quick Scan plus DEX string and API pattern analysis.\n"
        "Checks for hardcoded secrets, weak crypto, WebView issues.",
    ),
    (
        "Deep Scan",
        "Standard Scan plus reflection, dynamic loading, asset inspection,\n"
        "and additional code pattern analysis.",
    ),
]


# ---------------------------------------------------------------------------
# Main Window
# ---------------------------------------------------------------------------

class MainWindow(QMainWindow):

    _SETTINGS_ORG = "APKHunter"
    _SETTINGS_APP = "APKHunter"

    def __init__(self, settings: QSettings | None = None) -> None:
        super().__init__()

        load_fonts()
        self.setStyleSheet(build_stylesheet())

        self.setWindowTitle("APK Hunter | Android Security Analyzer")
        self.setMinimumSize(1180, 740)
        self.resize(1400, 880)

        # --- State ---
        self._apk_path: str | None = None
        self._project_path: str | None = None
        self._sha256: str | None = None
        self._hash_target_path: str | None = None
        self._apk_metadata: dict | None = None
        self._scan_results: dict | None = None
        self._scan_mode: str = "Quick Scan"
        self._scan_history: list[list] = []
        self._last_dir: str = ""
        self._settings = settings
        self._detail_dialog: FindingDetailsDialog | None = None
        self._active_apk_scan_id: str | None = None
        self._active_sb_scan_id: str | None = None
        self._last_reader_scan_id: str | None = None
        self._last_logged_status: str = ""
        self._shutting_down: bool = False
        self._default_export_dir: str = ""
        self._remember_last_dir: bool = True
        self._confirm_history_delete: bool = True
        self._history_retention: int = DEFAULT_MAX_HISTORY
        self._audit_logging_enabled: bool = True
        self._auto_policy_eval: bool = True
        self._pending_export_meta: dict | None = None

        # --- Thread handles (kept alive until finished) ---
        self._hash_thread: QThread | None = None
        self._hash_worker: HashWorker | None = None
        self._scan_thread: QThread | None = None
        self._scan_worker: ScanWorker | None = None
        self._export_thread: QThread | None = None
        self._export_worker: ExportWorker | None = None

        # Source / Backend Analysis state
        self._sb_project_path: str | None = None
        self._sb_file_paths: list[str] | None = None
        self._sb_scan_results: dict | None = None
        self._sb_scan_thread: QThread | None = None
        self._sb_scan_worker = None

        # --- Elapsed timer ---
        self._scan_start_time: float = 0.0
        self._elapsed_timer = QTimer(self)
        self._elapsed_timer.setInterval(500)
        self._elapsed_timer.timeout.connect(self._tick_elapsed)

        self._sb_scan_start_time: float = 0.0
        self._sb_elapsed_timer = QTimer(self)
        self._sb_elapsed_timer.setInterval(500)
        self._sb_elapsed_timer.timeout.connect(self._sb_tick_elapsed)

        # --- Enable drag-and-drop ---
        self.setAcceptDrops(True)

        self._setup_ui()

        # --- Toast manager ---
        self._toast = ToastManager(self)

        # --- Restore saved state ---
        self._restore_settings()
        self._refresh_history_and_dashboard()
        self._update_ui_state()

    # -----------------------------------------------------------------------
    # UI Construction
    # -----------------------------------------------------------------------

    def _setup_ui(self) -> None:
        central = QWidget()
        self.setCentralWidget(central)

        root = QHBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        # Sidebar
        self._sidebar = Sidebar()
        self._sidebar.page_selected.connect(self._on_page_selected)
        # Override the workspace change handler
        self._sidebar._on_workspace_changed = self._on_sidebar_workspace_changed
        # Connect create workspace request from sidebar combo
        self._sidebar.create_workspace_requested.connect(self._on_create_workspace_requested)
        root.addWidget(self._sidebar)

        # Workspace view (for full workspace management page)
        self._workspace_view = WorkspaceView()
        self._workspace_view.workspace_changed.connect(self._on_workspace_changed)
        self._workspace_view.workspace_created.connect(self._on_workspace_created)
        self._workspace_view.workspace_deleted.connect(self._on_workspace_deleted)

        # Main content area
        content_root = QVBoxLayout()
        content_root.setContentsMargins(0, 0, 0, 0)
        content_root.setSpacing(0)
        root.addLayout(content_root, 1)

        # Top bar
        self._topbar = TopBar()
        self._topbar.palette_requested.connect(self._shortcut_command_palette)
        self._topbar.settings_requested.connect(
            lambda: (self._sidebar.set_current(15), self._on_page_selected(15))
        )
        content_root.addWidget(self._topbar)

        # Stacked pages (reorganized 16-item navigation):
        # 0:  Dashboard
        # 1:  APK Analysis (includes Manifest Viewer & Permission Analysis tabs)
        # 2:  Source / Backend
        # 3:  Findings (Active Findings Explorer + Risk Prioritization)
        # 4:  Remediation Center
        # 5:  Security Learning
        # 6:  Analysis History
        # 7:  Security Graph
        # 8:  SBOM & Dependencies
        # 9:  Malware Analysis
        # 10: Security Regression
        # 11: Workspaces
        # 12: Reports
        # 13: Policies
        # 14: Audit & Governance
        # 15: Settings
        self._pages = AnimatedStackedWidget()
        content_root.addWidget(self._pages, 1)

        self._dashboard_view = DashboardView()
        self._dashboard_view.open_workspace_requested.connect(self._navigate_to_workspace)
        self._dashboard_view.open_history_requested.connect(self._navigate_to_history)
        self._dashboard_view.severity_filter_requested.connect(self._open_findings_for_severity)
        self._dashboard_view.open_scan_requested.connect(self._restore_scan_from_history)
        self._pages.addWidget(self._dashboard_view)  # Dashboard

        # Workspace management page
        self._pages.addWidget(self._workspace_view)

        # Page scroll area (APK Analysis Workspace)
        self._scroll = QScrollArea()
        self._scroll.setWidgetResizable(True)
        self._scroll.setFrameShape(QFrame.Shape.NoFrame)
        self._scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self._pages.addWidget(self._scroll)

        self._history_view = ScanHistoryView(
            confirm_fn=lambda: self._confirm_history_delete
        )
        self._history_view.open_scan_requested.connect(self._restore_scan_from_history)
        self._history_view.export_scan_requested.connect(self._export_history_scan)
        self._history_exit = RowMotion(self._history_view._table)
        self._history_view.delete_scan_requested.connect(self._delete_history_record)
        self._history_view.clear_history_requested.connect(self._clear_all_history)
        self._pages.addWidget(self._history_view)

        # Source / Backend Analysis page
        self._source_backend_page = self._build_source_backend_page()
        self._pages.addWidget(self._source_backend_page)

        # Findings Hub page (Active Findings + Risk Prioritization)
        self._risk_view = RiskPrioritizationView()
        self._risk_view.finding_selected.connect(self._open_risk_finding_context)
        self._findings_hub_page = self._build_findings_hub_page()
        self._pages.addWidget(self._findings_hub_page)

        # Security Learning & Remediation pages
        self._remediation_view = RemediationView()
        self._pages.addWidget(self._remediation_view)
        self._learning_view = SecurityLearningView()
        self._learning_view.open_remediation_requested.connect(self._open_finding_in_remediation_center)
        self._pages.addWidget(self._learning_view)

        # Policy Management page
        self._policy_view = PolicyView()
        self._policy_view.policy_changed.connect(self._on_policy_changed)
        self._policy_view.policy_created.connect(self._on_policy_created_audit)
        self._policy_view.policy_edited.connect(self._on_policy_edited_audit)
        self._pages.addWidget(self._policy_view)

        # Combined Audit & Governance page (preserves both AuditView and GovernanceDashboard)
        self._audit_view = AuditView()
        self._governance_dashboard = GovernanceDashboard()
        self._governance_dashboard.refresh_requested.connect(
            self._on_governance_refresh_requested,
            Qt.ConnectionType.UniqueConnection,
        )
        self._audit_governance_page = self._build_audit_governance_page()
        self._pages.addWidget(self._audit_governance_page)

        # Project Management Reports page
        self._reports_view = ReportsView()
        self._reports_view.export_requested.connect(self._export_from_reports_view)
        self._pages.addWidget(self._reports_view)

        self._settings_view = SettingsView()
        self._settings_view.settings_applied.connect(self._on_settings_applied)
        self._pages.addWidget(self._settings_view)

        # Security Intelligence pages
        self._security_graph_view = SecurityGraphView()
        self._pages.addWidget(self._security_graph_view)
        self._regression_view = RegressionView()
        self._pages.addWidget(self._regression_view)
        self._sbom_view = SBOMView()
        self._pages.addWidget(self._sbom_view)
        self._virus_scanner_view = VirusScannerView()
        self._pages.addWidget(self._virus_scanner_view)
        self._protection_center_view = ProtectionCenterView()
        self._pages.addWidget(self._protection_center_view)
        self._virus_scanner_view.open_protection_center_requested.connect(
            lambda: (self._sidebar.set_current(16), self._on_page_selected(16))
        )
        self._protection_center_view.open_legacy_malware_requested.connect(
            lambda: (self._sidebar.set_current(9), self._on_page_selected(9))
        )

        # Default to APK Analysis so existing workspace panels are active immediately
        self._pages.setCurrentWidget(self._scroll)
        self._sidebar.set_current(1)
        self._topbar.set_title("APK Analysis")

        # Initialize workspace selector in sidebar
        self._refresh_workspace_selector()

        page = QWidget()
        page.setObjectName("Canvas")
        self._scroll.setWidget(page)

        columns = QHBoxLayout(page)
        columns.setContentsMargins(theme.SP_6, theme.SP_6, theme.SP_6, theme.SP_6)
        columns.setSpacing(theme.SP_4)

        left = QVBoxLayout()
        left.setSpacing(theme.SP_4)
        right = QVBoxLayout()
        right.setSpacing(theme.SP_4)
        columns.addLayout(left, 3)
        columns.addLayout(right, 2)

        # --- Left column ---
        left.addWidget(self._build_workspace_panel())
        left.addWidget(self._build_findings_panel())
        left.addWidget(self._build_apk_inspector_panel())
        left.addStretch(1)

        # --- Right column ---
        right.addWidget(self._build_scan_control_panel())
        right.addWidget(self._build_progress_panel())
        right.addWidget(self._build_scan_log_panel())
        right.addWidget(self._build_summary_panel())
        right.addWidget(self._build_tools_panel())
        right.addStretch(1)

        self._refresh_tools()
        self._setup_shortcuts()
        self._update_ui_state()

    def _build_workspace_panel(self) -> QFrame:
        panel = BentoPanel("APK Analysis Workspace")
        self._ws_panel = panel
        panel.setProperty("dragActive", "false")

        # Enable drag and drop on the panel
        panel.setAcceptDrops(True)
        self._drop_outline = DropOutline(panel)
        panel.dragEnterEvent = self._ws_drag_enter
        panel.dragLeaveEvent = self._ws_drag_leave
        panel.dropEvent = self._ws_drop

        # Empty state with drag-and-drop visual
        self._ws_empty = EmptyState(
            "No input file selected",
            "Drag & drop an .apk or project .zip file (up to 2 GB) here, or browse to begin analysis.",
            artwork=True,
        )
        self._ws_empty.setProperty("dropTarget", "true")
        panel.body.addWidget(self._ws_empty)

        # APK / project info grid
        self._ws_info = QWidget()
        grid = QGridLayout(self._ws_info)
        grid.setContentsMargins(0, 0, 0, 0)
        grid.setHorizontalSpacing(theme.SP_4)
        grid.setVerticalSpacing(theme.SP_2)

        self._lbl_name = QLabel()
        self._lbl_name.setWordWrap(True)
        self._lbl_input_type = QLabel()
        self._lbl_size = QLabel()
        self._lbl_package = QLabel()
        self._lbl_version = QLabel()
        self._lbl_sdk = QLabel()
        self._lbl_hash = QLabel()
        self._lbl_hash.setObjectName("Mono")
        self._lbl_hash.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
        )

        rows = [
            ("File", self._lbl_name),
            ("Input Type", self._lbl_input_type),
            ("Size", self._lbl_size),
            ("Package", self._lbl_package),
            ("Version", self._lbl_version),
            ("SDK", self._lbl_sdk),
            ("SHA-256", self._lbl_hash),
        ]
        for i, (caption, widget) in enumerate(rows):
            lbl = QLabel(caption)
            lbl.setObjectName("Muted")
            grid.addWidget(lbl, i, 0, Qt.AlignmentFlag.AlignTop)
            grid.addWidget(widget, i, 1)
        grid.setColumnStretch(1, 1)
        panel.body.addWidget(self._ws_info)
        self._ws_info.hide()

        # Error notice
        self._ws_error = NoticeLabel()
        panel.body.addWidget(self._ws_error)

        # File processing / SHA-256 progress row (for large APKs up to 2 GB)
        self._ws_hash_row = QWidget()
        hash_row_lay = QHBoxLayout(self._ws_hash_row)
        hash_row_lay.setContentsMargins(0, 0, 0, 0)
        hash_row_lay.setSpacing(theme.SP_2)
        self._ws_hash_progress = QProgressBar()
        self._ws_hash_progress.setRange(0, 100)
        self._ws_hash_progress.setValue(0)
        self._ws_hash_progress.setFixedHeight(8)
        self._ws_hash_progress.setTextVisible(False)
        self._btn_cancel_hash = Button("Cancel", "danger", "close")
        self._btn_cancel_hash.clicked.connect(self._cancel_hash_worker)
        hash_row_lay.addWidget(self._ws_hash_progress, 1)
        hash_row_lay.addWidget(self._btn_cancel_hash)
        self._ws_hash_row.hide()
        panel.body.addWidget(self._ws_hash_row)

        # Cache badge
        self._cache_badge = QLabel()
        self._cache_badge.setObjectName("Muted")
        self._cache_badge.hide()
        panel.body.addWidget(self._cache_badge)

        # Action buttons
        actions = QHBoxLayout()
        actions.setSpacing(theme.SP_2)

        self._btn_browse = Button("Browse APK", "primary", "upload")
        self._btn_browse.clicked.connect(self._on_browse)
        self._btn_reset = Button("Reset", "ghost", "close")
        self._btn_reset.clicked.connect(self._on_reset)
        self._btn_copy_hash = Button("Copy SHA-256", "ghost", "copy")
        self._btn_copy_hash.clicked.connect(self._copy_hash)

        actions.addWidget(self._btn_browse)
        actions.addWidget(self._btn_reset)
        actions.addWidget(self._btn_copy_hash)
        actions.addStretch(1)
        panel.body.addLayout(actions)

        return panel

    def _ws_drag_enter(self, event) -> None:
        """Handle drag enter for visual feedback."""
        if event.mimeData().hasUrls():
            event.acceptProposedAction()
            self._drop_outline.active(True)
            self._ws_panel.setProperty("dragActive", "true")
            repolish(self._ws_panel)
            self._ws_empty.setProperty("dropTarget", "active")
            repolish(self._ws_empty)

    def _ws_drag_leave(self, event) -> None:
        """Handle drag leave."""
        self._drop_outline.active(False)
        self._ws_panel.setProperty("dragActive", "false")
        repolish(self._ws_panel)
        self._ws_empty.setProperty("dropTarget", "true")
        repolish(self._ws_empty)

    def _ws_drop(self, event) -> None:
        """Handle file drop."""
        self._drop_outline.active(False)
        self._ws_panel.setProperty("dragActive", "false")
        repolish(self._ws_panel)
        self._ws_empty.setProperty("dropTarget", "true")
        repolish(self._ws_empty)

        urls = event.mimeData().urls()
        if urls:
            path = urls[0].toLocalFile()
            if path:
                self._navigate_to_workspace()
                self._validate_and_load_file(path, from_drop=True)

    def _build_scan_control_panel(self) -> QFrame:
        panel = BentoPanel("Scan Controls")

        # Mode selector
        mode_lbl = QLabel("Analysis Mode")
        mode_lbl.setObjectName("Muted")
        panel.body.addWidget(mode_lbl)

        self._mode_group = QButtonGroup(self)
        self._mode_group.setExclusive(True)
        self._mode_desc = QLabel()
        self._mode_desc.setObjectName("Muted")
        self._mode_desc.setWordWrap(True)

        mode_hints = {
            0: "Select & run Quick Scan (F5)",
            1: "Select Standard Scan",
            2: "Select & run Deep Scan (Ctrl+Shift+F5)",
        }
        mode_icons = ["play", "scanner", "shield"]  # icons for Quick, Standard, Deep
        for i, (name, desc) in enumerate(_SCAN_MODES):
            btn = Button(name, "nav", mode_icons[i])
            btn.setCheckable(True)
            if i in mode_hints:
                btn.setToolTip(mode_hints[i])
            self._mode_group.addButton(btn, i)
            panel.body.addWidget(btn)

        self._mode_group.buttons()[0].setChecked(True)
        self._scan_mode = _SCAN_MODES[0][0]
        self._mode_desc.setText(_SCAN_MODES[0][1])
        self._mode_group.idClicked.connect(self._on_mode_changed)
        panel.body.addWidget(self._mode_desc)

        # Divider
        div = QFrame()
        div.setObjectName("Divider")
        div.setFrameShape(QFrame.Shape.HLine)
        panel.body.addWidget(div)

        # Scan action buttons
        btns = QHBoxLayout()
        btns.setSpacing(theme.SP_2)

        self._btn_start = Button("Start Scan", "primary", "play")
        self._btn_start.clicked.connect(self._on_start_scan)
        self._btn_cancel = Button("Cancel", "ghost", "close")
        self._btn_cancel.clicked.connect(self._on_cancel)

        btns.addWidget(self._btn_start)
        btns.addWidget(self._btn_cancel)
        btns.addStretch(1)
        panel.body.addLayout(btns)

        # Export buttons
        export_row = QHBoxLayout()
        export_row.setSpacing(theme.SP_2)
        self._btn_export_report = Button("Export Report...", "default", "report")
        self._btn_export_report.clicked.connect(lambda: self._export_report_dialog())
        self._btn_csv = Button("Export CSV", "ghost")
        self._btn_csv.clicked.connect(self._export_csv)
        self._btn_pdf = Button("Export PDF", "ghost")
        self._btn_pdf.clicked.connect(self._export_pdf)
        export_row.addWidget(self._btn_export_report)
        export_row.addWidget(self._btn_csv)
        export_row.addWidget(self._btn_pdf)
        export_row.addStretch(1)
        panel.body.addLayout(export_row)

        return panel

    def _build_progress_panel(self) -> QFrame:
        panel = BentoPanel("Scan Progress")

        self._prog_status = StatusIndicator("Idle", "idle")
        panel.add_header_widget(self._prog_status)

        self._prog_stage = QLabel("No scan running.")
        self._prog_stage.setObjectName("Muted")
        panel.body.addWidget(self._prog_stage)

        self._prog_bar = QProgressBar()
        self._prog_bar.setRange(0, 100)
        self._prog_bar.setValue(0)
        self._prog_bar.setTextVisible(False)
        panel.body.addWidget(self._prog_bar)

        self._apk_radar = ScanningRadarWidget("APK SCANNING RADAR")
        self._apk_radar.cancel_requested.connect(self._on_cancel)
        panel.body.addWidget(self._apk_radar)

        # Detail row: elapsed time
        detail = QHBoxLayout()
        detail.setSpacing(theme.SP_4)

        elapsed_lbl = QLabel("Elapsed")
        elapsed_lbl.setObjectName("Muted")
        self._prog_elapsed = QLabel("0.0s")
        self._prog_elapsed.setObjectName("Muted")

        detail.addWidget(elapsed_lbl)
        detail.addWidget(self._prog_elapsed)
        detail.addStretch(1)
        panel.body.addLayout(detail)

        self._prog_notice = NoticeLabel()
        panel.body.addWidget(self._prog_notice)

        return panel

    def _build_summary_panel(self) -> QFrame:
        panel = BentoPanel("Scan Summary")

        self._summary_empty = QLabel("No results yet.")
        self._summary_empty.setObjectName("Muted")
        panel.body.addWidget(self._summary_empty)

        self._summary_grid = QWidget()
        grid = QGridLayout(self._summary_grid)
        grid.setContentsMargins(0, 0, 0, 0)
        grid.setHorizontalSpacing(theme.SP_4)
        grid.setVerticalSpacing(theme.SP_2)

        self._sum_labels: dict[str, QLabel] = {}
        rows = [
            ("Total findings", "total", None),
            ("Critical", "critical", "critical"),
            ("High", "high", "high"),
            ("Medium", "medium", "medium"),
            ("Low", "low", "low"),
            ("Informational", "info", "info"),
            ("Scan duration", "duration", None),
            ("Cache", "cache", None),
        ]
        for i, (caption, key, badge_level) in enumerate(rows):
            lbl = QLabel(caption)
            lbl.setObjectName("Muted")
            if badge_level:
                val = SeverityBadge(badge_level.capitalize())
                val.setText("—")
            else:
                val = QLabel("—")
            self._sum_labels[key] = val
            grid.addWidget(lbl, i, 0, Qt.AlignmentFlag.AlignTop)
            grid.addWidget(val, i, 1)
        grid.setColumnStretch(1, 1)

        panel.body.addWidget(self._summary_grid)
        self._summary_grid.hide()

        # Performance breakdown (timings)
        self._perf_lbl = QLabel("Analyzer Timings")
        self._perf_lbl.setObjectName("Muted")
        self._perf_detail = QLabel()
        self._perf_detail.setObjectName("Muted")
        self._perf_detail.setWordWrap(True)
        panel.body.addWidget(self._perf_lbl)
        panel.body.addWidget(self._perf_detail)
        self._perf_lbl.hide()
        self._perf_detail.hide()

        return panel

    def _build_findings_panel(self) -> QFrame:
        panel = BentoPanel("Security Findings")

        # Header count + Clear results
        hdr = QHBoxLayout()
        self._findings_count = QLabel("No results.")
        self._findings_count.setObjectName("Muted")
        hdr.addWidget(self._findings_count)
        hdr.addStretch(1)
        self._btn_findings_export = Button("Export Report...", "ghost", "report")
        self._btn_findings_export.setToolTip("Export findings in HTML, JSON, SARIF, PDF, or CSV")
        self._btn_findings_export.clicked.connect(lambda: self._export_report_dialog())
        hdr.addWidget(self._btn_findings_export)
        self._btn_clear = Button("Clear", "ghost")
        self._btn_clear.clicked.connect(self._clear_results)
        hdr.addWidget(self._btn_clear)
        panel.body.addLayout(hdr)

        # Search bar + clear-search action (Ctrl+F)
        search_row = QHBoxLayout()
        search_row.setSpacing(theme.SP_2)
        self._findings_search = QLineEdit()
        self._findings_search.setPlaceholderText(
            "Filter findings by title, description, severity, rule ID, file, or evidence (Ctrl+F)"
        )
        self._findings_search.setToolTip(
            "Search current findings without re-scanning (Ctrl+F)"
        )
        self._findings_search.setClearButtonEnabled(True)
        self._findings_search.textChanged.connect(self._on_search_changed)

        self._btn_clear_search = Button("Clear Search", "ghost")
        self._btn_clear_search.setToolTip("Clear findings search filter")
        self._btn_clear_search.setEnabled(False)
        self._btn_clear_search.clicked.connect(self._clear_search)

        search_row.addWidget(self._findings_search, 1)
        search_row.addWidget(self._btn_clear_search)
        panel.body.addLayout(search_row)

        # Model / Proxy / Table View
        self._findings_model = FindingsTableModel(self)
        self._findings_proxy = FindingsFilterProxyModel(self)
        self._findings_proxy.setSourceModel(self._findings_model)

        self._findings_table = FindingsTableView(self)
        self._findings_table.setModel(self._findings_proxy)
        self._findings_table.configure_columns()
        self._findings_table.doubleClicked.connect(self._show_finding_detail)
        self._findings_table.customContextMenuRequested.connect(self._on_findings_context_menu)
        panel.body.addWidget(self._findings_table)

        # Search empty state (shown only when scan has findings but filter matches none)
        self._search_empty = EmptyState(
            "No matching findings",
            "No findings match your current search filter.",
        )
        self._btn_empty_clear_search = Button("Clear Search", "default")
        self._btn_empty_clear_search.setToolTip("Reset search filter and show all findings")
        self._btn_empty_clear_search.clicked.connect(self._clear_search)
        self._search_empty.body.addSpacing(theme.SP_2)
        self._search_empty.body.addWidget(
            self._btn_empty_clear_search, 0, Qt.AlignmentFlag.AlignLeft
        )
        self._search_empty.hide()
        panel.body.addWidget(self._search_empty)

        hint = QLabel(
            "Double-click for Beginner Explanation, Remediation & Learning Mode | Right-click for False Positive status (Esc to close)."
        )
        hint.setObjectName("Muted")
        hint.setWordWrap(True)
        panel.body.addWidget(hint)

        ctx_note = QLabel(
            "Context Scope: APK static analysis inspects manifest, permissions, DEX indicators, and assets; "
            "it does not prove backend server or runtime security."
        )
        ctx_note.setObjectName("Muted")
        ctx_note.setWordWrap(True)
        panel.body.addWidget(ctx_note)

        return panel

    def _build_apk_inspector_panel(self) -> QFrame:
        panel = BentoPanel("APK Manifest & Permissions")
        self._inspector_tabs = MotionTabs()
        self._manifest_panel = ManifestViewerPanel()
        self._permission_panel = PermissionAnalysisPanel()
        self._inspector_tabs.addTab(self._manifest_panel, "Manifest Viewer")
        self._inspector_tabs.addTab(self._permission_panel, "Permission Analysis")
        panel.body.addWidget(self._inspector_tabs)
        return panel

    def _build_findings_hub_page(self) -> QWidget:
        """Unified Findings & Risk Prioritization page (reusing existing models & RiskPrioritizationView)."""
        container = QWidget()
        lay = QVBoxLayout(container)
        lay.setContentsMargins(theme.SP_4, theme.SP_4, theme.SP_4, theme.SP_4)
        lay.setSpacing(theme.SP_3)

        hdr = QHBoxLayout()
        tbox = QVBoxLayout()
        title = QLabel("Security Findings Explorer")
        title.setObjectName("PageTitle")
        self._hub_context_lbl = QLabel(
            "Inspect findings from your active APK or Source/Backend scan, or switch to Risk Prioritization."
        )
        self._hub_context_lbl.setObjectName("Muted")
        self._hub_context_lbl.setWordWrap(True)
        tbox.addWidget(title)
        tbox.addWidget(self._hub_context_lbl)
        hdr.addLayout(tbox, 1)

        btn_apk = Button("Open APK Analysis", "ghost", "scanner")
        btn_apk.clicked.connect(lambda: (self._sidebar.set_current(1), self._on_page_selected(1)))
        btn_sb = Button("Open Source / Backend", "ghost", "upload")
        btn_sb.clicked.connect(lambda: (self._sidebar.set_current(2), self._on_page_selected(2)))
        hdr.addWidget(btn_apk)
        hdr.addWidget(btn_sb)
        lay.addLayout(hdr)

        self._findings_hub_tabs = MotionTabs()

        # Tab 0: Active Scan Findings
        tab0 = QWidget()
        t0_lay = QVBoxLayout(tab0)
        t0_lay.setContentsMargins(theme.SP_2, theme.SP_2, theme.SP_2, theme.SP_2)
        t0_lay.setSpacing(theme.SP_2)

        search_row = QHBoxLayout()
        self._hub_findings_search = QLineEdit()
        self._hub_findings_search.setPlaceholderText("Filter findings by title, severity, rule ID, file, or evidence...")
        self._hub_findings_search.setClearButtonEnabled(True)
        self._hub_findings_search.textChanged.connect(self._on_hub_search_changed)
        search_row.addWidget(self._hub_findings_search, 1)
        self._hub_findings_count = QLabel("")
        self._hub_findings_count.setObjectName("Muted")
        search_row.addWidget(self._hub_findings_count)
        t0_lay.addLayout(search_row)

        self._hub_findings_model = FindingsTableModel(self)
        self._hub_findings_proxy = FindingsFilterProxyModel(self)
        self._hub_findings_proxy.setSourceModel(self._hub_findings_model)
        self._hub_findings_table = FindingsTableView(self)
        self._hub_findings_table.setModel(self._hub_findings_proxy)
        self._hub_findings_table.configure_columns()
        self._hub_findings_table.doubleClicked.connect(self._show_finding_detail)
        self._hub_findings_table.customContextMenuRequested.connect(self._on_findings_context_menu)
        t0_lay.addWidget(self._hub_findings_table, 1)

        hint = QLabel("Double-click any finding for Beginner Explanation, Remediation Guide, and Learning Mode.")
        hint.setObjectName("Muted")
        t0_lay.addWidget(hint)

        self._findings_hub_tabs.addTab(tab0, "Active Scan Findings")
        self._findings_hub_tabs.addTab(self._risk_view, "Risk Prioritization")
        lay.addWidget(self._findings_hub_tabs, 1)
        return container

    def _build_audit_governance_page(self) -> QWidget:
        """Combined Audit & Governance page preserving both AuditView and GovernanceDashboard."""
        container = QWidget()
        lay = QVBoxLayout(container)
        lay.setContentsMargins(theme.SP_4, theme.SP_4, theme.SP_4, theme.SP_4)
        lay.setSpacing(theme.SP_2)

        title = QLabel("Audit & Governance")
        title.setObjectName("PageTitle")
        sub = QLabel(
            "Tamper-evident security audit trail and executive compliance & governance telemetry."
        )
        sub.setObjectName("Muted")
        lay.addWidget(title)
        lay.addWidget(sub)

        self._audit_governance_tabs = MotionTabs()
        self._audit_governance_tabs.addTab(self._audit_view, "Audit Trail")
        self._audit_governance_tabs.addTab(self._governance_dashboard, "Governance Dashboard")
        lay.addWidget(self._audit_governance_tabs, 1)
        return container

    def _build_scan_log_panel(self) -> QFrame:
        self._scan_log = CollapsibleScanLogPanel(expanded=False)
        return self._scan_log

    def _build_tools_panel(self) -> QFrame:
        panel = BentoPanel("Analysis Tools")
        refresh = Button("Refresh", "ghost")
        refresh.clicked.connect(self._refresh_tools)
        panel.add_header_widget(refresh)

        self._tools_layout = QVBoxLayout()
        self._tools_layout.setSpacing(theme.SP_2)
        panel.body.addLayout(self._tools_layout)
        return panel

    # -----------------------------------------------------------------------
    # Source / Backend Analysis Page
    # -----------------------------------------------------------------------

    def _build_source_backend_page(self) -> QWidget:
        """Build the dedicated Source / Backend Analysis page widget."""
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)

        page = QWidget()
        page.setObjectName("Canvas")
        scroll.setWidget(page)

        # Main layout with left/right columns (same as APK Analysis)
        columns = QHBoxLayout(page)
        columns.setContentsMargins(theme.SP_6, theme.SP_6, theme.SP_6, theme.SP_6)
        columns.setSpacing(theme.SP_4)

        left = QVBoxLayout()
        left.setSpacing(theme.SP_4)
        right = QVBoxLayout()
        right.setSpacing(theme.SP_4)
        columns.addLayout(left, 3)
        columns.addLayout(right, 2)

        # --- Left column ---
        # Project/Files overview panel
        left.addWidget(self._build_sb_overview_panel())
        # Findings panel
        left.addWidget(self._build_sb_findings_panel())
        left.addStretch(1)

        # --- Right column ---
        # Scan controls
        right.addWidget(self._build_sb_scan_control_panel())
        # Progress
        right.addWidget(self._build_sb_progress_panel())
        # Scan log
        right.addWidget(self._build_sb_scan_log_panel())
        # Summary
        right.addWidget(self._build_sb_summary_panel())
        right.addStretch(1)

        return scroll

    def _build_sb_overview_panel(self) -> QFrame:
        """Build the project/files overview panel for Source/Backend page."""
        panel = BentoPanel("Project Overview")
        self._sb_overview_panel = panel

        # Empty state
        self._sb_empty = EmptyState(
            "No source files loaded",
            "Load a project archive (.zip) or select source files to begin analysis.",
            artwork=True,
        )
        panel.body.addWidget(self._sb_empty)

        # File info display
        self._sb_info = QWidget()
        grid = QGridLayout(self._sb_info)
        grid.setContentsMargins(0, 0, 0, 0)
        grid.setHorizontalSpacing(theme.SP_4)
        grid.setVerticalSpacing(theme.SP_2)

        self._sb_lbl_input_type = QLabel()
        self._sb_lbl_file_count = QLabel()
        self._sb_lbl_total_size = QLabel()

        rows = [
            ("Input Type", self._sb_lbl_input_type),
            ("Files", self._sb_lbl_file_count),
            ("Total Size", self._sb_lbl_total_size),
        ]
        for i, (caption, widget) in enumerate(rows):
            lbl = QLabel(caption)
            lbl.setObjectName("Muted")
            grid.addWidget(lbl, i, 0, Qt.AlignmentFlag.AlignTop)
            grid.addWidget(widget, i, 1)
        grid.setColumnStretch(1, 1)
        panel.body.addWidget(self._sb_info)
        self._sb_info.hide()

        # File list (for multi-file loads)
        self._sb_file_list = QTextEdit()
        self._sb_file_list.setReadOnly(True)
        self._sb_file_list.setMaximumHeight(150)
        self._sb_file_list.setObjectName("Mono")
        self._sb_file_list.hide()
        panel.body.addWidget(self._sb_file_list)

        # Error notice
        self._sb_error = NoticeLabel()
        panel.body.addWidget(self._sb_error)

        # Action buttons
        actions = QGridLayout()
        actions.setSpacing(theme.SP_2)

        self._sb_btn_load_archive = Button("Load Project Archive (.zip)", "primary", "upload")
        self._sb_btn_load_archive.clicked.connect(self._on_sb_load_archive)
        self._sb_btn_load_archive.setToolTip("Select a ZIP project archive for analysis")

        self._sb_btn_load_files = Button("Load Source Files...", "default", "upload")
        self._sb_btn_load_files.clicked.connect(self._on_sb_load_files)
        self._sb_btn_load_files.setToolTip("Select individual source/config files (multi-select supported)")

        self._sb_btn_load_dir = Button("Load Directory...", "default", "folder")
        self._sb_btn_load_dir.clicked.connect(self._on_sb_load_dir)
        self._sb_btn_load_dir.setToolTip("Select a nested local source/backend project folder for streaming analysis")

        self._sb_btn_clear = Button("Clear", "ghost", "close")
        self._sb_btn_clear.clicked.connect(self._on_sb_clear)
        self._sb_btn_clear.setVisible(False)

        actions.addWidget(self._sb_btn_load_archive, 0, 0)
        actions.addWidget(self._sb_btn_load_files, 0, 1)
        actions.addWidget(self._sb_btn_load_dir, 1, 0)
        actions.addWidget(self._sb_btn_clear, 1, 1)
        actions.setColumnStretch(0, 1)
        actions.setColumnStretch(1, 1)
        panel.body.addLayout(actions)

        return panel

    def _build_sb_scan_control_panel(self) -> QFrame:
        """Build scan controls for Source/Backend page."""
        panel = BentoPanel("Scan Controls")

        # Mode selector
        mode_lbl = QLabel("Analysis Mode")
        mode_lbl.setObjectName("Muted")
        panel.body.addWidget(mode_lbl)

        self._sb_mode_group = QButtonGroup(self)
        self._sb_mode_group.setExclusive(True)
        self._sb_mode_desc = QLabel()
        self._sb_mode_desc.setObjectName("Muted")
        self._sb_mode_desc.setWordWrap(True)

        sb_mode_hints = {
            0: "Quick Scan — Basic pattern matching only",
            1: "Standard Scan — Full source + backend rules",
            2: "Deep Scan — Extended rules + cross-file analysis",
        }
        mode_icons = ["play", "scanner", "shield"]
        for i, (name, desc) in enumerate(_SCAN_MODES):
            btn = Button(name, "nav", mode_icons[i])
            btn.setCheckable(True)
            if i in sb_mode_hints:
                btn.setToolTip(sb_mode_hints[i])
            self._sb_mode_group.addButton(btn, i)
            panel.body.addWidget(btn)

        self._sb_mode_group.buttons()[1].setChecked(True)  # Default to Standard
        self._sb_mode_desc.setText(_SCAN_MODES[1][1])
        self._sb_mode_group.idClicked.connect(self._on_sb_mode_changed)
        panel.body.addWidget(self._sb_mode_desc)

        # Divider
        div = QFrame()
        div.setObjectName("Divider")
        div.setFrameShape(QFrame.Shape.HLine)
        panel.body.addWidget(div)

        # Scan action buttons
        btns = QHBoxLayout()
        btns.setSpacing(theme.SP_2)

        self._sb_btn_start = Button("Start Scan", "primary", "play")
        self._sb_btn_start.clicked.connect(self._on_sb_start_scan)
        self._sb_btn_cancel = Button("Cancel", "ghost", "close")
        self._sb_btn_cancel.clicked.connect(self._on_sb_cancel_scan)

        btns.addWidget(self._sb_btn_start)
        btns.addWidget(self._sb_btn_cancel)
        btns.addStretch(1)
        panel.body.addLayout(btns)

        # Export buttons
        export_row = QHBoxLayout()
        export_row.setSpacing(theme.SP_2)
        self._sb_btn_export_report = Button("Export Report...", "default", "report")
        self._sb_btn_export_report.clicked.connect(lambda: self._export_sb_report_dialog())
        self._sb_btn_csv = Button("Export CSV", "ghost")
        self._sb_btn_csv.clicked.connect(self._export_sb_csv)
        self._sb_btn_pdf = Button("Export PDF", "ghost")
        self._sb_btn_pdf.clicked.connect(self._export_sb_pdf)
        export_row.addWidget(self._sb_btn_export_report)
        export_row.addWidget(self._sb_btn_csv)
        export_row.addWidget(self._sb_btn_pdf)
        export_row.addStretch(1)
        panel.body.addLayout(export_row)

        return panel

    def _build_sb_progress_panel(self) -> QFrame:
        """Build progress panel for Source/Backend page."""
        panel = BentoPanel("Scan Progress")

        self._sb_prog_status = StatusIndicator("Idle", "idle")
        panel.add_header_widget(self._sb_prog_status)

        self._sb_prog_stage = QLabel("No scan running.")
        self._sb_prog_stage.setObjectName("Muted")
        panel.body.addWidget(self._sb_prog_stage)

        self._sb_prog_bar = QProgressBar()
        self._sb_prog_bar.setRange(0, 100)
        self._sb_prog_bar.setValue(0)
        self._sb_prog_bar.setTextVisible(False)
        panel.body.addWidget(self._sb_prog_bar)

        self._sb_radar = ScanningRadarWidget("SOURCE / BACKEND RADAR")
        self._sb_radar.cancel_requested.connect(self._on_sb_cancel_scan)
        panel.body.addWidget(self._sb_radar)

        # Detail row: elapsed time
        detail = QHBoxLayout()
        detail.setSpacing(theme.SP_4)

        elapsed_lbl = QLabel("Elapsed")
        elapsed_lbl.setObjectName("Muted")
        self._sb_prog_elapsed = QLabel("0.0s")
        self._sb_prog_elapsed.setObjectName("Muted")

        detail.addWidget(elapsed_lbl)
        detail.addWidget(self._sb_prog_elapsed)
        detail.addStretch(1)
        panel.body.addLayout(detail)

        self._sb_prog_notice = NoticeLabel()
        panel.body.addWidget(self._sb_prog_notice)

        return panel

    def _build_sb_scan_log_panel(self) -> QFrame:
        """Build scan log panel for Source/Backend page."""
        self._sb_scan_log = CollapsibleScanLogPanel(expanded=False)
        return self._sb_scan_log

    def _build_sb_summary_panel(self) -> QFrame:
        """Build summary panel for Source/Backend page."""
        panel = BentoPanel("Scan Summary")

        self._sb_summary_empty = QLabel("No results yet.")
        self._sb_summary_empty.setObjectName("Muted")
        panel.body.addWidget(self._sb_summary_empty)

        self._sb_summary_grid = QWidget()
        grid = QGridLayout(self._sb_summary_grid)
        grid.setContentsMargins(0, 0, 0, 0)
        grid.setHorizontalSpacing(theme.SP_4)
        grid.setVerticalSpacing(theme.SP_2)

        self._sb_sum_labels: dict[str, QLabel] = {}
        rows = [
            ("Total findings", "total", None),
            ("Critical", "critical", "critical"),
            ("High", "high", "high"),
            ("Medium", "medium", "medium"),
            ("Low", "low", "low"),
            ("Informational", "info", "info"),
            ("Scan duration", "duration", None),
        ]
        for i, (caption, key, badge_level) in enumerate(rows):
            lbl = QLabel(caption)
            lbl.setObjectName("Muted")
            if badge_level:
                val = SeverityBadge(badge_level.capitalize())
                val.setText("—")
            else:
                val = QLabel("—")
            self._sb_sum_labels[key] = val
            grid.addWidget(lbl, i, 0, Qt.AlignmentFlag.AlignTop)
            grid.addWidget(val, i, 1)
        grid.setColumnStretch(1, 1)

        panel.body.addWidget(self._sb_summary_grid)
        self._sb_summary_grid.hide()

        return panel

    def _build_sb_findings_panel(self) -> QFrame:
        """Build findings panel for Source/Backend page."""
        panel = BentoPanel("Security Findings")

        # Header count + Clear results
        hdr = QHBoxLayout()
        self._sb_findings_count = QLabel("No results.")
        self._sb_findings_count.setObjectName("Muted")
        hdr.addWidget(self._sb_findings_count)
        hdr.addStretch(1)
        self._sb_btn_findings_export = Button("Export Report...", "ghost", "report")
        self._sb_btn_findings_export.setToolTip("Export findings in HTML, JSON, SARIF, PDF, or CSV")
        self._sb_btn_findings_export.clicked.connect(lambda: self._export_sb_report_dialog())
        hdr.addWidget(self._sb_btn_findings_export)
        self._sb_btn_clear_findings = Button("Clear", "ghost")
        self._sb_btn_clear_findings.clicked.connect(self._sb_clear_results)
        hdr.addWidget(self._sb_btn_clear_findings)
        panel.body.addLayout(hdr)

        # Search bar
        search_row = QHBoxLayout()
        search_row.setSpacing(theme.SP_2)
        self._sb_findings_search = QLineEdit()
        self._sb_findings_search.setPlaceholderText(
            "Filter findings by title, description, severity, rule ID, file, or evidence (Ctrl+F)"
        )
        self._sb_findings_search.setToolTip("Search current findings without re-scanning (Ctrl+F)")
        self._sb_findings_search.setClearButtonEnabled(True)
        self._sb_findings_search.textChanged.connect(self._on_sb_search_changed)

        self._sb_btn_clear_search = Button("Clear Search", "ghost")
        self._sb_btn_clear_search.setToolTip("Clear findings search filter")
        self._sb_btn_clear_search.setEnabled(False)
        self._sb_btn_clear_search.clicked.connect(self._sb_clear_search)

        search_row.addWidget(self._sb_findings_search, 1)
        search_row.addWidget(self._sb_btn_clear_search)
        panel.body.addLayout(search_row)

        # Model / Proxy / Table View
        self._sb_findings_model = FindingsTableModel(self)
        self._sb_findings_proxy = FindingsFilterProxyModel(self)
        self._sb_findings_proxy.setSourceModel(self._sb_findings_model)

        self._sb_findings_table = FindingsTableView(self)
        self._sb_findings_table.setModel(self._sb_findings_proxy)
        self._sb_findings_table.configure_columns()
        self._sb_findings_table.doubleClicked.connect(self._show_finding_detail)
        self._sb_findings_table.customContextMenuRequested.connect(self._on_findings_context_menu)
        panel.body.addWidget(self._sb_findings_table)

        # Search empty state
        self._sb_search_empty = EmptyState(
            "No matching findings",
            "No findings match your current search filter.",
        )
        self._sb_btn_empty_clear_search = Button("Clear Search", "default")
        self._sb_btn_empty_clear_search.setToolTip("Reset search filter and show all findings")
        self._sb_btn_empty_clear_search.clicked.connect(self._sb_clear_search)
        self._sb_search_empty.body.addSpacing(theme.SP_2)
        self._sb_search_empty.body.addWidget(
            self._sb_btn_empty_clear_search, 0, Qt.AlignmentFlag.AlignLeft
        )
        self._sb_search_empty.hide()
        panel.body.addWidget(self._sb_search_empty)

        hint = QLabel(
            "Double-click for Beginner Explanation, Remediation & Learning Mode | Right-click for False Positive status (Esc to close)."
        )
        hint.setObjectName("Muted")
        hint.setWordWrap(True)
        panel.body.addWidget(hint)

        sb_ctx_note = QLabel(
            "Context Scope: Source Code & Backend/API static analysis inspects code/config patterns without executing code "
            "or probing live endpoints; it does not prove runtime security."
        )
        sb_ctx_note.setObjectName("Muted")
        sb_ctx_note.setWordWrap(True)
        panel.body.addWidget(sb_ctx_note)

        return panel

    # -----------------------------------------------------------------------
    # Source/Backend Event Handlers
    # -----------------------------------------------------------------------

    def _on_sb_load_archive(self) -> None:
        """Handle Load Project Archive button."""
        if self._is_scanning_sb():
            self._toast.show_toast("Wait for the current scan to finish.", "warning")
            return
        start_dir = (
            self._last_dir
            if self._remember_last_dir and self._last_dir and os.path.isdir(self._last_dir)
            else ""
        )
        path, _ = QFileDialog.getOpenFileName(
            self, "Select Project Archive", start_dir, "Project Archive (*.zip)"
        )
        if path:
            self._validate_and_load_sb_archive(path)

    def _validate_and_load_sb_archive(self, path: str) -> bool:
        """Validate and load a ZIP project archive for Source/Backend analysis."""
        from app.core.resource_manager import load_resource_budget

        use_adaptive = bool(load_resource_budget().allow_large_uploads)
        ok, msg, file_type = validate_upload(path, adaptive=use_adaptive)
        if not ok:
            self._sb_error.show_notice(msg, "error")
            self._toast.show_toast(msg, "error")
            return False

        if file_type != "project_archive":
            err = "Selected file is not a project archive (.zip)."
            self._sb_error.show_notice(err, "error")
            self._toast.show_toast(err, "error")
            return False

        ok, msg = validate_project_archive(path, adaptive=use_adaptive)
        if not ok:
            self._sb_error.show_notice(msg, "error")
            self._toast.show_toast(msg, "error")
            return False

        # Check for symbolic links
        if "symbolic link" in msg.lower():
            symlinks = get_archive_symlinks(path)
            if symlinks and not self._confirm_symlink_handling(path, symlinks):
                return False  # User cancelled

        parent_dir = os.path.dirname(os.path.abspath(path))
        if self._remember_last_dir and os.path.isdir(parent_dir):
            self._last_dir = parent_dir

        self._sb_error.clear_notice()
        self._sb_scan_results = None

        self._sb_empty.hide()
        self._sb_info.show()

        size = os.path.getsize(path)
        self._sb_lbl_input_type.setText("Source Project Archive (.zip)")
        self._sb_lbl_file_count.setText("Archive (will be extracted)")
        self._sb_lbl_total_size.setText(format_size(size))

        self._sb_project_path = path
        self._sb_file_paths = None

        # Hide file list for archives
        self._sb_file_list.hide()

        self._update_sb_ui_state()
        self._toast.show_toast(f"Loaded project archive: {os.path.basename(path)}", "success")
        self._sb_scan_log.append_log(f"Loaded project archive: {os.path.basename(path)} ({format_size(size)})", "INFO")

        return True

    def _on_sb_load_files(self) -> None:
        """Handle Load Source Files button (multi-select)."""
        if self._is_scanning_sb():
            self._toast.show_toast("Wait for the current scan to finish.", "warning")
            return
        start_dir = (
            self._last_dir
            if self._remember_last_dir and self._last_dir and os.path.isdir(self._last_dir)
            else ""
        )
        # Supported extensions from file_utils
        supported_exts = " ".join(f"*{ext}" for ext in sorted(SUPPORTED_EXTENSIONS))
        special_files = " ".join(f"*{name}" for name in sorted(SPECIAL_FILENAMES))
        file_filter = f"Supported Files ({supported_exts} {special_files});;All Files (*)"

        paths, _ = QFileDialog.getOpenFileNames(
            self, "Select Source Files", start_dir, file_filter
        )
        if paths:
            self._validate_and_load_sb_files(paths)

    def _validate_and_load_sb_files(self, paths: list[str]) -> bool:
        """Validate and load individual source files."""
        valid_paths = []
        total_size = 0

        for path in paths:
            ok, msg, file_type = validate_upload(path)
            if not ok:
                self._sb_error.show_notice(f"{os.path.basename(path)}: {msg}", "error")
                self._toast.show_toast(f"Skipped {os.path.basename(path)}: {msg}", "warning")
                continue
            if file_type not in ("source_code", "backend_or_config", "source_or_config"):
                self._sb_error.show_notice(f"{os.path.basename(path)}: Unsupported file type.", "error")
                self._toast.show_toast(f"Skipped {os.path.basename(path)}: Unsupported file type.", "warning")
                continue

            valid_paths.append(path)
            total_size += os.path.getsize(path)

        if not valid_paths:
            self._toast.show_toast("No valid files selected.", "warning")
            return False

        parent_dir = os.path.dirname(os.path.abspath(valid_paths[0]))
        if self._remember_last_dir and os.path.isdir(parent_dir):
            self._last_dir = parent_dir

        self._sb_error.clear_notice()
        self._sb_scan_results = None

        self._sb_empty.hide()
        self._sb_info.show()

        self._sb_lbl_input_type.setText("Individual Source Files")
        self._sb_lbl_file_count.setText(str(len(valid_paths)))
        self._sb_lbl_total_size.setText(format_size(total_size))

        self._sb_project_path = None
        self._sb_file_paths = valid_paths

        # Show file list
        self._sb_file_list.setPlainText("\n".join(os.path.basename(p) for p in valid_paths))
        self._sb_file_list.show()

        self._update_sb_ui_state()
        self._toast.show_toast(f"Loaded {len(valid_paths)} source file(s)", "success")
        self._sb_scan_log.append_log(f"Loaded {len(valid_paths)} source file(s) ({format_size(total_size)})", "INFO")

        return True

    def _on_sb_load_dir(self) -> None:
        """Handle Load Directory button for extreme-scale nested folder analysis."""
        if self._is_scanning_sb():
            self._toast.show_toast("Wait for the current scan to finish.", "warning")
            return
        start_dir = (
            self._last_dir
            if self._remember_last_dir and self._last_dir and os.path.isdir(self._last_dir)
            else ""
        )
        dir_path = QFileDialog.getExistingDirectory(self, "Select Source / Backend Project Directory", start_dir)
        if dir_path:
            self._validate_and_load_sb_dir(dir_path)

    def _validate_and_load_sb_dir(self, dir_path: str) -> bool:
        if not dir_path or not os.path.isdir(dir_path):
            err = f"Selected directory does not exist: {dir_path}"
            self._sb_error.show_notice(err, "error")
            self._toast.show_toast(err, "error")
            return False

        if self._remember_last_dir and os.path.isdir(dir_path):
            self._last_dir = dir_path

        self._sb_error.clear_notice()
        self._sb_scan_results = None
        self._sb_empty.hide()
        self._sb_info.show()

        self._sb_lbl_input_type.setText("Local Project Directory (Adaptive Streaming)")
        self._sb_lbl_file_count.setText("Will discover recursively")
        self._sb_lbl_total_size.setText(os.path.basename(os.path.abspath(dir_path)) or dir_path)

        self._sb_project_path = os.path.abspath(dir_path)
        self._sb_file_paths = None
        self._sb_file_list.hide()

        self._update_sb_ui_state()
        self._toast.show_toast(f"Loaded project directory: {os.path.basename(self._sb_project_path)}", "success")
        self._sb_scan_log.append_log(f"Loaded project directory: {self._sb_project_path}", "INFO")
        return True

    def _on_sb_clear(self) -> None:
        """Clear the Source/Backend workspace."""
        self._sb_project_path = None
        self._sb_file_paths = None
        self._sb_scan_results = None

        self._sb_info.hide()
        self._sb_empty.show()
        self._sb_file_list.hide()
        self._sb_error.clear_notice()

        self._sb_clear_results()
        self._sb_reset_progress()

        self._sb_summary_grid.hide()
        self._sb_summary_empty.show()

        self._sb_scan_log.append_log("Source/Backend workspace cleared.", "INFO")
        self._update_sb_ui_state()

    def _on_sb_mode_changed(self, index: int) -> None:
        name, desc = _SCAN_MODES[index]
        self._sb_mode_desc.setText(desc)

    def _on_sb_start_scan(self) -> None:
        """Start Source/Backend scan."""
        if self._sb_project_path is None and not self._sb_file_paths:
            self._sb_error.show_notice("Load a project archive or source files first.", "warn")
            return

        if self._is_scanning_sb():
            return

        self._sb_clear_results()
        self._sb_reset_progress()

        self._sb_scan_start_time = time.perf_counter()
        self._sb_elapsed_timer.start()

        self._sb_prog_status.set_status("Running", "busy")
        self._sb_prog_stage.setText(f"Starting {self._sb_mode_group.buttons()[self._sb_mode_group.checkedId()].text()}...")
        self._sb_prog_bar.setValue(5)
        self._topbar.set_status(f"Source/Backend scan running...", "busy")

        target_name = os.path.basename(self._sb_project_path or (self._sb_file_paths[0] if self._sb_file_paths else "input"))
        self._sb_last_logged_status = ""
        self._sb_scan_log.append_log(f"Started Source/Backend scan on {target_name}.", "INFO")
        if self._audit_logging_enabled:
            active_ws = get_active_workspace()
            mode_name = self._sb_mode_group.buttons()[self._sb_mode_group.checkedId()].text()
            if not log_scan_started(
                scan_id=target_name,
                scan_mode=mode_name,
                workspace=active_ws.id if active_ws else None,
                project=target_name,
            ):
                self._sb_scan_log.append_log("Warning: failed to write audit log entry.", "WARN")

        self._update_sb_ui_state()
        self._start_sb_scan_worker()

    def _on_sb_cancel_scan(self) -> None:
        if self._sb_scan_worker:
            self._sb_scan_worker.request_cancel()
        self._sb_prog_status.set_status("Cancelling...", "warn")
        self._sb_prog_stage.setText("Cancellation requested. Waiting for current stage to finish...")
        self._topbar.set_status("Cancelling...", "warn")
        self._sb_scan_log.append_log("Scan cancellation requested.", "WARN")

    def _start_sb_scan_worker(self) -> None:
        """Start the appropriate scan worker based on input type."""
        mode_name = self._sb_mode_group.buttons()[self._sb_mode_group.checkedId()].text()

        self._sb_scan_thread = QThread()

        if self._sb_project_path:
            # ZIP archive - use ProjectScanWorker
            self._sb_scan_worker = ProjectScanWorker(self._sb_project_path, mode_name)
        else:
            # Individual files - use SourceBackendScanWorker
            self._sb_scan_worker = SourceBackendScanWorker(self._sb_file_paths, mode_name)

        self._sb_scan_worker.moveToThread(self._sb_scan_thread)

        self._sb_scan_thread.started.connect(self._sb_scan_worker.run)
        self._sb_scan_worker.finished.connect(self._sb_scan_thread.quit)
        self._sb_scan_worker.finished.connect(self._sb_scan_worker.deleteLater)
        self._sb_scan_thread.finished.connect(self._on_sb_scan_thread_done)
        self._sb_scan_thread.finished.connect(self._sb_scan_thread.deleteLater)

        self._sb_scan_worker.progress.connect(self._on_sb_scan_progress)
        self._sb_scan_worker.status.connect(self._on_sb_scan_status)
        self._sb_scan_worker.scan_completed.connect(self._on_sb_scan_completed)
        self._sb_scan_worker.scan_failed.connect(self._on_sb_scan_failed)

        self._sb_scan_thread.start()
        if hasattr(self, "_sb_radar"):
            self._sb_radar.set_scan_state(state="scanning", progress=0, stage="Initializing Source/Backend scan...")

    def _on_sb_scan_progress(self, value: int) -> None:
        self._sb_prog_bar.setValue(value)
        if hasattr(self, "_sb_radar"):
            self._sb_radar.set_scan_state(
                state="scanning",
                progress=value,
                stage=self._sb_prog_stage.text(),
                elapsed_seconds=float(self._sb_prog_elapsed.text().rstrip("s") or 0.0) if hasattr(self, "_sb_prog_elapsed") else 0.0,
            )

    def _on_sb_scan_status(self, text: str) -> None:
        self._sb_prog_stage.setText(text)
        if hasattr(self, "_sb_radar"):
            self._sb_radar.set_scan_state(state="scanning", progress=self._sb_prog_bar.value(), stage=text)
        if text and text != self._sb_last_logged_status:
            self._sb_last_logged_status = text
            self._sb_scan_log.append_log(text, "INFO")

    @staticmethod
    def _result_total_findings(result: dict | None) -> int:
        if not isinstance(result, dict):
            return 0
        raw = result.get("findings") or []
        if raw:
            return len(raw)
        summary = result.get("summary") or {}
        try:
            return int(summary.get("total_findings", summary.get("findings_count", 0)) or 0)
        except (TypeError, ValueError):
            return 0

    @staticmethod
    def _resolve_result_findings(result: dict | None, *, limit: int | None = None) -> list[dict]:
        """Return findings from `result` or stream from SQLite `db_scan_id` when sparse."""
        if not isinstance(result, dict):
            return []
        raw = result.get("findings") or []
        if raw:
            return list(raw[:limit]) if limit is not None else list(raw)
        db_scan_id = result.get("db_scan_id")
        if not db_scan_id:
            return []
        from app.core.findings_db import iter_findings_stream

        out: list[dict] = []
        for idx, item in enumerate(iter_findings_stream(str(db_scan_id), include_false_positives=True)):
            out.append(item)
            if limit is not None and idx + 1 >= limit:
                break
        return out

    @staticmethod
    def _is_scan_incomplete(result: dict) -> bool:
        """Return True if a scan result is partial, resource-limited, cancelled, or had failed/skipped files."""
        if not isinstance(result, dict):
            return True
        if result.get("partial") or result.get("canceled") or result.get("success") is False:
            return True
        summary = result.get("summary") or {}
        return bool(
            summary.get("partial")
            or int(summary.get("files_failed") or 0) > 0
            or int(summary.get("files_skipped") or 0) > 0
        )

    def _on_sb_scan_completed(self, result: dict) -> None:
        self._sb_elapsed_timer.stop()

        if not isinstance(result, dict):
            self._on_sb_scan_failed("Invalid scan result received.")
            return

        if result.get("canceled"):
            self._sb_prog_bar.setValue(0)
            self._sb_prog_status.set_status("Cancelled", "warn")
            self._sb_prog_stage.setText("Scan cancelled.")
            if hasattr(self, "_sb_radar"):
                self._sb_radar.set_scan_state(state="cancelled", progress=0, stage="Scan cancelled.")
            self._topbar.set_status("Cancelled", "warn")
            self._sb_scan_log.append_log("Scan cancelled; results were not recorded.", "WARN")
            self._update_sb_ui_state()
            return

        if result.get("success") is False:
            err = str(result.get("error") or "Scan did not complete successfully.")
            self._on_sb_scan_failed(err)
            return

        self._sb_scan_results = result
        findings = result.get("findings", [])
        summary = result.get("summary", {})
        total_findings = self._result_total_findings(result)

        # Restore false-positive status from persistent store
        from app.core.false_positive_store import load_false_positive_ids, mark_finding_false_positive
        fp_ids = load_false_positive_ids()
        if fp_ids and findings:
            for finding in findings:
                fid = finding.get("id")
                if fid and fid in fp_ids:
                    orig_status = str(finding.get("status") or "Potential").strip() or "Potential"
                    if orig_status.lower() != "false positive":
                        finding["_original_status"] = orig_status
                    finding["false_positive"] = True
                    finding["status"] = "False Positive"

        # Populate findings model (use SQLite paginated model for large scans > 500 items)
        db_scan_id = result.get("db_scan_id")
        if db_scan_id and (len(findings) > 500 or result.get("findings_in_db") or total_findings > 500):
            if fp_ids:
                from app.core.findings_db import update_finding_fp_in_db
                for fid in fp_ids:
                    update_finding_fp_in_db(str(db_scan_id), str(fid), True)
            self._sb_findings_model.load_from_db(str(db_scan_id), page_size=250)
        else:
            self._sb_findings_model.set_findings(findings)
        self._sb_findings_proxy.set_search_text(self._sb_findings_search.text())
        self._sb_findings_table.configure_columns()
        self._sb_findings_table.scrollToTop()
        self._sb_refresh_findings_view_state()

        sb_scan_id = self._derive_scan_id(result)
        self._active_sb_scan_id = sb_scan_id
        self._last_reader_scan_id = sb_scan_id
        if self._detail_dialog is not None:
            self._detail_dialog.set_scan_context(
                sb_scan_id,
                preserve_existing=bool(result.get("_restored_from_history")),
            )
        if result.get("partial") or summary.get("warnings"):
            for warn_msg in (summary.get("warnings") or ["Scan completed partially due to configured resource budget."]):
                self._sb_scan_log.append_log(f"[PARTIAL/LIMIT] {warn_msg}", "WARN")

        # Update summary panel
        sev_counts = summary.get("severity_counts", {})
        self._sb_sum_labels["total"].setText(str(total_findings))
        self._sb_sum_labels["critical"].setText(str(sev_counts.get("Critical", 0)))
        self._sb_sum_labels["high"].setText(str(sev_counts.get("High", 0)))
        self._sb_sum_labels["medium"].setText(str(sev_counts.get("Medium", 0)))
        self._sb_sum_labels["low"].setText(str(sev_counts.get("Low", 0)))
        self._sb_sum_labels["info"].setText(str(sev_counts.get("Informational", 0)))
        dur = summary.get("scan_duration", 0)
        self._sb_sum_labels["duration"].setText(f"{dur:.2f}s")
        self._sb_summary_empty.hide()
        self._sb_summary_grid.show()

        # Progress display
        mode_name = str(
            result.get("scan_mode")
            or self._sb_mode_group.buttons()[self._sb_mode_group.checkedId()].text()
        )
        is_incomplete = self._is_scan_incomplete(result)
        self._sb_prog_bar.setValue(100)
        self._sb_prog_status.set_status("Partial" if is_incomplete else "Complete", "warn" if is_incomplete else "ok")
        self._sb_prog_stage.setText(
            f"{mode_name} {'completed partially' if is_incomplete else 'completed'}. "
            f"{total_findings} finding(s) detected."
        )
        self._sb_prog_notice.clear_notice()
        if hasattr(self, "_sb_radar"):
            self._sb_radar.set_scan_state(
                state="complete",
                progress=100,
                stage=self._sb_prog_stage.text(),
                elapsed_seconds=float(dur or 0.0),
                findings_count=total_findings,
            )
        self._topbar.set_status("Scan partial" if is_incomplete else "Scan complete", "warn" if is_incomplete else "ok")
        sb_target = (result.get("metadata") or {}).get("file_name") or result.get("project_identity") or ""
        if sb_target:
            self._topbar.set_project(str(sb_target))

        toast_msg = (
            f"Source/Backend scan incomplete (partial/failed files): {total_findings} finding(s)."
            if is_incomplete
            else f"Source/Backend scan completed: {total_findings} finding(s)."
        )
        if result.get("cache_hit"):
            toast_msg += " (Cached)"
        self._toast.show_toast(toast_msg, "warning" if is_incomplete else "success")
        self._sb_scan_log.append_log(
            f"Source/Backend scan {'completed partially' if is_incomplete else 'completed'} — "
            f"{total_findings} finding(s) in {dur:.2f}s ({'cache hit' if result.get('cache_hit') else 'live scan'}).",
            "WARN" if is_incomplete else "OK",
        )
        sb_meta = result.get("metadata") or {}
        proj_profile = sb_meta.get("project_profile") or {}
        if proj_profile.get("project_types") or proj_profile.get("languages"):
            langs_str = ", ".join(list((proj_profile.get("languages") or {}).keys())[:6]) or "None"
            types_str = ", ".join(proj_profile.get("project_types") or []) or "General"
            self._sb_scan_log.append_log(
                f"Detected Project Profile: {types_str} | Languages: {langs_str}",
                "INFO",
            )
        sbom_sum = sb_meta.get("sbom_summary") or {}
        if sbom_sum.get("component_count"):
            self._sb_scan_log.append_log(
                f"Offline SBOM & CVE check: {sbom_sum.get('component_count', 0)} dependencies, "
                f"{sbom_sum.get('confirmed_vulnerable_count', 0)} confirmed / "
                f"{sbom_sum.get('uncertain_match_count', 0)} uncertain advisory match(es).",
                "WARN" if sbom_sum.get("match_count") else "INFO",
            )

        # Record to history
        if not result.get("_restored_from_history"):
            result.setdefault("scan_context", "source_backend")
            project_identity = result.get("project_identity") or ""
            project_metadata = get_project_metadata(project_identity) if project_identity else {}
            rec = record_completed_scan(
                result,
                file_path=self._sb_project_path or (self._sb_file_paths[0] if self._sb_file_paths else ""),
                scan_mode=mode_name,
                sha256=result.get("sha256"),
                status="Partial" if is_incomplete else "Completed",
                max_records=self._history_retention,
                project_metadata=project_metadata,
            )
            if rec is not None and isinstance(self._sb_scan_results, dict):
                self._sb_scan_results["_history_scan_id"] = rec.get("scan_id")
                if not project_identity and rec.get("project_identity"):
                    project_identity = str(rec["project_identity"])
                    self._sb_scan_results["project_identity"] = project_identity
            if project_identity:
                from app.core.remediation import verify_remediation_against_rescan
                prev_mode = "Standard Scan"
                for hrec in load_scan_history():
                    if (
                        hrec.get("scan_id") != (rec.get("scan_id") if rec else None)
                        and hrec.get("project_identity") == project_identity
                        and str(hrec.get("status") or "").lower() == "completed"
                    ):
                        prev_mode = str(hrec.get("scan_mode") or "Standard Scan")
                        break
                verify_findings = self._resolve_result_findings(result)
                ver_res = verify_remediation_against_rescan(
                    project_identity,
                    verify_findings,
                    scan_id=str(rec.get("scan_id") or "") if rec else "",
                    scan_mode=mode_name,
                    previous_scan_mode=prev_mode,
                    scan_success=not is_incomplete,
                    scan_canceled=bool(result.get("canceled")),
                    fp_ids=fp_ids,
                )
                if ver_res.get("verified_fixed"):
                    self._sb_scan_log.append_log(
                        f"Fix verification: {len(ver_res['verified_fixed'])} finding(s) verified fixed.",
                        "OK",
                    )
                if ver_res.get("reopened"):
                    self._sb_scan_log.append_log(
                        f"Fix verification: {len(ver_res['reopened'])} finding(s) reopened (still present).",
                        "WARN",
                    )
                if ver_res.get("unable_to_verify"):
                    reason_lbl = "incomplete/partial scan" if is_incomplete else "shallower scan mode"
                    self._sb_scan_log.append_log(
                        f"Fix verification: {len(ver_res['unable_to_verify'])} finding(s) unable to verify ({reason_lbl}).",
                        "WARN",
                    )
            self._refresh_history_and_dashboard()

        # Evaluate findings against active policy
        if self._auto_policy_eval:
            eval_findings = self._resolve_result_findings(result, limit=2000)
            self._policy_view.evaluate_findings(eval_findings)

        if self._audit_logging_enabled and not result.get("_restored_from_history"):
            active_ws = get_active_workspace()
            log_scan_completed(
                scan_id=str(
                    (self._sb_scan_results or {}).get("_history_scan_id")
                    or result.get("project_identity")
                    or "SB-SCAN"
                ),
                findings=total_findings,
                duration=float(summary.get("scan_duration") or 0.0),
                cache_hit=bool(result.get("cache_hit", False)),
                scan_mode=mode_name,
                workspace=active_ws.id if active_ws else None,
                project=str(result.get("project_identity") or self._sb_project_path or "source_files"),
                status="Partial" if is_incomplete else "Completed",
                partial=is_incomplete,
            )

        self._update_sb_ui_state()

    def _on_sb_scan_failed(self, error: str) -> None:
        self._sb_elapsed_timer.stop()
        if hasattr(self, "_sb_radar"):
            self._sb_radar.set_scan_state(
                state="cancelled" if "cancel" in error.lower() else "error",
                progress=self._sb_prog_bar.value(),
                stage=error,
            )
        if "cancel" in error.lower():
            self._sb_prog_status.set_status("Cancelled", "warn")
            self._sb_prog_stage.setText("Scan cancelled.")
            self._sb_prog_notice.show_notice(error, "warn")
            self._topbar.set_status("Scan cancelled", "warn")
            self._toast.show_toast("Scan cancelled.", "warning")
            self._sb_scan_log.append_log(f"Scan cancelled: {error}", "WARN")
            if self._audit_logging_enabled:
                active_ws = get_active_workspace()
                mode_name = self._sb_mode_group.buttons()[self._sb_mode_group.checkedId()].text()
                target_name = os.path.basename(self._sb_project_path or (self._sb_file_paths[0] if self._sb_file_paths else "input"))
                log_scan_cancelled(target_name, mode_name, workspace=active_ws.id if active_ws else None, project=target_name)
        else:
            self._sb_prog_status.set_status("Failed", "error")
            self._sb_prog_stage.setText(f"Scan failed: {error}")
            self._sb_prog_notice.show_notice(error, "error")
            self._topbar.set_status("Scan failed", "error")
            self._toast.show_toast(f"Scan failed: {error}", "error")
            self._sb_scan_log.append_log(f"Scan failed: {error}", "ERROR")
            if self._audit_logging_enabled:
                active_ws = get_active_workspace()
                mode_name = self._sb_mode_group.buttons()[self._sb_mode_group.checkedId()].text()
                target_name = os.path.basename(self._sb_project_path or (self._sb_file_paths[0] if self._sb_file_paths else "input"))
                log_scan_failed(target_name, error, mode_name, workspace=active_ws.id if active_ws else None, project=target_name)

    def _on_sb_scan_thread_done(self) -> None:
        self._sb_scan_thread = None
        self._sb_scan_worker = None
        self._sb_elapsed_timer.stop()
        self._update_sb_ui_state()

    # -----------------------------------------------------------------------
    # Source/Backend Helpers
    # -----------------------------------------------------------------------

    def _sb_reset_progress(self) -> None:
        self._sb_prog_bar.setValue(0)
        self._sb_prog_stage.setText("No scan running.")
        self._sb_prog_status.set_status("Idle", "idle")
        self._sb_prog_elapsed.setText("0.0s")
        self._sb_prog_notice.clear_notice()
        if hasattr(self, "_sb_radar"):
            self._sb_radar.set_scan_state(
                state="complete",
                progress=100,
                stage=self._sb_prog_stage.text(),
                elapsed_seconds=0.0,
                findings_count=0,
            )

    def _sb_tick_elapsed(self) -> None:
        elapsed = time.perf_counter() - self._sb_scan_start_time
        self._sb_prog_elapsed.setText(f"{elapsed:.1f}s")

    def _sb_clear_results(self) -> None:
        if self._detail_dialog is not None and self._detail_dialog.isVisible():
            self._detail_dialog.close()
        self._sb_findings_model.clear()
        self._sb_scan_results = None
        if self._sb_findings_search.text():
            self._sb_findings_search.blockSignals(True)
            self._sb_findings_search.clear()
            self._sb_findings_search.blockSignals(False)
            self._sb_findings_proxy.set_search_text("")
        self._sb_refresh_findings_view_state()

    def _on_sb_search_changed(self, text: str) -> None:
        self._sb_findings_proxy.set_search_text(text)
        self._sb_refresh_findings_view_state()

    def _sb_clear_search(self) -> None:
        if self._sb_findings_search.text():
            self._sb_findings_search.clear()
        self._sb_findings_search.setFocus()

    def _sb_refresh_findings_view_state(self) -> None:
        total = self._sb_findings_model.total_unfiltered_db_count()
        visible = (
            self._sb_findings_model.total_db_count()
            if self._sb_findings_model.is_virtual_db_mode()
            else self._sb_findings_proxy.rowCount()
        )
        query = self._sb_findings_search.text().strip()
        fp_count = self._sb_findings_model.false_positive_count()
        fp_suffix = f" ({fp_count} false positive)" if fp_count > 0 else ""

        self._sb_btn_clear_search.setEnabled(bool(query))

        if total == 0:
            self._sb_search_empty.hide()
            self._sb_findings_table.show()
            if self._sb_scan_results is not None:
                self._sb_findings_count.setText("0 findings detected")
            else:
                self._sb_findings_count.setText("No results.")
            return

        if visible == 0 and query:
            self._sb_search_empty.text_label.setText(
                f'No findings match "{query}". Try a different keyword or clear the filter.'
            )
            self._sb_findings_table.hide()
            self._sb_search_empty.show()
            self._sb_findings_count.setText(f"0 of {total} findings shown{fp_suffix}")
            return

        self._sb_search_empty.hide()
        self._sb_findings_table.show()
        if query:
            self._sb_findings_count.setText(f"{visible} of {total} findings shown{fp_suffix}")
        else:
            self._sb_findings_count.setText(f"{total} findings detected{fp_suffix}")

    # -----------------------------------------------------------------------
    # Source/Backend Export
    # -----------------------------------------------------------------------

    def _export_sb_report_dialog(
        self,
        result_override: dict | None = None,
        default_format: str = "html",
    ) -> None:
        target_result = result_override if result_override is not None else self._sb_scan_results
        if not target_result:
            self._toast.show_toast("Run or open a scan before exporting.", "warning")
            return
        if self._export_thread is not None:
            self._toast.show_toast("An export is already in progress.", "warning")
            return

        dlg = ReportConfigDialog(default_format=default_format, parent=self)
        if dlg.exec() != ReportConfigDialog.DialogCode.Accepted:
            return
        cfg = dlg.build_config()

        ext_map = {
            "html": ("HTML Report (*.html)", "APK_Hunter_Report.html", ".html"),
            "json": ("JSON Export (*.json)", "APK_Hunter_Report.json", ".json"),
            "sarif": ("SARIF 2.1.0 (*.sarif *.json)", "APK_Hunter_Report.sarif", ".sarif"),
            "pdf": ("PDF Report (*.pdf)", "APK_Hunter_Report.pdf", ".pdf"),
            "csv": ("CSV Files (*.csv)", "APK_Hunter_Report.csv", ".csv"),
        }
        flt, default_name, ext = ext_map.get(
            cfg.format, ("HTML Report (*.html)", "APK_Hunter_Report.html", ".html")
        )
        path, _ = QFileDialog.getSaveFileName(
            self,
            f"Export {cfg.format.upper()} Report",
            self._default_export_path(default_name),
            flt,
        )
        if not path:
            return
        if not path.lower().endswith(ext):
            path += ext

        if os.path.exists(path):
            reply = QMessageBox.question(
                self,
                "Overwrite Existing File",
                f"'{os.path.basename(path)}' already exists. Replace it?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if reply != QMessageBox.StandardButton.Yes:
                return

        self._start_export_worker(target_result, path, cfg)

    def _export_sb_csv(self) -> None:
        if not self._sb_scan_results:
            self._toast.show_toast("Run a scan before exporting.", "warning")
            return

        path, _ = QFileDialog.getSaveFileName(
            self,
            "Save CSV Report",
            self._default_export_path("APK_Hunter_Report.csv"),
            "CSV Files (*.csv)",
        )
        if not path:
            return
        if not path.lower().endswith(".csv"):
            path += ".csv"

        try:
            cfg = ReportConfig(format="csv", include_false_positives=True)
            export_report(self._sb_scan_results, path, cfg)
            self._notify_export_success("CSV exported successfully", path)
        except OSError as exc:
            QMessageBox.critical(self, "Export Error", str(exc))

    def _export_sb_pdf(self) -> None:
        if not self._sb_scan_results:
            self._toast.show_toast("Run a scan before exporting.", "warning")
            return

        path, _ = QFileDialog.getSaveFileName(
            self,
            "Save PDF Report",
            self._default_export_path("APK_Hunter_Report.pdf"),
            "PDF Files (*.pdf)",
        )
        if not path:
            return
        if not path.lower().endswith(".pdf"):
            path += ".pdf"

        try:
            cfg = ReportConfig(format="pdf", include_false_positives=True)
            export_report(self._sb_scan_results, path, cfg)
            self._notify_export_success("PDF report generated", path)
        except Exception as exc:
            QMessageBox.critical(self, "PDF Export Error", str(exc))

    # -----------------------------------------------------------------------
    # UI State Management
    # -----------------------------------------------------------------------

    
    def _is_scanning(self) -> bool:
        return bool(self._scan_thread is not None and self._scan_thread.isRunning())

    def _is_hashing(self) -> bool:
        return bool(self._hash_thread is not None and self._hash_thread.isRunning())

    def _is_scanning_sb(self) -> bool:
        return bool(self._sb_scan_thread is not None and self._sb_scan_thread.isRunning())

    def _is_text_input_focused(self) -> bool:
        focus = QApplication.focusWidget()
        return isinstance(focus, (QLineEdit, QTextEdit, QPlainTextEdit))

    def _update_ui_state(self) -> None:
        has_apk = self._apk_path is not None
        has_project = self._project_path is not None
        has_input = has_apk or has_project

        hash_ready = self._sha256 is not None
        can_scan = hash_ready or has_project
        scanning = self._is_scanning()

        has_results = bool(
            self._scan_results
            and (
                self._scan_results.get("findings")
                or self._scan_results.get("findings_in_db")
                or self._result_total_findings(self._scan_results) > 0
            )
        )

        self._btn_browse.setEnabled(not scanning)
        self._btn_browse.setText(
            "Replace File" if has_input else "Browse Files"
        )

        self._btn_reset.setEnabled(has_input and not scanning)
        self._btn_reset.setVisible(has_input)

        self._btn_copy_hash.setEnabled(hash_ready and has_apk)
        self._btn_copy_hash.setVisible(has_apk)

        self._btn_start.setEnabled(can_scan and not scanning)

        self._btn_cancel.setEnabled(scanning)
        self._btn_cancel.setVisible(scanning)

        self._btn_export_report.setEnabled(has_results and not scanning)
        self._btn_findings_export.setEnabled(has_results and not scanning)
        self._btn_csv.setEnabled(has_results and not scanning)
        self._btn_pdf.setEnabled(has_results and not scanning)
        self._btn_clear.setEnabled(has_results)

        for btn in self._mode_group.buttons():
            btn.setEnabled(not scanning)

        # Keep keyboard shortcuts synchronized with scan state
        self._sc_browse.setEnabled(not scanning)
        self._sc_reset.setEnabled(has_input and not scanning)
        self._sc_quick_scan.setEnabled(can_scan and not scanning)
        self._sc_deep_scan.setEnabled(can_scan and not scanning)

        # Source/Backend Analysis UI state
        self._update_sb_ui_state()

    def _update_sb_ui_state(self) -> None:
        """Update UI state for Source/Backend Analysis page."""
        if not hasattr(self, '_sb_btn_load_archive'):
            return  # Page not built yet

        sb_has_project = self._sb_project_path is not None
        sb_has_files = bool(self._sb_file_paths)
        sb_has_input = sb_has_project or sb_has_files

        sb_can_scan = sb_has_input
        sb_scanning = self._is_scanning_sb()

        sb_has_results = bool(
            self._sb_scan_results
            and (
                self._sb_scan_results.get("findings")
                or self._sb_scan_results.get("findings_in_db")
                or self._result_total_findings(self._sb_scan_results) > 0
            )
        )

        # Load buttons
        self._sb_btn_load_archive.setEnabled(not sb_scanning)
        self._sb_btn_load_files.setEnabled(not sb_scanning)
        self._sb_btn_clear.setEnabled(sb_has_input and not sb_scanning)
        self._sb_btn_clear.setVisible(sb_has_input)

        # Scan controls
        self._sb_btn_start.setEnabled(sb_can_scan and not sb_scanning)
        self._sb_btn_cancel.setEnabled(sb_scanning)
        self._sb_btn_cancel.setVisible(sb_scanning)

        # Export buttons
        self._sb_btn_export_report.setEnabled(sb_has_results and not sb_scanning)
        self._sb_btn_csv.setEnabled(sb_has_results and not sb_scanning)
        self._sb_btn_pdf.setEnabled(sb_has_results and not sb_scanning)

        # Mode buttons
        for btn in self._sb_mode_group.buttons():
            btn.setEnabled(not sb_scanning)

    # -----------------------------------------------------------------------
    # Keyboard Shortcuts
    # -----------------------------------------------------------------------

    def _setup_shortcuts(self) -> None:
        """Register global keyboard shortcuts."""
        self._sc_browse = QShortcut(QKeySequence("Ctrl+O"), self)
        self._sc_browse.activated.connect(self._shortcut_browse)

        self._sc_reset = QShortcut(QKeySequence("Ctrl+R"), self)
        self._sc_reset.activated.connect(self._shortcut_reset)

        self._sc_quick_scan = QShortcut(QKeySequence("F5"), self)
        self._sc_quick_scan.activated.connect(self._shortcut_quick_scan)

        self._sc_deep_scan = QShortcut(QKeySequence("Ctrl+Shift+F5"), self)
        self._sc_deep_scan.activated.connect(self._shortcut_deep_scan)

        # Reserved shortcuts for Step 2 (findings search) and Step 5 (command palette)
        self._sc_focus_search = QShortcut(QKeySequence("Ctrl+F"), self)
        self._sc_focus_search.activated.connect(self._shortcut_focus_search)

        self._sc_command_palette = QShortcut(QKeySequence("Ctrl+K"), self)
        self._sc_command_palette.activated.connect(self._shortcut_command_palette)

        self._sc_dismiss = QShortcut(QKeySequence("Escape"), self)
        self._sc_dismiss.activated.connect(self._shortcut_dismiss)

        # Shortcut hints in tooltips
        self._btn_browse.setToolTip("Browse for an APK or project ZIP (Ctrl+O)")
        self._btn_reset.setToolTip("Reset current workspace and results (Ctrl+R)")
        self._btn_start.setToolTip(
            "Start selected scan (F5: Quick Scan, Standard Scan, Ctrl+Shift+F5: Deep Scan)"
        )
        self._btn_cancel.setToolTip("Cancel active scan")
        self._btn_copy_hash.setToolTip("Copy APK SHA-256 hash to clipboard")
        self._btn_csv.setToolTip("Export findings to CSV")
        self._btn_pdf.setToolTip("Export findings report to PDF")

    def _shortcut_browse(self) -> None:
        if self._is_scanning() or self._is_text_input_focused():
            return
        self._on_browse()

    def _shortcut_reset(self) -> None:
        if self._is_scanning() or self._is_text_input_focused():
            return
        if self._apk_path is not None or self._project_path is not None:
            self._on_reset()

    def _run_mode_via_shortcut(self, mode_index: int) -> None:
        if self._is_scanning() or self._is_text_input_focused():
            return
        can_scan = (self._sha256 is not None) or (self._project_path is not None)
        if not can_scan:
            self._toast.show_toast(
                "Load an APK or project archive before scanning.", "warning"
            )
            return
        self._mode_group.buttons()[mode_index].setChecked(True)
        self._on_mode_changed(mode_index)
        self._on_start_scan()

    def _shortcut_quick_scan(self) -> None:
        self._run_mode_via_shortcut(0)

    def _shortcut_deep_scan(self) -> None:
        self._run_mode_via_shortcut(2)

    def _shortcut_focus_search(self) -> None:
        current = self._pages.currentWidget()
        if current is self._source_backend_page:
            self._sb_findings_search.setFocus()
            self._sb_findings_search.selectAll()
            return
        if current is self._findings_hub_page:
            self._findings_hub_tabs.setCurrentIndex(0)
            self._hub_findings_search.setFocus()
            self._hub_findings_search.selectAll()
            return
        self._pages.setCurrentWidget(self._scroll)
        self._sidebar.set_current(1)
        self._topbar.set_title("Findings")
        if hasattr(self, "_scroll"):
            self._scroll.ensureWidgetVisible(self._findings_search)
        self._findings_search.setFocus()
        self._findings_search.selectAll()

    def _browse_specific_file(self, title: str, file_filter: str) -> None:
        if self._is_scanning():
            self._toast.show_toast("Wait for the current scan to finish.", "warning")
            return
        start_dir = (
            self._last_dir
            if self._remember_last_dir and self._last_dir and os.path.isdir(self._last_dir)
            else ""
        )
        path, _ = QFileDialog.getOpenFileName(self, title, start_dir, file_filter)
        if path:
            self._navigate_to_workspace()
            self._validate_and_load_file(path, from_drop=False)

    def _run_mode_from_palette(self, mode_index: int) -> None:
        if self._is_scanning():
            return
        can_scan = (self._sha256 is not None) or (self._project_path is not None)
        if not can_scan:
            return
        self._navigate_to_workspace()
        self._mode_group.buttons()[mode_index].setChecked(True)
        self._on_mode_changed(mode_index)
        self._on_start_scan()

    def _build_palette_commands(self) -> list[PaletteCommand]:
        scanning = self._is_scanning()
        can_scan = ((self._sha256 is not None) or (self._project_path is not None)) and not scanning
        has_results = self._scan_results is not None
        has_loaded = (self._apk_path is not None) or (self._project_path is not None)
        scan_reason = "Scan in progress" if scanning else "Load an APK or ZIP first"

        return [
            PaletteCommand(
                "open_apk", "Open APK", "File",
                lambda: self._browse_specific_file("Select Android APK", "Android APK (*.apk)"),
                shortcut="Ctrl+O",
                enabled=not scanning,
                disabled_reason="Scan in progress",
            ),
            PaletteCommand(
                "open_zip", "Open source ZIP", "File",
                lambda: self._browse_specific_file("Select Source Project ZIP", "Project Archive (*.zip)"),
                enabled=not scanning,
                disabled_reason="Scan in progress",
            ),
            PaletteCommand(
                "scan_quick", "Start Quick Scan", "Scan",
                lambda: self._run_mode_from_palette(0),
                shortcut="F5",
                enabled=can_scan,
                disabled_reason=scan_reason,
            ),
            PaletteCommand(
                "scan_standard", "Start Standard Scan", "Scan",
                lambda: self._run_mode_from_palette(1),
                enabled=can_scan,
                disabled_reason=scan_reason,
            ),
            PaletteCommand(
                "scan_deep", "Start Deep Scan", "Scan",
                lambda: self._run_mode_from_palette(2),
                shortcut="Ctrl+Shift+F5",
                enabled=can_scan,
                disabled_reason=scan_reason,
            ),
            PaletteCommand(
                "nav_dashboard", "Open Dashboard", "Navigate",
                lambda: (self._sidebar.set_current(0), self._on_page_selected(0)),
            ),
            PaletteCommand(
                "nav_apk", "Open APK Analysis", "Navigate",
                lambda: (self._sidebar.set_current(1), self._on_page_selected(1)),
            ),
            PaletteCommand(
                "nav_manifest", "Open Manifest Viewer (APK Analysis)", "Navigate",
                lambda: (
                    self._sidebar.set_current(1),
                    self._on_page_selected(1),
                    self._inspector_tabs.setCurrentIndex(0),
                    self._scroll.ensureWidgetVisible(self._inspector_tabs),
                ),
            ),
            PaletteCommand(
                "nav_permissions", "Open Permission Analysis (APK Analysis)", "Navigate",
                lambda: (
                    self._sidebar.set_current(1),
                    self._on_page_selected(1),
                    self._inspector_tabs.setCurrentIndex(1),
                    self._scroll.ensureWidgetVisible(self._inspector_tabs),
                ),
            ),
            PaletteCommand(
                "nav_source_backend", "Open Source / Backend Analysis", "Navigate",
                lambda: (self._sidebar.set_current(2), self._on_page_selected(2)),
            ),
            PaletteCommand(
                "nav_findings", "Open Findings", "Navigate",
                lambda: (self._sidebar.set_current(3), self._on_page_selected(3)),
            ),
            PaletteCommand(
                "nav_risk", "Open Risk Prioritization", "Navigate",
                lambda: (
                    self._sidebar.set_current(3),
                    self._on_page_selected(3),
                    self._findings_hub_tabs.setCurrentIndex(1),
                ),
            ),
            PaletteCommand(
                "nav_remediation", "Open Remediation Center", "Navigate",
                lambda: (self._sidebar.set_current(4), self._on_page_selected(4)),
            ),
            PaletteCommand(
                "nav_learning", "Open Security Learning", "Navigate",
                lambda: (self._sidebar.set_current(5), self._on_page_selected(5)),
            ),
            PaletteCommand(
                "nav_history", "Open Analysis History", "Navigate",
                lambda: (self._sidebar.set_current(6), self._on_page_selected(6)),
            ),
            PaletteCommand(
                "nav_graph", "Open Security Graph", "Navigate",
                lambda: (self._sidebar.set_current(7), self._on_page_selected(7)),
            ),
            PaletteCommand(
                "nav_sbom", "Open SBOM & Dependencies", "Navigate",
                lambda: (self._sidebar.set_current(8), self._on_page_selected(8)),
            ),
            PaletteCommand(
                "nav_malware", "Open Malware Analysis", "Navigate",
                lambda: (self._sidebar.set_current(9), self._on_page_selected(9)),
            ),
            PaletteCommand(
                "nav_regression", "Open Security Regression", "Navigate",
                lambda: (self._sidebar.set_current(10), self._on_page_selected(10)),
            ),
            PaletteCommand(
                "nav_workspaces", "Open Workspaces", "Navigate",
                lambda: (self._sidebar.set_current(11), self._on_page_selected(11)),
            ),
            PaletteCommand(
                "nav_reports", "Open Reports", "Navigate",
                lambda: (self._sidebar.set_current(12), self._on_page_selected(12)),
            ),
            PaletteCommand(
                "nav_policies", "Open Policies", "Navigate",
                lambda: (self._sidebar.set_current(13), self._on_page_selected(13)),
            ),
            PaletteCommand(
                "nav_audit", "Open Audit Trail", "Navigate",
                lambda: (
                    self._sidebar.set_current(14),
                    self._on_page_selected(14),
                    self._audit_governance_tabs.setCurrentIndex(0),
                ),
            ),
            PaletteCommand(
                "nav_governance", "Open Governance Dashboard", "Navigate",
                lambda: (
                    self._sidebar.set_current(14),
                    self._on_page_selected(14),
                    self._audit_governance_tabs.setCurrentIndex(1),
                ),
            ),
            PaletteCommand(
                "export_report", "Export Report...", "Export",
                lambda: self._export_report_dialog(),
                enabled=has_results,
                disabled_reason="Run or open a scan first",
            ),
            PaletteCommand(
                "export_html", "Export Report (HTML)", "Export",
                lambda: self._export_report_dialog(default_format="html"),
                enabled=has_results,
                disabled_reason="Run or open a scan first",
            ),
            PaletteCommand(
                "export_json", "Export Report (JSON)", "Export",
                lambda: self._export_report_dialog(default_format="json"),
                enabled=has_results,
                disabled_reason="Run or open a scan first",
            ),
            PaletteCommand(
                "export_sarif", "Export Report (SARIF 2.1.0)", "Export",
                lambda: self._export_report_dialog(default_format="sarif"),
                enabled=has_results,
                disabled_reason="Run or open a scan first",
            ),
            PaletteCommand(
                "export_csv", "Export Report (CSV)", "Export",
                self._export_csv,
                enabled=has_results,
                disabled_reason="Run or open a scan first",
            ),
            PaletteCommand(
                "export_pdf", "Export Report (PDF)", "Export",
                self._export_pdf,
                enabled=has_results,
                disabled_reason="Run or open a scan first",
            ),
            PaletteCommand(
                "nav_settings", "Open Settings", "Navigate",
                lambda: (self._sidebar.set_current(15), self._on_page_selected(15)),
            ),
            PaletteCommand(
                "nav_protection_overview", "Protection Center: Overview", "Protection",
                lambda: (self._sidebar.set_current(16), self._on_page_selected(16)),
            ),
            PaletteCommand(
                "nav_protection_quick", "Protection Center: Quick Scan", "Protection",
                lambda: (self._sidebar.set_current(17), self._on_page_selected(17)),
            ),
            PaletteCommand(
                "nav_protection_full", "Protection Center: Full Scan", "Protection",
                lambda: (self._sidebar.set_current(18), self._on_page_selected(18)),
            ),
            PaletteCommand(
                "nav_protection_custom", "Protection Center: Custom Scan", "Protection",
                lambda: (self._sidebar.set_current(19), self._on_page_selected(19)),
            ),
            PaletteCommand(
                "nav_protection_threats", "Protection Center: Threat Results", "Protection",
                lambda: (self._sidebar.set_current(20), self._on_page_selected(20)),
            ),
            PaletteCommand(
                "nav_protection_quarantine", "Protection Center: Quarantine", "Protection",
                lambda: (self._sidebar.set_current(21), self._on_page_selected(21)),
            ),
            PaletteCommand(
                "nav_protection_history", "Protection Center: Scan History", "Protection",
                lambda: (self._sidebar.set_current(22), self._on_page_selected(22)),
            ),
            PaletteCommand(
                "nav_protection_settings", "Protection Center: Protection Settings", "Protection",
                lambda: (self._sidebar.set_current(23), self._on_page_selected(23)),
            ),
            PaletteCommand(
                "reset_workspace", "Reset Workspace", "Workspace",
                self._on_reset,
                shortcut="Ctrl+W",
                enabled=has_loaded and not scanning,
                disabled_reason="Scan in progress" if scanning else "Workspace is empty",
            ),
        ]

    def _shortcut_command_palette(self) -> None:
        dlg = CommandPaletteDialog(self._build_palette_commands(), parent=self)
        dlg.exec()

    def _shortcut_dismiss(self) -> None:
        if self._detail_dialog is not None and self._detail_dialog.isVisible():
            self._detail_dialog.close()
            return
        self._toast.dismiss_all()
        self._ws_error.clear_notice()
        self._prog_notice.clear_notice()
        if hasattr(self, "_apk_radar"):
            self._apk_radar.set_scan_state(
                state="complete",
                progress=100,
                stage=self._prog_stage.text(),
                elapsed_seconds=0.0,
                findings_count=0,
            )

    # -----------------------------------------------------------------------
    # QSettings — save / restore application state
    # -----------------------------------------------------------------------

    def _get_settings(self) -> QSettings:
        if self._settings is not None:
            return self._settings
        return QSettings(self._SETTINGS_ORG, self._SETTINGS_APP)

    def _save_settings(self) -> None:
        s = self._get_settings()
        s.setValue("geometry", self.saveGeometry())
        s.setValue("maximized", self.isMaximized())
        s.setValue("sidebar_collapsed", self._sidebar.is_collapsed())
        s.setValue("scan_mode", self._scan_mode)
        s.setValue("scan_log_expanded", self._scan_log.is_expanded())
        s.setValue("default_export_dir", self._default_export_dir)
        s.setValue("remember_last_dir", self._remember_last_dir)
        s.setValue("confirm_history_delete", self._confirm_history_delete)
        s.setValue("history_retention", self._history_retention)
        if self._remember_last_dir and self._last_dir and os.path.isdir(self._last_dir):
            s.setValue("last_dir", self._last_dir)

        # Save active workspace
        from app.core.workspace import get_active_workspace
        active_ws = get_active_workspace()
        if active_ws:
            s.setValue("active_workspace_id", active_ws.id)
        else:
            s.setValue("active_workspace_id", "")
        s.sync()

    def _restore_settings(self) -> None:
        s = self._get_settings()

        geom = s.value("geometry")
        if geom is not None:
            try:
                restored = bool(self.restoreGeometry(geom))
            except TypeError:
                restored = False

            if restored:
                # Ensure restored window is valid and intersects at least one screen
                screens = QApplication.screens()
                frame = self.frameGeometry()
                on_screen = any(scr.availableGeometry().intersects(frame) for scr in screens)
                primary = QApplication.primaryScreen()
                if primary:
                    available = primary.availableGeometry()
                    if not on_screen:
                        self.move(available.topLeft())
                    if (
                        self.width() < self.minimumWidth()
                        or self.height() < self.minimumHeight()
                    ):
                        self.resize(1400, 880)

        if s.value("maximized", False, type=bool):
            self.setWindowState(self.windowState() | Qt.WindowState.WindowMaximized)

        collapsed = s.value("sidebar_collapsed", False, type=bool)
        self._sidebar.set_collapsed(collapsed)

        log_expanded = s.value("scan_log_expanded", False, type=bool)
        self._scan_log.set_expanded(log_expanded)

        saved_dir = s.value("last_dir", "", type=str)
        if isinstance(saved_dir, str) and os.path.isdir(saved_dir):
            self._last_dir = saved_dir

        self._default_export_dir = s.value("default_export_dir", "", type=str) or ""
        self._remember_last_dir = s.value("remember_last_dir", True, type=bool)
        self._confirm_history_delete = s.value("confirm_history_delete", True, type=bool)
        retention = s.value("history_retention", DEFAULT_MAX_HISTORY, type=int)
        self._history_retention = max(5, min(500, int(retention or DEFAULT_MAX_HISTORY)))
        self._audit_logging_enabled = s.value("audit_logging_enabled", True, type=bool)
        self._auto_policy_eval = s.value("auto_policy_eval", True, type=bool)
        self._settings_view.load_from_settings(s)

        saved_mode = s.value("scan_mode", "", type=str)
        valid_modes = [name for name, _ in _SCAN_MODES]
        if saved_mode in valid_modes:
            idx = valid_modes.index(saved_mode)
            self._mode_group.buttons()[idx].setChecked(True)
            self._on_mode_changed(idx)

        # Restore active workspace
        saved_ws_id = s.value("active_workspace_id", "", type=str)
        if saved_ws_id:
            from app.core.workspace import get_workspace, set_active_workspace
            ws = get_workspace(saved_ws_id)
            if ws:
                set_active_workspace(saved_ws_id)

    def _wait_for_thread_responsive(
        self, thread: QThread | None, timeout_ms: int = 4000
    ) -> bool:
        """Wait for a QThread to finish while keeping the GUI event loop responsive."""
        if thread is None:
            return True
        try:
            if not thread.isRunning():
                return True
        except RuntimeError:
            return True

        thread.quit()
        deadline = time.monotonic() + (timeout_ms / 1000.0)
        while True:
            try:
                if not thread.isRunning():
                    QApplication.processEvents()
                    return True
            except RuntimeError:
                return True
            if time.monotonic() >= deadline:
                return False
            QApplication.processEvents()
            try:
                if thread.wait(25):
                    QApplication.processEvents()
                    return True
            except RuntimeError:
                return True

    def closeEvent(self, event) -> None:
        """Gracefully shut down background workers before closing."""
        if self._shutting_down:
            event.ignore()
            return
        self._shutting_down = True
        self._elapsed_timer.stop()
        if hasattr(self, "_sb_elapsed_timer"):
            self._sb_elapsed_timer.stop()
        if hasattr(self, "_dashboard_view") and hasattr(self._dashboard_view, "cyber_globe"):
            self._dashboard_view.cyber_globe.stop_animation()
        if hasattr(self, "_apk_radar"):
            self._apk_radar.stop_animation()
        if hasattr(self, "_sb_radar"):
            self._sb_radar.stop_animation()

        try:
            # Request cooperative cancellation of any running workers.
            if self._scan_worker is not None:
                self._scan_worker.request_cancel()
            if getattr(self, "_sb_scan_worker", None) is not None:
                self._sb_scan_worker.request_cancel()
            if self._hash_worker is not None:
                self._hash_worker.request_cancel()
            pending = False
            for view in (self._virus_scanner_view, self._protection_center_view, self._sbom_view):
                if not view.shutdown_worker(timeout_ms=100):
                    pending = True
            if self._export_worker is not None:
                self._export_worker.request_cancel()

            scan_running = False
            sb_scan_running = False
            hash_running = False
            try:
                scan_running = bool(self._scan_thread is not None and self._scan_thread.isRunning())
            except RuntimeError:
                scan_running = False
            try:
                sb_thread = getattr(self, "_sb_scan_thread", None)
                sb_scan_running = bool(sb_thread is not None and sb_thread.isRunning())
            except RuntimeError:
                sb_scan_running = False
            try:
                hash_running = bool(self._hash_thread is not None and self._hash_thread.isRunning())
            except RuntimeError:
                hash_running = False

            if scan_running or sb_scan_running or hash_running:
                self._scan_log.append_log("Stopping active background tasks before closing...", "INFO")

            # Wait responsively for threads to finish (never call terminate()).
            if not self._wait_for_thread_responsive(self._scan_thread, timeout_ms=4000):
                pending = True
                self._scan_log.append_log(
                    "Scan thread did not finish within shutdown timeout.", "WARN"
                )
            if not self._wait_for_thread_responsive(getattr(self, "_sb_scan_thread", None), timeout_ms=4000):
                pending = True
                self._scan_log.append_log(
                    "Source/Backend scan thread did not finish within shutdown timeout.", "WARN"
                )
            if not self._wait_for_thread_responsive(self._hash_thread, timeout_ms=2000):
                pending = True
                self._scan_log.append_log(
                    "Hash thread did not finish within shutdown timeout.", "WARN"
                )
            if not self._wait_for_thread_responsive(self._export_thread, timeout_ms=3000):
                pending = True
                self._scan_log.append_log(
                    "Export thread did not finish within shutdown timeout.", "WARN"
                )

            if pending:
                # A timeout does not transfer ownership of running threads.
                event.ignore()
                QTimer.singleShot(100, self, self.close)
                return

            # Close detail dialog if open.
            if self._detail_dialog is not None and self._detail_dialog.isVisible():
                self._detail_dialog.close()

            # Dismiss all toasts.
            if hasattr(self, "_toast"):
                self._toast.dismiss_all()

            # Save settings.
            self._save_settings()
        finally:
            self._shutting_down = False

        super().closeEvent(event)
        if event.isAccepted():
            app_inst = QApplication.instance()
            if app_inst is not None:
                app_inst.closeAllWindows()

    def resizeEvent(self, event) -> None:
        super().resizeEvent(event)
        if hasattr(self, "_toast"):
            self._toast._reposition()

    # -----------------------------------------------------------------------
    # Drag and Drop & File Loading
    # -----------------------------------------------------------------------

    def _set_drag_highlight(self, active: bool) -> None:
        self._ws_panel.setProperty("dragActive", "true" if active else "false")
        repolish(self._ws_panel)

    def dragEnterEvent(self, event) -> None:
        if self._is_scanning():
            event.ignore()
            return

        mime = event.mimeData()
        if mime is not None and mime.hasUrls() and len(mime.urls()) == 1:
            url = mime.urls()[0]
            if url.isLocalFile():
                path = url.toLocalFile()
                file_type = classify_file(path)
                if file_type in ("apk", "project_archive"):
                    event.acceptProposedAction()
                    self._set_drag_highlight(True)
                    return
        event.ignore()

    def dragLeaveEvent(self, event) -> None:
        self._set_drag_highlight(False)
        super().dragLeaveEvent(event)

    def dropEvent(self, event) -> None:
        self._set_drag_highlight(False)

        if self._is_scanning():
            self._toast.show_toast(
                "Cannot load a new file while a scan is running.", "warning"
            )
            event.ignore()
            return

        mime = event.mimeData()
        if mime is None or not mime.hasUrls():
            event.ignore()
            return

        if len(mime.urls()) > 1:
            self._toast.show_toast(
                "Drop a single .apk or project .zip file.", "warning"
            )
            event.ignore()
            return

        url = mime.urls()[0]
        if not url.isLocalFile():
            self._toast.show_toast("Only local files can be dropped.", "error")
            event.ignore()
            return

        path = url.toLocalFile()
        if self._validate_and_load_file(path, from_drop=True):
            event.acceptProposedAction()
        else:
            event.ignore()

    def _validate_and_load_file(self, path: str, from_drop: bool = False) -> bool:
        """Validate selected APK/ZIP via core validators and populate workspace."""
        if self._is_scanning():
            err = "Cannot load a new file while a scan is running."
            self._ws_error.show_notice(err, "warn")
            self._toast.show_toast(err, "warning")
            return False

        if self._is_hashing():
            self._cancel_hash_worker(silent=True)

        from app.core.resource_manager import load_resource_budget

        use_adaptive = bool(load_resource_budget().allow_large_uploads)
        ok, msg, file_type = validate_upload(path, adaptive=use_adaptive)
        if not ok:
            self._ws_error.show_notice(msg, "error")
            self._toast.show_toast(msg, "error")
            return False

        if file_type not in ("apk", "project_archive"):
            err = (
                "Unsupported file type. Select an Android APK (.apk) "
                "or source project archive (.zip)."
            )
            self._ws_error.show_notice(err, "error")
            self._toast.show_toast(err, "error")
            return False

        # Validate structure with dedicated validator
        if file_type == "apk":
            ok, msg = validate_apk(path, adaptive=use_adaptive)
        else:
            ok, msg = validate_project_archive(path, adaptive=use_adaptive)

        if not ok:
            self._ws_error.show_notice(msg, "error")
            self._toast.show_toast(msg, "error")
            return False

        # Check for symbolic links in ZIP archives
        if file_type == "project_archive" and "symbolic link" in msg.lower():
            symlinks = get_archive_symlinks(path)
            if symlinks and not self._confirm_symlink_handling(path, symlinks):
                return False  # User cancelled

        parent_dir = os.path.dirname(os.path.abspath(path))
        if self._remember_last_dir and os.path.isdir(parent_dir):
            self._last_dir = parent_dir

        self._ws_error.clear_notice()
        self._scan_results = None

        self._ws_empty.hide()
        self._ws_info.show()

        filename = os.path.basename(path)
        self._lbl_name.setText(filename)
        self._lbl_size.setText(format_size(os.path.getsize(path)))
        self._lbl_version.setText("—")
        self._lbl_sdk.setText("—")
        self._cache_badge.hide()

        if file_type == "apk":
            self._apk_path = path
            self._project_path = None
            self._sha256 = None
            self._apk_metadata = None

            self._lbl_input_type.setText("Android APK (.apk)")
            self._lbl_package.setText("—")
            self._lbl_hash.setText("Calculating SHA-256...")
            self._topbar.set_status("Hashing...", "busy")

            self._manifest_panel.clear("Decoding APK manifest metadata...")
            self._permission_panel.clear("Loading APK permissions...")
            self._scan_log.append_log(
                f"Loaded APK: {filename} ({format_size(os.path.getsize(path))})",
                "INFO",
            )
            self._update_ui_state()
            self._start_hash_worker(path)
            if from_drop:
                self._toast.show_toast(f"Loaded APK: {filename}", "success")
        else:
            self._apk_path = None
            self._project_path = path
            self._sha256 = None
            self._apk_metadata = None

            self._lbl_input_type.setText("Source Project Archive (.zip)")
            self._lbl_package.setText("Source Project")
            self._lbl_hash.setText("Project archive")
            self._topbar.set_status("Ready", "ok")

            self._manifest_panel.clear("Not applicable — source project archive loaded.")
            self._permission_panel.clear("Not applicable — source project archive loaded.")
            self._scan_log.append_log(
                f"Loaded project archive: {filename} ({format_size(os.path.getsize(path))})",
                "INFO",
            )
            self._update_ui_state()
            if from_drop:
                self._toast.show_toast(f"Loaded project archive: {filename}", "success")

        return True

    def _confirm_symlink_handling(self, archive_path: str, symlinks: list[dict]) -> bool:
        """Show confirmation dialog for archives containing symbolic links.

        Args:
            archive_path: Path to the archive being loaded
            symlinks: List of dicts with 'name' and 'target' for each symlink

        Returns:
            True if user confirms, False if cancelled
        """
        from PySide6.QtWidgets import QMessageBox, QTextEdit, QDialog, QVBoxLayout, QLabel
        from app.core import theme

        dlg = QDialog(self)
        dlg.setWindowTitle("Symbolic Links Detected")
        dlg.setModal(True)
        dlg.setMinimumSize(500, 400)

        layout = QVBoxLayout(dlg)
        layout.setContentsMargins(theme.SP_6, theme.SP_6, theme.SP_6, theme.SP_6)
        layout.setSpacing(theme.SP_4)

        # Warning message
        warning = QLabel(
            f"The archive '{os.path.basename(archive_path)}' contains "
            f"{len(symlinks)} symbolic link(s).\n\n"
            "Security implications:\n"
            "• Symbolic links can point outside the extraction directory\n"
            "• They can expose files from other parts of the filesystem\n"
            "• This is a common technique in archive-based attacks\n\n"
            "APK Hunter will NOT follow or dereference these links.\n"
            "They will be recorded in the scan log but skipped during analysis.\n\n"
            "Do you want to continue with safe analysis (links skipped)?"
        )
        warning.setWordWrap(True)
        warning.setObjectName("Muted")
        layout.addWidget(warning)

        # Symlink details
        details_label = QLabel("Symbolic links found:")
        details_label.setObjectName("PanelTitle")
        layout.addWidget(details_label)

        details_text = QTextEdit()
        details_text.setReadOnly(True)
        details_text.setMaximumHeight(200)
        details_lines = []
        for sl in symlinks:
            details_lines.append(f"  {sl['name']} -> {sl['target']}")
        details_text.setPlainText("\n".join(details_lines))
        layout.addWidget(details_text)

        # Buttons
        btn_layout = QHBoxLayout()
        btn_layout.addStretch(1)

        btn_cancel = QPushButton("Cancel")
        btn_cancel.setProperty("variant", "ghost")
        btn_cancel.clicked.connect(dlg.reject)
        btn_cancel.setDefault(False)
        btn_cancel.setAutoDefault(False)

        btn_continue = QPushButton("Continue (Safe Analysis)")
        btn_continue.setProperty("variant", "primary")
        btn_continue.clicked.connect(dlg.accept)
        btn_continue.setDefault(True)
        btn_continue.setAutoDefault(True)

        btn_layout.addWidget(btn_cancel)
        btn_layout.addWidget(btn_continue)
        layout.addLayout(btn_layout)

        result = dlg.exec()
        if result == QDialog.DialogCode.Accepted:
            # Log the symlinks
            for sl in symlinks:
                self._scan_log.append_log(
                    f"Symbolic link skipped: {sl['name']} -> {sl['target']}", "WARN"
                )
            self._scan_log.append_log(
                f"Proceeding with safe analysis ({len(symlinks)} symlink(s) skipped)", "INFO"
            )
            return True
        else:
            self._toast.show_toast("Archive loading cancelled by user.", "info")
            return False

    # -----------------------------------------------------------------------
    # Event handlers
    # -----------------------------------------------------------------------

    def _get_active_intelligence_context(self) -> tuple[list, dict]:
        """Select the active completed scan result (APK preferred, else Source/Backend) without mixing."""
        def _is_valid(res: Any) -> bool:
            return isinstance(res, dict) and res.get("success") is not False and not res.get("canceled")

        apk_res = getattr(self, "_scan_results", None)
        if _is_valid(apk_res):
            return self._resolve_result_findings(apk_res, limit=2000), apk_res

        sb_res = getattr(self, "_sb_scan_results", None)
        if _is_valid(sb_res):
            return self._resolve_result_findings(sb_res, limit=2000), sb_res

        return [], {}

    def _on_hub_search_changed(self, text: str) -> None:
        self._hub_findings_proxy.set_search_text(text)
        self._refresh_hub_findings_count()

    def _refresh_hub_findings_count(self) -> None:
        if not hasattr(self, "_hub_findings_count"):
            return
        total = self._hub_findings_model.total_unfiltered_db_count()
        visible = (
            self._hub_findings_model.total_db_count()
            if self._hub_findings_model.is_virtual_db_mode()
            else self._hub_findings_proxy.rowCount()
        )
        query = self._hub_findings_search.text().strip() if hasattr(self, "_hub_findings_search") else ""
        if total == 0:
            self._hub_findings_count.setText("")
        elif query:
            self._hub_findings_count.setText(f"{visible} of {total}")
        else:
            self._hub_findings_count.setText(f"{total} findings")

    def _on_page_selected(self, index: int) -> None:
        pages = [
            "Dashboard",              # 0  - COMMAND CENTER
            "APK Analysis",           # 1  - SECURITY ANALYSIS
            "Source / Backend",       # 2
            "Findings",               # 3
            "Remediation Center",     # 4
            "Security Learning",      # 5
            "Analysis History",       # 6
            "Security Graph",         # 7  - SECURITY INTELLIGENCE
            "SBOM & Dependencies",    # 8
            "Malware Analysis",       # 9
            "Security Regression",    # 10
            "Workspaces",             # 11 - PROJECT MANAGEMENT
            "Reports",                # 12
            "Policies",               # 13 - ADVANCED
            "Audit & Governance",     # 14
            "Settings",               # 15
            "Protection Overview",    # 16 - VIRUS & MALWARE PROTECTION
            "Quick Scan",             # 17
            "Full Scan",              # 18
            "Custom Scan",            # 19
            "Threat Results",         # 20
            "Quarantine",             # 21
            "Scan History",           # 22
            "Protection Settings",    # 23
        ]
        if 0 <= index < len(pages):
            self._topbar.set_title(pages[index])

        if index == 0:
            self._refresh_history_and_dashboard()
            self._pages.setCurrentWidget(self._dashboard_view)
        elif index == 1:
            # APK Analysis (includes Manifest Viewer & Permission Analysis tabs)
            self._pages.setCurrentWidget(self._scroll)
            self._scroll.ensureWidgetVisible(self._ws_panel)
        elif index == 2:
            # Source / Backend Analysis
            self._pages.setCurrentWidget(self._source_backend_page)
        elif index == 3:
            # Findings Hub (Active Scan Findings + Risk Prioritization)
            findings, active_res = self._get_active_intelligence_context()
            db_scan_id = active_res.get("db_scan_id")
            total_findings = max(len(findings), self._result_total_findings(active_res))
            if db_scan_id and (len(findings) > 500 or active_res.get("findings_in_db") or total_findings > 500):
                self._hub_findings_model.load_from_db(str(db_scan_id), page_size=250)
            else:
                self._hub_findings_model.set_findings(findings)
            self._hub_findings_proxy.set_search_text(self._hub_findings_search.text())
            self._refresh_hub_findings_count()
            self._hub_findings_table.configure_columns()
            ctx_name = (
                (active_res.get("metadata") or {}).get("package_name")
                or (active_res.get("metadata") or {}).get("file_name")
                or active_res.get("project_identity")
                or "No active scan"
            )
            self._hub_context_lbl.setText(
                f"Active Context: {ctx_name} — {total_findings} finding(s). "
                "Switch tabs for Risk Prioritization."
            )
            proj_id = str(active_res.get("project_identity") or "")
            from app.core.policy import get_active_policy
            active_pol = get_active_policy()
            pol_dict = active_pol.to_dict() if hasattr(active_pol, "to_dict") else (active_pol if isinstance(active_pol, dict) else None)
            crit = ""
            if proj_id:
                pmeta = get_project_metadata(proj_id) or {}
                crit = str(pmeta.get("criticality") or "")
            self._risk_view.set_data(findings, policy=pol_dict, component_criticality=crit)
            self._pages.setCurrentWidget(self._findings_hub_page)
        elif index == 4:
            # Remediation Center
            findings, active_res = self._get_active_intelligence_context()
            self._remediation_view.set_findings(findings, project_identity=str(active_res.get("project_identity") or ""))
            self._pages.setCurrentWidget(self._remediation_view)
        elif index == 5:
            # Security Learning
            findings, _active_res = self._get_active_intelligence_context()
            self._learning_view.set_findings(findings)
            self._pages.setCurrentWidget(self._learning_view)
        elif index == 6:
            # Analysis History
            self._refresh_history_and_dashboard()
            self._pages.setCurrentWidget(self._history_view)
        elif index == 7:
            # Security Graph
            findings, active_res = self._get_active_intelligence_context()
            meta = active_res.get("metadata") or {}
            perms = list(active_res.get("permissions") or meta.get("permissions") or [])
            comps = list(active_res.get("components") or [])
            self._security_graph_view.set_scan_data(
                findings=findings,
                apk_metadata=meta,
                permissions=perms,
                components=comps,
            )
            self._pages.setCurrentWidget(self._security_graph_view)
        elif index == 8:
            # SBOM & Dependencies
            last_target = (
                getattr(self, "_apk_path", None)
                or getattr(self, "_project_path", None)
                or getattr(self, "_sb_project_path", None)
            )
            if last_target:
                from pathlib import Path
                p = Path(str(last_target))
                if p.exists():
                    self._sbom_view.load_from_path_async(p)
            self._pages.setCurrentWidget(self._sbom_view)
        elif index == 9:
            # Malware Analysis
            self._pages.setCurrentWidget(self._virus_scanner_view)
        elif index == 10:
            # Security Regression
            from app.core.false_positive_store import load_false_positive_ids
            history = load_scan_history()
            self._regression_view.set_history(history, fp_ids=load_false_positive_ids())
            self._pages.setCurrentWidget(self._regression_view)
        elif index == 11:
            # Workspaces
            self._workspace_view.refresh()
            self._pages.setCurrentWidget(self._workspace_view)
        elif index == 12:
            # Reports
            history = load_scan_history()
            self._reports_view.set_sources(
                active_apk=self._scan_results,
                active_sb=self._sb_scan_results,
                history=history,
            )
            self._pages.setCurrentWidget(self._reports_view)
        elif index == 13:
            # Policies
            self._policy_view.refresh()
            self._pages.setCurrentWidget(self._policy_view)
        elif index == 14:
            # Audit & Governance
            self._audit_view.refresh()
            self._governance_dashboard.refresh()
            self._pages.setCurrentWidget(self._audit_governance_page)
        elif index == 15:
            # Settings
            self._settings_view.load_from_settings(self._get_settings())
            self._pages.setCurrentWidget(self._settings_view)
        elif 16 <= index <= 23:
            # Dedicated Virus & Malware Protection Center sections
            self._protection_center_view.set_section(index - 16)
            self._pages.setCurrentWidget(self._protection_center_view)

    def _navigate_to_workspace(self) -> None:
        self._sidebar.set_current(1)
        self._on_page_selected(1)

    def _navigate_to_history(self) -> None:
        self._sidebar.set_current(6)
        self._on_page_selected(6)

    def _navigate_to_source_backend(self) -> None:
        self._sidebar.set_current(2)
        self._on_page_selected(2)

    def _open_findings_for_severity(self, severity: str) -> None:
        # Ensure the latest scan (matching Dashboard metrics) is loaded in Findings
        history = load_scan_history()
        for rec in history:
            if rec.get("result_snapshot"):
                latest_id = rec.get("scan_id")
                cur_id = (self._scan_results or {}).get("_history_scan_id")
                if self._scan_results is None or (cur_id and cur_id != latest_id):
                    self._restore_scan_from_history(str(latest_id), navigate=False)
                break
        self._sidebar.set_current(3)
        self._on_page_selected(3)
        self._findings_hub_tabs.setCurrentIndex(0)
        self._hub_findings_search.setText(severity)
        self._hub_findings_search.setFocus()

    def _refresh_workspace_selector(self) -> None:
        """Update the sidebar workspace combo with current workspaces."""
        workspaces = list_workspaces()
        ws_list = [(ws.id, ws.name) for ws in workspaces]
        active_ws = get_active_workspace()
        active_id = active_ws.id if active_ws else ""
        self._sidebar.update_workspace_list(ws_list, active_id)
        if hasattr(self, "_topbar"):
            self._topbar.set_workspace(active_ws.name if active_ws else "All Workspaces")

    def _on_sidebar_workspace_changed(self, index: int) -> None:
        """Handle workspace selection from sidebar combo."""
        # Call original method to emit create_workspace_requested signal if needed
        original_method = self._sidebar.__class__._on_workspace_changed
        original_method(self._sidebar, index)

        ws_id = self._sidebar._workspace_combo.currentData() or ""
        self._on_workspace_changed(ws_id)

    def _on_workspace_changed(self, ws_id: str) -> None:
        """Handle workspace change from sidebar or workspace view."""
        if ws_id == "":
            # All Workspaces selected
            set_active_workspace(None)
        else:
            set_active_workspace(ws_id)
        if self._audit_logging_enabled:
            log_workspace_switched(ws_id or "all")
        self._refresh_workspace_selector()
        self._refresh_history_and_dashboard()

    def _on_workspace_created(self, ws_id: str) -> None:
        """Handle workspace creation from workspace view."""
        if self._audit_logging_enabled and ws_id:
            log_workspace_created(ws_id, ws_id)
        self._refresh_workspace_selector()
        self._refresh_history_and_dashboard()

    def _on_workspace_deleted(self, ws_id: str) -> None:
        """Handle workspace deletion from workspace view."""
        self._refresh_workspace_selector()
        self._refresh_history_and_dashboard()

    def _on_policy_changed(self, policy_id: str) -> None:
        """Handle policy activation change from PolicyView."""
        if self._audit_logging_enabled:
            if policy_id:
                log_policy_activated(policy_id)
            else:
                log_policy_changed("none", [{"field": "active_policy_id", "new": None}])
        # Re-evaluate current findings against the new active policy
        if self._scan_results:
            self._policy_view.evaluate_findings(self._resolve_result_findings(self._scan_results, limit=2000))
        if self._sb_scan_results:
            self._policy_view.evaluate_findings(self._resolve_result_findings(self._sb_scan_results, limit=2000))

    def _on_governance_refresh_requested(self) -> None:
        """Refresh Governance Dashboard and Audit View on explicit signal request."""
        self._governance_dashboard._populate_workspace_combo()
        self._governance_dashboard.refresh()
        self._audit_view.refresh()

    def _on_policy_created_audit(self, policy_id: str, policy_name: str) -> None:
        if self._audit_logging_enabled:
            log_policy_created(policy_id, policy_name)

    def _on_policy_edited_audit(self, policy_id: str, changes: list) -> None:
        if self._audit_logging_enabled:
            log_policy_changed(policy_id, changes)

    def _on_create_workspace_requested(self) -> None:
        """Handle create workspace request from sidebar combo box."""
        # Navigate to WorkspaceView page first (Workspaces is index 11)
        self._sidebar.set_current(11)
        self._on_page_selected(11)
        # Use QTimer.singleShot to ensure the page is visible before opening dialog
        QTimer.singleShot(0, self._open_new_workspace_dialog)

    def _open_new_workspace_dialog(self) -> None:
        """Open the new workspace dialog after page navigation is complete."""
        if self._pages.currentWidget() is self._workspace_view:
            self._workspace_view._on_new_workspace()
        else:
            # Page not ready yet, try again shortly
            QTimer.singleShot(50, self._open_new_workspace_dialog)

    def _refresh_history_and_dashboard(self) -> None:
        history = load_scan_history()
        active_ws = get_active_workspace()
        active_ws_id = active_ws.id if active_ws else None
        filtered_history = filter_history_by_workspace(history, active_ws_id)
        self._dashboard_view.refresh(history=filtered_history)
        self._history_view.set_history(filtered_history)

    def _restore_scan_from_history(self, scan_id: str, navigate: bool = True) -> None:
        history = load_scan_history()
        target = next((r for r in history if r.get("scan_id") == scan_id), None)
        if not target:
            self._toast.show_toast("Scan history record not found.", "warning")
            return
        snapshot = target.get("result_snapshot")
        if not isinstance(snapshot, dict):
            self._toast.show_toast("Saved scan snapshot is unavailable or corrupted.", "warning")
            return

        restored = dict(snapshot)
        restored["_restored_from_history"] = True
        restored["_history_scan_id"] = scan_id
        if not restored.get("sha256") and target.get("sha256"):
            restored["sha256"] = target.get("sha256")

        meta = restored.get("metadata") or {}
        raw_input_type = str(restored.get("input_type") or "").strip().lower()
        meta_input_type = str(meta.get("input_type") or "").strip().lower()
        hist_input_type = str(target.get("input_type") or "").strip().lower()
        scan_ctx = str(restored.get("scan_context") or meta.get("scan_context") or "").strip().lower()
        is_sb = (
            scan_ctx == "source_backend"
            or raw_input_type == "source_files"
            or meta_input_type == "source_files"
            or hist_input_type == "source file"
            or meta.get("app_name") == "Source / Backend Analysis"
        )

        if is_sb:
            if not restored.get("scan_mode") and target.get("scan_mode"):
                restored["scan_mode"] = target.get("scan_mode")
            sb_file_path = str(target.get("file_path") or restored.get("project_path") or "")
            is_archive = raw_input_type == "project_archive" or hist_input_type == "zip" or sb_file_path.lower().endswith(".zip")
            self._sb_empty.hide()
            self._sb_info.show()
            if is_archive:
                self._sb_project_path = sb_file_path or target.get("file_name")
                self._sb_file_paths = None
                self._sb_lbl_input_type.setText("Source Project Archive (.zip)")
                self._sb_lbl_file_count.setText(str(meta.get("source_files") or "Archive (restored)"))
                self._sb_file_list.hide()
            else:
                self._sb_project_path = None
                self._sb_file_paths = [sb_file_path] if sb_file_path else [str(target.get("file_name") or "source_files")]
                file_cnt = int(meta.get("files_count") or len(self._sb_file_paths))
                self._sb_lbl_input_type.setText("Individual Source Files")
                self._sb_lbl_file_count.setText(str(file_cnt))
                self._sb_file_list.setPlainText(str(meta.get("file_name") or target.get("file_name") or ""))
                self._sb_file_list.show()
            self._sb_lbl_total_size.setText("Restored snapshot")
            self._on_sb_scan_completed(restored)
            if navigate:
                self._sidebar.set_current(2)
                self._on_page_selected(2)
            self._sb_scan_log.append_log(
                f"Restored Source/Backend scan from history: {target.get('file_name')} ({target.get('display_time')}).",
                "INFO",
            )
            return

        self._scan_mode = str(target.get("scan_mode") or self._scan_mode)

        is_project = bool(
            restored.get("project_path") or restored.get("input_type") == "project_archive"
        )
        if is_project:
            self._apk_path = None
            self._project_path = target.get("file_path") or restored.get("project_path") or target.get("file_name")
            self._sha256 = None
            self._apk_metadata = None
            self._lbl_input_type.setText("Source Project Archive (.zip)")
            self._lbl_package.setText("Source Project")
            self._lbl_version.setText("—")
            self._lbl_sdk.setText("—")
            self._lbl_hash.setText("Restored from history")
            self._manifest_panel.clear("Not applicable — source project archive.")
            self._permission_panel.clear("Not applicable — source project archive.")
        else:
            self._project_path = None
            self._apk_path = target.get("file_path") or target.get("file_name")
            self._sha256 = target.get("sha256") or ""
            self._apk_metadata = meta
            self._lbl_input_type.setText("Android APK (.apk)")
            self._lbl_package.setText(str(meta.get("package_name") or "—"))
            vn = meta.get("version_name") or ""
            vc = meta.get("version_code") or ""
            self._lbl_version.setText(f"{vn} ({vc})" if vn else "—")
            self._lbl_sdk.setText(
                f"Min {meta.get('min_sdk', '?') or '?'}  /  Target {meta.get('target_sdk', '?') or '?'}"
            )
            self._lbl_hash.setText(self._sha256 or "Restored from history")

        self._ws_empty.hide()
        self._ws_info.show()
        self._lbl_name.setText(str(target.get("file_name") or "Restored Scan"))
        self._lbl_size.setText("Restored snapshot")

        self._on_scan_completed(restored)
        if navigate:
            self._sidebar.set_current(1)
            self._on_page_selected(1)
        self._scan_log.append_log(
            f"Restored scan from history: {target.get('file_name')} ({target.get('display_time')}).",
            "INFO",
        )

    def _delete_history_record(self, scan_id: str) -> None:
        if delete_scan_record(scan_id, max_records=self._history_retention):
            self._history_exit.deleted(scan_id)
            self._refresh_history_and_dashboard()
            self._toast.show_toast("Scan history record deleted.", "info")

    def _clear_all_history(self) -> None:
        if clear_scan_history():
            self._refresh_history_and_dashboard()
            self._toast.show_toast("Scan history cleared.", "info")

    def _on_settings_applied(self, values: dict) -> None:
        self._default_export_dir = str(values.get("default_export_dir") or "").strip()
        self._remember_last_dir = bool(values.get("remember_last_dir", True))
        self._confirm_history_delete = bool(values.get("confirm_history_delete", True))
        self._history_retention = max(
            5, min(500, int(values.get("history_retention", DEFAULT_MAX_HISTORY)))
        )
        self._audit_logging_enabled = bool(values.get("audit_logging_enabled", True))
        self._auto_policy_eval = bool(values.get("auto_policy_eval", True))
        if "active_policy_id" in values:
            pol_id = str(values.get("active_policy_id") or "") or None
            current_pol = get_active_policy()
            current_pol_id = current_pol.id if current_pol else None
            if pol_id != current_pol_id:
                set_active_policy(pol_id)
                self._on_policy_changed(pol_id or "")
        self._scan_log.set_expanded(bool(values.get("scan_log_expanded", False)))
        self._settings_view.save_to_settings(self._get_settings())
        apply_history_retention(self._history_retention)
        self._refresh_history_and_dashboard()
        if self._audit_logging_enabled:
            log_settings_changed([{"key": k, "value": v} for k, v in sorted(values.items())])
        self._toast.show_toast("Preferences saved.", "success")

    def _on_mode_changed(self, index: int) -> None:
        name, desc = _SCAN_MODES[index]
        self._scan_mode = name
        self._mode_desc.setText(desc)

    def _on_browse(self) -> None:
        start_dir = (
            self._last_dir
            if self._remember_last_dir and self._last_dir and os.path.isdir(self._last_dir)
            else ""
        )
        path, _ = QFileDialog.getOpenFileName(
            self,
            "Select APK or Project Archive",
            start_dir,
            "Supported Files (*.apk *.zip);;Android APK (*.apk);;Project Archive (*.zip)"
        )
        if not path:
            return
        self._validate_and_load_file(path, from_drop=False)


    def _on_reset(self) -> None:
        if self._is_hashing():
            self._cancel_hash_worker(silent=True)
        self._apk_path = None
        self._project_path = None
        self._sha256 = None
        self._hash_target_path = None
        self._apk_metadata = None
        self._scan_results = None

        self._ws_info.hide()
        self._ws_hash_row.hide()
        self._ws_hash_progress.setValue(0)
        self._lbl_input_type.setText("")
        self._ws_empty.show()
        self._ws_error.clear_notice()
        self._cache_badge.hide()
        self._manifest_panel.clear()
        self._permission_panel.clear()
        self._clear_results()
        self._reset_progress()
        self._summary_grid.hide()
        self._summary_empty.show()
        self._perf_lbl.hide()
        self._perf_detail.hide()
        self._topbar.set_status("Ready", "ok")
        self._scan_log.append_log("Workspace reset.", "INFO")
        self._update_ui_state()

    
    def _on_start_scan(self) -> None:
        if self._project_path is None:
            if not self._sha256 or not self._apk_path or not self._apk_metadata:
                self._ws_error.show_notice(
                    "APK not ready. Wait for hash calculation to complete.",
                    "warn"
                )
                return

        if self._scan_thread and self._scan_thread.isRunning():
            return

        self._clear_results()
        self._reset_progress()
        self._summary_empty.show()
        self._summary_grid.hide()
        self._perf_lbl.hide()
        self._perf_detail.hide()
        self._cache_badge.hide()

        self._scan_start_time = time.perf_counter()
        self._elapsed_timer.start()

        self._prog_status.set_status("Running", "busy")
        self._prog_stage.setText(f"Starting {self._scan_mode}...")
        self._prog_bar.setValue(5)
        self._topbar.set_status(f"{self._scan_mode} running...", "busy")

        target_name = os.path.basename(self._project_path or self._apk_path or "input")
        self._last_logged_status = ""
        self._scan_log.append_log(f"Started {self._scan_mode} on {target_name}.", "INFO")
        if self._audit_logging_enabled:
            active_ws = get_active_workspace()
            if not log_scan_started(
                scan_id=target_name,
                scan_mode=self._scan_mode,
                workspace=active_ws.id if active_ws else None,
                project=target_name,
            ):
                self._scan_log.append_log("Warning: failed to write audit log entry.", "WARN")

        self._update_ui_state()
        self._start_scan_worker()

    def _on_cancel(self) -> None:
        if self._scan_worker:
            self._scan_worker.request_cancel()
        self._prog_status.set_status("Cancelling...", "warn")
        self._prog_stage.setText("Cancellation requested. Waiting for current stage to finish...")
        self._topbar.set_status("Cancelling...", "warn")
        self._scan_log.append_log("Scan cancellation requested.", "WARN")

    # -----------------------------------------------------------------------
    # Hash Worker
    # -----------------------------------------------------------------------

    def _start_hash_worker(self, apk_path: str) -> None:
        # Ensure apk_loader (and androguard) initializes on the main thread
        # before spawning HashWorker in a background QThread.
        import app.core.apk_loader  # noqa: F401

        self._hash_target_path = apk_path
        self._ws_hash_progress.setValue(0)
        self._ws_hash_row.show()
        self._hash_thread = QThread()
        self._hash_worker = HashWorker(apk_path)
        self._hash_worker.moveToThread(self._hash_thread)

        self._hash_thread.started.connect(self._hash_worker.run)
        self._hash_worker.finished.connect(self._hash_thread.quit)
        self._hash_worker.finished.connect(self._hash_worker.deleteLater)
        self._hash_thread.finished.connect(self._on_hash_thread_done)
        self._hash_thread.finished.connect(self._hash_thread.deleteLater)
        self._hash_worker.progress.connect(self._on_hash_progress)
        self._hash_worker.finished_hash.connect(self._on_hash_done)
        self._hash_worker.failed.connect(self._on_hash_failed)

        self._hash_thread.start()

    def _cancel_hash_worker(self, silent: bool = False) -> None:
        """Cancel an in-progress SHA-256 hash calculation."""
        if self._hash_worker is not None:
            self._hash_worker.request_cancel()
        self._hash_target_path = None
        self._ws_hash_row.hide()
        self._ws_hash_progress.setValue(0)
        if not silent:
            self._lbl_hash.setText("Cancelled")
            self._ws_error.show_notice("File processing cancelled.", "warn")
            self._topbar.set_status("Cancelled", "warn")
            self._scan_log.append_log("File processing / SHA-256 calculation cancelled.", "WARN")
            self._update_ui_state()

    @Slot(int)
    def _on_hash_progress(self, pct: int) -> None:
        if not self._apk_path or self._hash_target_path != self._apk_path:
            return
        self._ws_hash_progress.setValue(pct)
        self._lbl_hash.setText(f"Calculating SHA-256... {pct}%")

    @Slot()
    def _on_hash_thread_done(self) -> None:
        self._hash_thread = None
        self._hash_worker = None

    @Slot(str)
    def _on_hash_done(self, digest: str) -> None:
        if not self._apk_path or self._hash_target_path != self._apk_path:
            return
        self._ws_hash_row.hide()
        self._ws_hash_progress.setValue(100)
        self._sha256 = digest
        self._lbl_hash.setText(f"{digest[:32]}\n{digest[32:]}")

        # Load lightweight APK metadata (no DEX).
        try:
            from app.core.apk_loader import load_apk_metadata
            self._apk_metadata = load_apk_metadata(self._apk_path)
            self._lbl_package.setText(self._apk_metadata.get("package_name", "—"))
            vn = self._apk_metadata.get("version_name", "") or ""
            vc = self._apk_metadata.get("version_code", "") or ""
            self._lbl_version.setText(f"{vn} ({vc})" if vn else "—")
            min_sdk = self._apk_metadata.get("min_sdk", "?") or "?"
            tgt_sdk = self._apk_metadata.get("target_sdk", "?") or "?"
            self._lbl_sdk.setText(f"Min {min_sdk}  /  Target {tgt_sdk}")
            self._ws_error.clear_notice()
            self._refresh_apk_inspector()
            perm_count = len(self._apk_metadata.get("permissions") or [])
            pkg = self._apk_metadata.get("package_name") or os.path.basename(self._apk_path)
            self._scan_log.append_log(
                f"SHA-256 verified and manifest parsed for {pkg} ({perm_count} permissions).",
                "INFO",
            )
        except Exception as exc:
            self._ws_error.show_notice(f"APK metadata error: {exc}", "warn")
            self._apk_metadata = {
                "package_name": "", "app_name": None,
                "version_name": None, "version_code": None,
                "min_sdk": None, "target_sdk": None, "max_sdk": None,
                "permissions": [], "file_size": os.path.getsize(self._apk_path),
                "file_name": os.path.basename(self._apk_path),
                "apk_object": None,
            }
            self._manifest_panel.set_manifest_data({
                "available": False,
                "error": f"Unable to parse AndroidManifest.xml: {exc}",
            })
            self._permission_panel.clear(f"Permissions unavailable: {exc}")
            self._scan_log.append_log(f"APK manifest parsing warning: {exc}", "WARN")

        self._topbar.set_status("Ready", "ok")
        self._update_ui_state()

    @Slot(str)
    def _on_hash_failed(self, error: str) -> None:
        if not self._apk_path or self._hash_target_path != self._apk_path:
            return
        self._ws_hash_row.hide()
        self._ws_hash_progress.setValue(0)
        self._ws_error.show_notice(f"Hash error: {error}", "error")
        self._lbl_hash.setText("Error")
        self._topbar.set_status("Hash error", "error")
        self._scan_log.append_log(f"SHA-256 calculation failed: {error}", "ERROR")
        self._update_ui_state()

    def _refresh_apk_inspector(self, scan_result: dict | None = None) -> None:
        summary = extract_manifest_summary(self._apk_metadata, scan_result)
        self._manifest_panel.set_manifest_data(summary)
        self._permission_panel.set_permissions(summary.get("permissions"))

    # -----------------------------------------------------------------------
    # Scan Worker
    # -----------------------------------------------------------------------

    
    def _start_scan_worker(self) -> None:
        self._scan_thread = QThread()

        if self._project_path:
            self._scan_worker = ProjectScanWorker(
                self._project_path,
                self._scan_mode
            )
        else:
            self._scan_worker = ScanWorker(
                self._apk_path,
                self._apk_metadata,
                self._sha256,
                self._scan_mode,
            )

        self._scan_worker.moveToThread(self._scan_thread)

        self._scan_thread.started.connect(self._scan_worker.run)
        self._scan_worker.finished.connect(self._scan_thread.quit)
        self._scan_worker.finished.connect(self._scan_worker.deleteLater)
        self._scan_thread.finished.connect(self._on_scan_thread_done)
        self._scan_thread.finished.connect(self._scan_thread.deleteLater)

        self._scan_worker.progress.connect(self._on_scan_progress)
        self._scan_worker.status.connect(self._on_scan_status)
        self._scan_worker.scan_completed.connect(self._on_scan_completed)
        self._scan_worker.scan_failed.connect(self._on_scan_failed)

        self._scan_thread.start()
        if hasattr(self, "_apk_radar"):
            self._apk_radar.set_scan_state(state="scanning", progress=0, stage="Initializing APK scan...")


    @Slot(int)
    def _on_scan_progress(self, value: int) -> None:
        self._prog_bar.setValue(value)
        if hasattr(self, "_apk_radar"):
            self._apk_radar.set_scan_state(
                state="scanning",
                progress=value,
                stage=self._prog_stage.text(),
                elapsed_seconds=float(self._prog_elapsed.text().rstrip("s") or 0.0) if hasattr(self, "_prog_elapsed") else 0.0,
            )

    @Slot(str)
    def _on_scan_status(self, text: str) -> None:
        self._prog_stage.setText(text)
        if hasattr(self, "_apk_radar"):
            self._apk_radar.set_scan_state(state="scanning", progress=self._prog_bar.value(), stage=text)
        if text and text != self._last_logged_status:
            self._last_logged_status = text
            self._scan_log.append_log(text, "INFO")

    @Slot(dict)
    def _on_scan_completed(self, result: dict) -> None:
        self._elapsed_timer.stop()

        if not isinstance(result, dict):
            self._on_scan_failed("Invalid scan result received.")
            return

        if result.get("canceled"):
            self._prog_bar.setValue(0)
            self._prog_status.set_status("Cancelled", "warn")
            self._prog_stage.setText("Scan cancelled.")
            if hasattr(self, "_apk_radar"):
                self._apk_radar.set_scan_state(state="cancelled", progress=0, stage="Scan cancelled.")
            self._topbar.set_status("Cancelled", "warn")
            self._scan_log.append_log("Scan cancelled; results were not recorded.", "WARN")
            self._update_ui_state()
            return

        if result.get("success") is False:
            err = str(result.get("error") or "Scan did not complete successfully.")
            self._on_scan_failed(err)
            return

        self._scan_results = result
        if not self._sha256 and result.get("sha256"):
            self._sha256 = str(result["sha256"])
            self._lbl_hash.setText(
                f"{self._sha256[:32]}\n{self._sha256[32:]}"
                if len(self._sha256) == 64 else self._sha256
            )
        findings = result.get("findings", [])
        summary = result.get("summary", {})
        total_findings = self._result_total_findings(result)
        metadata = result.get("metadata", {})
        cache_hit = result.get("cache_hit", False)

        # Restore false-positive status from persistent store before populating model
        # while preserving deterministic IDs, evidence, and original status.
        from app.core.false_positive_store import load_false_positive_ids
        fp_ids = load_false_positive_ids()
        if fp_ids and findings:
            for finding in findings:
                fid = finding.get("id")
                if fid and fid in fp_ids:
                    orig_status = str(finding.get("status") or "Potential").strip() or "Potential"
                    if orig_status.lower() != "false positive":
                        finding["_original_status"] = orig_status
                    finding["false_positive"] = True
                    finding["status"] = "False Positive"

        # Populate findings model (preserve underlying dicts & deterministic IDs; paginate huge sets).
        db_scan_id = result.get("db_scan_id")
        if db_scan_id and (len(findings) > 500 or result.get("findings_in_db") or total_findings > 500):
            if fp_ids:
                from app.core.findings_db import update_finding_fp_in_db
                for fid in fp_ids:
                    update_finding_fp_in_db(str(db_scan_id), str(fid), True)
            self._findings_model.load_from_db(str(db_scan_id), page_size=250)
        else:
            self._findings_model.set_findings(findings)
        if result.get("partial") or summary.get("warnings"):
            for warn_msg in (summary.get("warnings") or ["Scan completed partially due to resource limits."]):
                self._scan_log.append_log(f"[PARTIAL/LIMIT] {warn_msg}", "WARN")

        self._findings_proxy.set_search_text(self._findings_search.text())
        self._findings_table.configure_columns()
        self._findings_table.scrollToTop()
        self._findings_hub_tabs.setCurrentIndex(0)
        self._refresh_findings_view_state()

        apk_scan_id = self._derive_scan_id(result)
        self._active_apk_scan_id = apk_scan_id
        self._last_reader_scan_id = apk_scan_id
        if self._detail_dialog is not None:
            self._detail_dialog.set_scan_context(
                apk_scan_id,
                preserve_existing=bool(result.get("_restored_from_history")),
            )

        # Refresh manifest & permission views when result corresponds to an APK scan.
        is_project = bool(
            result.get("project_path") or result.get("input_type") == "project_archive"
        )
        if not is_project and (
            self._apk_path is not None
            or self._apk_metadata is not None
            or any(k in metadata for k in ("activities", "services", "receivers", "providers", "permissions"))
        ):
            self._refresh_apk_inspector(result)

        # Update summary panel.
        sev_counts = summary.get("severity_counts", {})
        self._sum_labels["total"].setText(str(total_findings))
        self._sum_labels["critical"].setText(str(sev_counts.get("Critical", 0)))
        self._sum_labels["high"].setText(str(sev_counts.get("High", 0)))
        self._sum_labels["medium"].setText(str(sev_counts.get("Medium", 0)))
        self._sum_labels["low"].setText(str(sev_counts.get("Low", 0)))
        self._sum_labels["info"].setText(str(sev_counts.get("Informational", 0)))
        dur = summary.get("scan_duration", 0)
        self._sum_labels["duration"].setText(f"{dur:.2f}s")
        self._sum_labels["cache"].setText("Cache hit" if cache_hit else "Live scan")
        self._summary_empty.hide()
        self._summary_grid.show()

        # Performance breakdown.
        timings = summary.get("timings", {})
        if timings:
            lines = [f"  {k}: {v:.3f}s" for k, v in timings.items()]
            self._perf_detail.setText("\n".join(lines))
            self._perf_lbl.show()
            self._perf_detail.show()

        # Cache status badge.
        if cache_hit:
            self._cache_badge.setText("Results loaded from cache")
            self._cache_badge.show()
        else:
            self._cache_badge.hide()

        # Progress display.
        is_incomplete = self._is_scan_incomplete(result)
        self._prog_bar.setValue(100)
        self._prog_status.set_status("Partial" if is_incomplete else "Complete", "warn" if is_incomplete else "ok")
        self._prog_stage.setText(
            f"{self._scan_mode} {'completed partially' if is_incomplete else 'completed'}. "
            f"{total_findings} finding(s) detected."
        )
        self._prog_notice.clear_notice()
        if hasattr(self, "_apk_radar"):
            self._apk_radar.set_scan_state(
                state="complete",
                progress=100,
                stage=self._prog_stage.text(),
                elapsed_seconds=float(dur or 0.0),
                findings_count=total_findings,
            )
        self._topbar.set_status("Scan partial" if is_incomplete else "Scan complete", "warn" if is_incomplete else "ok")
        apk_target = (result.get("metadata") or {}).get("package_name") or (result.get("metadata") or {}).get("file_name") or result.get("project_identity") or ""
        if apk_target:
            self._topbar.set_project(str(apk_target))

        toast_msg = (
            f"{self._scan_mode} incomplete (partial/failed files): {total_findings} finding(s)."
            if is_incomplete
            else f"{self._scan_mode} completed: {total_findings} finding(s)."
        )
        if cache_hit:
            toast_msg += " (Cached)"
        self._toast.show_toast(toast_msg, "warning" if is_incomplete else "success")
        self._scan_log.append_log(
            f"{self._scan_mode} {'completed partially' if is_incomplete else 'completed'} — "
            f"{total_findings} finding(s) in {dur:.2f}s ({'cache hit' if cache_hit else 'live scan'}).",
            "WARN" if is_incomplete else "OK",
        )
        if not result.get("_restored_from_history"):
            raw_manifest_xml = None
            if (
                hasattr(self, "_manifest_panel")
                and self._manifest_panel._btn_toggle_xml.isEnabled()
            ):
                raw_manifest_xml = self._manifest_panel._xml_edit.toPlainText() or None
            # Get project metadata for this project identity
            project_identity = result.get("project_identity") or ""
            project_metadata = get_project_metadata(project_identity) if project_identity else {}
            rec = record_completed_scan(
                result,
                file_path=self._project_path or self._apk_path,
                scan_mode=self._scan_mode,
                sha256=self._sha256,
                status="Partial" if is_incomplete else "Completed",
                max_records=self._history_retention,
                manifest_xml=raw_manifest_xml,
                project_metadata=project_metadata,
            )
            if rec is not None and isinstance(self._scan_results, dict):
                self._scan_results["_history_scan_id"] = rec.get("scan_id")
                if not project_identity and rec.get("project_identity"):
                    project_identity = str(rec["project_identity"])
                    self._scan_results["project_identity"] = project_identity
            if project_identity:
                from app.core.remediation import verify_remediation_against_rescan
                prev_mode = "Standard Scan"
                for hrec in load_scan_history():
                    if (
                        hrec.get("scan_id") != (rec.get("scan_id") if rec else None)
                        and hrec.get("project_identity") == project_identity
                        and str(hrec.get("status") or "").lower() == "completed"
                    ):
                        prev_mode = str(hrec.get("scan_mode") or "Standard Scan")
                        break
                verify_findings = self._resolve_result_findings(result)
                ver_res = verify_remediation_against_rescan(
                    project_identity,
                    verify_findings,
                    scan_id=str(rec.get("scan_id") or "") if rec else "",
                    scan_mode=str(result.get("scan_mode") or self._scan_mode),
                    previous_scan_mode=prev_mode,
                    scan_success=not is_incomplete,
                    scan_canceled=bool(result.get("canceled")),
                    fp_ids=fp_ids,
                )
                if ver_res.get("verified_fixed"):
                    self._scan_log.append_log(
                        f"Fix verification: {len(ver_res['verified_fixed'])} finding(s) verified fixed.",
                        "OK",
                    )
                if ver_res.get("reopened"):
                    self._scan_log.append_log(
                        f"Fix verification: {len(ver_res['reopened'])} finding(s) reopened (still present).",
                        "WARN",
                    )
                if ver_res.get("unable_to_verify"):
                    reason_lbl = "incomplete/partial scan" if is_incomplete else "shallower scan mode"
                    self._scan_log.append_log(
                        f"Fix verification: {len(ver_res['unable_to_verify'])} finding(s) unable to verify ({reason_lbl}).",
                        "WARN",
                    )
            self._refresh_history_and_dashboard()
        self._update_ui_state()

        # Evaluate findings against active policy
        if self._auto_policy_eval:
            eval_findings = self._resolve_result_findings(result, limit=2000)
            self._policy_view.evaluate_findings(eval_findings)

        if self._audit_logging_enabled and not result.get("_restored_from_history"):
            active_ws = get_active_workspace()
            log_scan_completed(
                scan_id=str(
                    (self._scan_results or {}).get("_history_scan_id")
                    or result.get("project_identity")
                    or "SCAN"
                ),
                findings=total_findings,
                duration=float(summary.get("scan_duration") or 0.0),
                cache_hit=bool(result.get("cache_hit", False)),
                scan_mode=self._scan_mode,
                workspace=active_ws.id if active_ws else None,
                project=str(
                    metadata.get("package_name")
                    or result.get("apk_path")
                    or result.get("project_path")
                    or ""
                ),
                status="Partial" if is_incomplete else "Completed",
                partial=is_incomplete,
            )

        # Update scan history.
        pkg = metadata.get("package_name") or os.path.basename(
            result.get("apk_path", result.get("project_path", ""))
        )
        ts = datetime.datetime.now().strftime("%H:%M:%S")
        self._scan_history.insert(0, [ts, pkg, self._scan_mode, total_findings, "Partial" if is_incomplete else "Complete"])

    @Slot(str)
    def _on_scan_failed(self, error: str) -> None:
        self._elapsed_timer.stop()
        if "cancel" in error.lower():
            if hasattr(self, "_apk_radar"):
                self._apk_radar.set_scan_state(state="cancelled", progress=self._prog_bar.value(), stage=error)
            self._prog_status.set_status("Cancelled", "warn")
            self._prog_stage.setText("Scan cancelled.")
            self._prog_notice.show_notice(error, "warn")
            self._topbar.set_status("Scan cancelled", "warn")
            self._toast.show_toast("Scan cancelled.", "warning")
            self._scan_log.append_log(f"Scan cancelled: {error}", "WARN")
            if self._audit_logging_enabled:
                active_ws = get_active_workspace()
                target_name = os.path.basename(self._project_path or self._apk_path or "input")
                log_scan_cancelled(target_name, self._scan_mode, workspace=active_ws.id if active_ws else None, project=target_name)
        else:
            if hasattr(self, "_apk_radar"):
                self._apk_radar.set_scan_state(state="error", progress=self._prog_bar.value(), stage=error)
            self._prog_status.set_status("Failed", "error")
            self._prog_stage.setText(f"Scan failed: {error}")
            self._prog_notice.show_notice(error, "error")
            self._topbar.set_status("Scan failed", "error")
            self._toast.show_toast(f"Scan failed: {error}", "error")
            self._scan_log.append_log(f"Scan failed: {error}", "ERROR")
            if self._audit_logging_enabled:
                active_ws = get_active_workspace()
                target_name = os.path.basename(self._project_path or self._apk_path or "input")
                log_scan_failed(target_name, error, self._scan_mode, workspace=active_ws.id if active_ws else None, project=target_name)

    @Slot()
    def _on_scan_thread_done(self) -> None:
        self._scan_thread = None
        self._scan_worker = None
        self._elapsed_timer.stop()
        self._update_ui_state()

    # -----------------------------------------------------------------------
    # Findings search, table & details helpers
    # -----------------------------------------------------------------------

    def _on_search_changed(self, text: str) -> None:
        self._findings_proxy.set_search_text(text)
        self._refresh_findings_view_state()

    def _clear_search(self) -> None:
        if self._findings_search.text():
            self._findings_search.clear()
        self._findings_search.setFocus()

    def _refresh_findings_view_state(self) -> None:
        total = self._findings_model.total_unfiltered_db_count()
        visible = (
            self._findings_model.total_db_count()
            if self._findings_model.is_virtual_db_mode()
            else self._findings_proxy.rowCount()
        )
        query = self._findings_search.text().strip()
        fp_count = self._findings_model.false_positive_count()
        fp_suffix = f" ({fp_count} false positive)" if fp_count > 0 else ""

        self._btn_clear_search.setEnabled(bool(query))

        if total == 0:
            self._search_empty.hide()
            self._findings_table.show()
            if self._scan_results is not None:
                self._findings_count.setText("0 findings detected")
            else:
                self._findings_count.setText("No results.")
            return

        if visible == 0 and query:
            self._search_empty.text_label.setText(
                f'No findings match "{query}". Try a different keyword or clear the filter.'
            )
            self._findings_table.hide()
            self._search_empty.show()
            self._findings_count.setText(f"0 of {total} findings shown{fp_suffix}")
            return

        self._search_empty.hide()
        self._findings_table.show()
        if query:
            self._findings_count.setText(f"{visible} of {total} findings shown{fp_suffix}")
        else:
            self._findings_count.setText(f"{total} findings detected{fp_suffix}")

    def _build_findings_context_menu(
        self, proxy_index: QModelIndex, table: FindingsTableView | None = None
    ) -> QMenu | None:
        target_table = table or self._findings_table
        finding = target_table.finding_for_proxy_index(proxy_index)
        if not finding:
            return None

        is_fp = is_finding_false_positive(finding)
        menu = QMenu(self)

        act_details = menu.addAction("View Finding Details")
        act_details.triggered.connect(lambda: self._open_finding_detail(finding))

        menu.addSeparator()

        act_mark_fp = menu.addAction("Mark as False Positive")
        act_mark_fp.setEnabled(not is_fp)
        act_mark_fp.triggered.connect(
            lambda: self._set_finding_false_positive(finding, True)
        )

        act_unmark_fp = menu.addAction("Remove False Positive status")
        act_unmark_fp.setEnabled(is_fp)
        act_unmark_fp.triggered.connect(
            lambda: self._set_finding_false_positive(finding, False)
        )

        return menu

    def _on_findings_context_menu(self, pos) -> None:
        sender_obj = self.sender()
        table = sender_obj if isinstance(sender_obj, FindingsTableView) else self._findings_table
        idx = table.indexAt(pos)
        if not idx.isValid():
            return
        table.selectRow(idx.row())
        menu = self._build_findings_context_menu(idx, table=table)
        if menu is not None:
            menu.exec(table.viewport().mapToGlobal(pos))

    def _set_finding_false_positive(self, finding: dict, is_fp: bool) -> None:
        updated_apk = self._findings_model.set_false_positive(finding, is_fp)
        updated_sb = hasattr(self, "_sb_findings_model") and self._sb_findings_model.set_false_positive(finding, is_fp)
        updated_hub = hasattr(self, "_hub_findings_model") and self._hub_findings_model.set_false_positive(finding, is_fp)
        if not (updated_apk or updated_sb or updated_hub):
            return
        if updated_apk:
            self._findings_proxy.refresh()
            self._refresh_findings_view_state()
        if updated_sb:
            self._sb_findings_proxy.refresh()
            self._sb_refresh_findings_view_state()
        if updated_hub:
            self._hub_findings_proxy.refresh()
        self._dashboard_view.refresh()

        # Get the updated finding from the active model (it may be a different dict instance)
        updated_finding = None
        for model in (self._findings_model, self._sb_findings_model, self._hub_findings_model):
            for idx in range(model.rowCount()):
                model_finding = model.finding_at(idx)
                if model_finding and model_finding.get("id") == finding.get("id"):
                    updated_finding = model_finding
                    break
            if updated_finding is not None:
                break

        if (
            self._detail_dialog is not None
            and self._detail_dialog.isVisible()
            and self._detail_dialog.current_finding is not None
            and self._detail_dialog.current_finding.get("id") == finding.get("id")
        ):
            # Pass the updated finding from the model to refresh dialog state
            self._detail_dialog.set_finding(updated_finding or finding)

        fid = finding.get("id") or "Finding"
        if self._audit_logging_enabled:
            if updated_sb and not updated_apk:
                scan_id = str((self._sb_scan_results or {}).get("_history_scan_id") or "CURRENT")
            else:
                scan_id = str(
                    (self._scan_results or {}).get("_history_scan_id")
                    or (self._sb_scan_results or {}).get("_history_scan_id")
                    or "CURRENT"
                )
            log_fp_toggled(str(fid), bool(is_fp), scan_id)
        if is_fp:
            self._toast.show_toast(f"Marked {fid} as False Positive.", "info")
            self._scan_log.append_log(f"Finding {fid} marked as False Positive.", "INFO")
        else:
            self._toast.show_toast(f"Removed False Positive status for {fid}.", "info")
            self._scan_log.append_log(
                f"Removed False Positive status for finding {fid}.", "INFO"
            )

    def _open_risk_finding_context(self, finding_or_assessment: dict) -> None:
        if not isinstance(finding_or_assessment, dict):
            return
        fid = str(finding_or_assessment.get("id") or finding_or_assessment.get("finding_id") or "").strip()
        active_findings, _ = self._get_active_intelligence_context()
        resolved = next(
            (
                f for f in active_findings
                if str(f.get("id") or f.get("finding_id") or "").strip() == fid
            ),
            None,
        )
        if resolved is None:
            resolved = dict(finding_or_assessment)
            if not resolved.get("id") and fid:
                resolved["id"] = fid
            if not resolved.get("severity") and resolved.get("original_severity"):
                resolved["severity"] = resolved["original_severity"]
        self._open_finding_detail(resolved)

    def _derive_scan_id(self, result: dict) -> str:
        """Return a stable scan ID for restored scans or a fresh unique ID for new scans."""
        if result.get("_history_scan_id"):
            return str(result["_history_scan_id"])
        if result.get("_reader_scan_id"):
            return str(result["_reader_scan_id"])
        if result.get("db_scan_id"):
            return str(result["db_scan_id"])
        import uuid
        new_id = f"scan-{uuid.uuid4().hex[:12]}"
        result["_reader_scan_id"] = new_id
        return new_id

    def _open_finding_detail(self, finding: dict) -> FindingDetailsDialog:
        if self._detail_dialog is None:
            self._detail_dialog = FindingDetailsDialog(self)
            self._detail_dialog.remediation_requested.connect(self._open_finding_in_remediation_center)
        scan_id = self._last_reader_scan_id or self._active_apk_scan_id or self._active_sb_scan_id
        self._detail_dialog.set_finding(finding, scan_id=scan_id)
        self._detail_dialog.show()
        self._detail_dialog.raise_()
        self._detail_dialog.activateWindow()
        return self._detail_dialog

    def _open_finding_in_remediation_center(self, finding: dict) -> None:
        self._sidebar.set_current(4)
        self._on_page_selected(4)
        self._remediation_view.select_finding(finding)

    def _export_from_reports_view(self, result: dict, cfg: ReportConfig) -> None:
        if self._export_thread is not None:
            self._toast.show_toast("An export is already in progress.", "warning")
            return
        ext_map = {
            "html": ("HTML Report (*.html)", "APK_Hunter_Report.html", ".html"),
            "json": ("JSON Export (*.json)", "APK_Hunter_Report.json", ".json"),
            "sarif": ("SARIF 2.1.0 (*.sarif *.json)", "APK_Hunter_Report.sarif", ".sarif"),
            "pdf": ("PDF Report (*.pdf)", "APK_Hunter_Report.pdf", ".pdf"),
            "csv": ("CSV Files (*.csv)", "APK_Hunter_Report.csv", ".csv"),
        }
        flt, default_name, ext = ext_map.get(
            cfg.format, ("HTML Report (*.html)", "APK_Hunter_Report.html", ".html")
        )
        path, _ = QFileDialog.getSaveFileName(
            self,
            f"Export {cfg.format.upper()} Report",
            self._default_export_path(default_name),
            flt,
        )
        if not path:
            return
        if not path.lower().endswith(ext):
            path += ext
        self._start_export_worker(result, path, cfg)

    def _show_finding_detail(self, item_or_index: QModelIndex | dict) -> None:
        if isinstance(item_or_index, dict):
            finding = item_or_index
        elif isinstance(item_or_index, QModelIndex):
            finding = self._findings_table.finding_for_proxy_index(item_or_index)
        else:
            finding = None
        if not finding:
            return
        self._open_finding_detail(finding)

    # -----------------------------------------------------------------------
    # Progress helpers
    # -----------------------------------------------------------------------

    def _reset_progress(self) -> None:
        self._prog_bar.setValue(0)
        self._prog_stage.setText("No scan running.")
        self._prog_status.set_status("Idle", "idle")
        self._prog_elapsed.setText("0.0s")
        self._prog_notice.clear_notice()
        if hasattr(self, "_apk_radar"):
            self._apk_radar.set_scan_state(
                state="complete",
                progress=100,
                stage=self._prog_stage.text(),
                elapsed_seconds=0.0,
                findings_count=0,
            )

    def _tick_elapsed(self) -> None:
        elapsed = time.perf_counter() - self._scan_start_time
        self._prog_elapsed.setText(f"{elapsed:.1f}s")

    # -----------------------------------------------------------------------
    # Tools panel
    # -----------------------------------------------------------------------

    def _refresh_tools(self) -> None:
        while self._tools_layout.count():
            item = self._tools_layout.takeAt(0)
            if item.widget():
                item.widget().deleteLater()

        for tool in check_tools():
            row = QWidget()
            rl = QHBoxLayout(row)
            rl.setContentsMargins(0, 0, 0, 0)
            name = QLabel(tool.name)
            badge = Badge(tool.label, "ok" if tool.available else "warn")
            row.setToolTip(tool.detail)
            rl.addWidget(name)
            rl.addStretch(1)
            rl.addWidget(badge)
            self._tools_layout.addWidget(row)

    # -----------------------------------------------------------------------
    # Clear results
    # -----------------------------------------------------------------------

    def _clear_results(self) -> None:
        if self._detail_dialog is not None and self._detail_dialog.isVisible():
            self._detail_dialog.close()
        if self._detail_dialog is not None:
            self._detail_dialog.reset_reader_position()
        self._active_apk_scan_id = None
        self._findings_model.clear()
        self._findings_table.scrollToTop()
        self._scan_results = None
        if self._findings_search.text():
            self._findings_search.blockSignals(True)
            self._findings_search.clear()
            self._findings_search.blockSignals(False)
            self._findings_proxy.set_search_text("")
        self._refresh_findings_view_state()
        self._update_ui_state()

    # -----------------------------------------------------------------------
    # Hash copy
    # -----------------------------------------------------------------------

    def _copy_hash(self) -> None:
        if self._sha256:
            QApplication.clipboard().setText(self._sha256)
            self._toast.show_toast("SHA-256 hash copied to clipboard.", "info")

    # -----------------------------------------------------------------------
    # Export helpers & CSV / PDF Export
    # -----------------------------------------------------------------------

    def _default_export_path(self, filename: str) -> str:
        if self._default_export_dir and os.path.isdir(self._default_export_dir):
            return os.path.join(self._default_export_dir, filename)
        if self._remember_last_dir and self._last_dir and os.path.isdir(self._last_dir):
            return os.path.join(self._last_dir, filename)
        return filename

    def _notify_export_success(self, label: str, file_path: str) -> None:
        folder = os.path.dirname(os.path.abspath(file_path))
        fname = os.path.basename(file_path)
        self._scan_log.append_log(f"{label}: {fname}", "OK")
        self._toast.show_toast(
            f"{label}: {fname}",
            level="success",
            action_text="Open Folder",
            action_callback=lambda p=folder: QDesktopServices.openUrl(
                QUrl.fromLocalFile(p)
            ),
        )

    def _export_csv(self) -> None:
        if not self._scan_results:
            self._toast.show_toast("Run a scan before exporting.", "warning")
            return

        path, _ = QFileDialog.getSaveFileName(
            self,
            "Save CSV Report",
            self._default_export_path("APK_Hunter_Report.csv"),
            "CSV Files (*.csv)",
        )
        if not path:
            return
        if not path.lower().endswith(".csv"):
            path += ".csv"

        try:
            cfg = ReportConfig(format="csv", include_false_positives=True)
            export_report(self._scan_results, path, cfg)
            self._notify_export_success("CSV exported successfully", path)
        except OSError as exc:
            QMessageBox.critical(self, "Export Error", str(exc))

    # -----------------------------------------------------------------------
    # PDF Export (ReportLab) & Configurable Multi-Format Export (Phase 6)
    # -----------------------------------------------------------------------

    def _export_pdf(self) -> None:
        if not self._scan_results:
            self._toast.show_toast("Run a scan before exporting.", "warning")
            return

        path, _ = QFileDialog.getSaveFileName(
            self,
            "Save PDF Report",
            self._default_export_path("APK_Hunter_Report.pdf"),
            "PDF Files (*.pdf)",
        )
        if not path:
            return
        if not path.lower().endswith(".pdf"):
            path += ".pdf"

        try:
            cfg = ReportConfig(format="pdf", include_false_positives=True)
            export_report(self._scan_results, path, cfg)
            self._notify_export_success("PDF report generated", path)
        except Exception as exc:
            QMessageBox.critical(self, "PDF Export Error", str(exc))

    def _export_history_scan(self, scan_id: str) -> None:
        history = load_scan_history()
        target = next((r for r in history if r.get("scan_id") == scan_id), None)
        if not target or not isinstance(target.get("result_snapshot"), dict):
            self._toast.show_toast("Saved scan snapshot is unavailable.", "warning")
            return
        self._export_report_dialog(result_override=target["result_snapshot"])

    def _export_report_dialog(
        self,
        result_override: dict | None = None,
        default_format: str = "html",
    ) -> None:
        target_result = result_override if result_override is not None else self._scan_results
        if not target_result:
            self._toast.show_toast("Run or open a scan before exporting.", "warning")
            return
        if self._export_thread is not None:
            self._toast.show_toast("An export is already in progress.", "warning")
            return

        dlg = ReportConfigDialog(default_format=default_format, parent=self)
        if dlg.exec() != ReportConfigDialog.DialogCode.Accepted:
            return
        cfg = dlg.build_config()

        ext_map = {
            "html": ("HTML Report (*.html)", "APK_Hunter_Report.html", ".html"),
            "json": ("JSON Export (*.json)", "APK_Hunter_Report.json", ".json"),
            "sarif": ("SARIF 2.1.0 (*.sarif *.json)", "APK_Hunter_Report.sarif", ".sarif"),
            "pdf": ("PDF Report (*.pdf)", "APK_Hunter_Report.pdf", ".pdf"),
            "csv": ("CSV Files (*.csv)", "APK_Hunter_Report.csv", ".csv"),
        }
        flt, default_name, ext = ext_map.get(
            cfg.format, ("HTML Report (*.html)", "APK_Hunter_Report.html", ".html")
        )
        path, _ = QFileDialog.getSaveFileName(
            self,
            f"Export {cfg.format.upper()} Report",
            self._default_export_path(default_name),
            flt,
        )
        if not path:
            return
        if not path.lower().endswith(ext):
            path += ext

        if os.path.exists(path):
            reply = QMessageBox.question(
                self,
                "Overwrite Existing File",
                f"'{os.path.basename(path)}' already exists. Replace it?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if reply != QMessageBox.StandardButton.Yes:
                return

        self._start_export_worker(target_result, path, cfg)

    def _start_export_worker(self, result: dict, path: str, cfg: ReportConfig) -> None:
        self._prog_status.set_status("Exporting...", "busy")
        self._prog_stage.setText(f"Generating {cfg.format.upper()} report...")
        self._prog_bar.setValue(5)
        self._scan_log.append_log(f"Starting {cfg.format.upper()} report export...", "INFO")

        self._export_thread = QThread()
        self._pending_export_meta = {
            "scan_id": str(result.get("_history_scan_id") or result.get("project_identity") or "EXPORT"),
            "format": cfg.format,
            "include_fp": bool(cfg.include_false_positives),
            "severities": sorted(cfg.severities),
        }
        self._export_worker = ExportWorker(result, path, cfg)
        self._export_worker.moveToThread(self._export_thread)

        self._export_thread.started.connect(self._export_worker.run)
        self._export_worker.finished.connect(self._export_thread.quit)
        self._export_worker.finished.connect(self._export_worker.deleteLater)
        self._export_thread.finished.connect(self._on_export_thread_done)
        self._export_thread.finished.connect(self._export_thread.deleteLater)

        self._export_worker.progress.connect(self._prog_bar.setValue)
        self._export_worker.export_completed.connect(self._on_export_completed)
        self._export_worker.export_failed.connect(self._on_export_failed)
        self._export_thread.start()

    @Slot()
    def _on_export_thread_done(self) -> None:
        self._export_thread = None
        self._export_worker = None

    @Slot(str)
    def _on_export_completed(self, path: str) -> None:
        self._prog_bar.setValue(100)
        self._prog_status.set_status("Complete", "ok")
        self._prog_stage.setText(f"Exported {os.path.basename(path)}")
        if self._audit_logging_enabled and self._pending_export_meta:
            active_ws = get_active_workspace()
            meta = self._pending_export_meta
            log_export_report(
                scan_id=meta["scan_id"],
                format=meta["format"],
                include_fp=meta["include_fp"],
                severities=meta["severities"],
                workspace=active_ws.id if active_ws else None,
                project=os.path.basename(path),
            )
        self._pending_export_meta = None
        self._notify_export_success("Report exported", path)

    @Slot(str)
    def _on_export_failed(self, error: str) -> None:
        self._prog_status.set_status("Error", "error")
        self._prog_stage.setText("Report export failed.")
        self._scan_log.append_log(f"Export failed: {error}", "ERROR")
        self._toast.show_toast(f"Export failed: {error}", "error")
