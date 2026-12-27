"""Dedicated Virus & Malware Protection Center for APK Hunter.

Provides an antivirus-style static protection module with 8 sections:
  0: Overview
  1: Quick Scan
  2: Full Scan
  3: Custom Scan (Custom File, Folder, APK, ZIP/Archive)
  4: Threat Results (details, safe cleanup guidance, quarantine, removal, FP, re-scan)
  5: Quarantine (metadata-preserving vault, restore, permanent delete)
  6: Scan History (past scans, re-scan target, delete/clear)
  7: Protection Settings (engine toggles, YARA/custom SHA-256, limits, explicit online consent)

Strict safety invariants:
  - Never executes scanned APKs, binaries, or scripts.
  - Never installs analyzed apps.
  - Never automatically deletes or modifies user files (explicit user confirmation required).
  - Offline by default; external reputation lookups require explicit consent.
"""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Any, Dict, List, Optional

from PySide6.QtCore import QObject, Qt, Signal, Slot
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QSpinBox,
    QSplitter,
    QScrollArea,
    QStackedWidget,
    QTableWidgetItem,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from app.core.clamav_integration import get_clamav_status
from app.core.malware_protection import (
    assess_threat_cleanup,
    clear_malware_history,
    delete_malware_history_record,
    delete_quarantined_file,
    list_quarantine_records,
    load_malware_history,
    load_protection_settings,
    quarantine_file,
    remove_threat_file,
    report_malware_false_positive,
    restore_quarantined_file,
    save_protection_settings,
)
from app.core.malware_scanner import (
    SCAN_MODE_INFO,
    MalwareDetection,
    MalwareScanResult,
    export_malware_report_html,
    export_malware_report_json,
    run_protection_scan,
)
from app.core.malware_signatures import add_custom_signature, get_signature_stats
from app.core.theme import (
    ACCENT,
    AMBER,
    GRAY_2,
    GRAY_4,
    GRAY_5,
    GREEN,
    ORANGE,
    RED,
    SP_2,
    SP_3,
    SP_4,
)
from app.core.yara_engine import get_yara_status
from app.gui.worker_thread import WorkerThread
from app.gui.components import (
    Badge,
    BentoPanel,
    Button,
    DataTable,
    MetricTile,
    NoticeLabel,
    ProgressPanel,
)


SECTION_TITLES = [
    "Overview",
    "Quick Scan",
    "Full Scan",
    "Custom Scan",
    "Threat Results",
    "Quarantine",
    "Scan History",
    "Protection Settings",
]


class _ProtectionWorker(QObject):
    progress = Signal(int, str)
    finished = Signal(object)
    failed = Signal(str)

    def __init__(
        self,
        target_path: Path,
        *,
        scan_mode: str,
        settings: Optional[Dict[str, Any]] = None,
        yara_rules: Optional[List[Path]] = None,
        online_consent: bool = False,
    ):
        super().__init__()
        self._target_path = Path(target_path)
        self._scan_mode = scan_mode
        self._settings = dict(settings or {})
        self._yara_rules = list(yara_rules or [])
        self._online_consent = bool(online_consent)
        self._cancel_event = threading.Event()

    def request_cancel(self) -> None:
        self._cancel_event.set()

    @Slot()
    def run(self) -> None:
        try:
            res = run_protection_scan(
                self._target_path,
                scan_mode=self._scan_mode,
                settings=self._settings,
                yara_rule_paths=self._yara_rules or None,
                online_reputation_consent=self._online_consent,
                progress_callback=lambda pct, msg: self.progress.emit(pct, msg),
                cancel_check=self._cancel_event.is_set,
                record_history=True,
                record_audit=True,
            )
            self.finished.emit(res)
        except Exception as exc:
            self.failed.emit(str(exc))


def _default_workspace_scan_dir() -> Path:
    from app.core.app_paths import get_data_root, is_frozen

    if not is_frozen():
        uploads = Path.cwd() / "uploads"
        if uploads.is_dir():
            return uploads
    data_uploads = get_data_root() / "uploads"
    if data_uploads.is_dir():
        return data_uploads
    return Path.home()


class ProtectionCenterView(QWidget):
    """Professional antivirus-style Virus & Malware Protection Center."""

    open_legacy_malware_requested = Signal()

    def __init__(self, parent: Optional[QWidget] = None):
        super().__init__(parent)
        self._current_section = 0
        self._settings: Dict[str, Any] = load_protection_settings()
        self._yara_rule_paths: List[Path] = [
            Path(p) for p in self._settings.get("yara_rule_paths", []) if str(p).strip()
        ]
        self._last_result: Optional[MalwareScanResult] = None
        self._last_target_path: Optional[Path] = None
        self._last_scan_mode: str = "Custom File Scan"
        self._thread: Optional[WorkerThread] = None
        self._worker: Optional[_ProtectionWorker] = None
        self._active_progress: Optional[ProgressPanel] = None
        self._active_log: Optional[QTextEdit] = None

        self._build_ui()
        self.refresh_all()

    # ------------------------------------------------------------------
    # UI Construction
    # ------------------------------------------------------------------

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(SP_4, SP_4, SP_4, SP_4)
        root.setSpacing(SP_3)

        # Top header bar + section pills
        hdr = QHBoxLayout()
        tbox = QVBoxLayout()
        self._page_title = QLabel("Virus & Malware Protection Center")
        self._page_title.setObjectName("PageTitle")
        self._page_sub = QLabel(
            "Offline-first multi-engine static protection: SHA-256 signatures, YARA rules, "
            "ClamAV integration, static heuristics, ZIP-bomb defense, and isolated Quarantine Vault."
        )
        self._page_sub.setWordWrap(True)
        self._page_sub.setObjectName("Muted")
        tbox.addWidget(self._page_title)
        tbox.addWidget(self._page_sub)
        hdr.addLayout(tbox, 1)

        self._section_badge = Badge("Section: Overview", level="info")
        hdr.addWidget(self._section_badge)
        self._intel_btn = Button("Malware Intelligence", variant="secondary")
        self._intel_btn.clicked.connect(self.open_legacy_malware_requested.emit)
        hdr.addWidget(self._intel_btn)
        root.addLayout(hdr)

        # Quick section switcher strip inside view
        strip = QHBoxLayout()
        strip.setSpacing(4)
        self._tab_buttons: List[Button] = []
        for idx, name in enumerate(SECTION_TITLES):
            btn = Button(name, variant="section")
            btn.setCheckable(True)
            btn.setAutoExclusive(True)
            btn.setChecked(idx == self._current_section)
            btn.clicked.connect(lambda _checked=False, i=idx: self.set_section(i))
            self._tab_buttons.append(btn)
            strip.addWidget(btn)
        strip.addStretch(1)
        root.addLayout(strip)

        self._notice = NoticeLabel()
        root.addWidget(self._notice)

        self._stack = QStackedWidget()
        self._stack.addWidget(self._build_overview_page())     # 0
        self._stack.addWidget(self._build_quick_scan_page())   # 1
        self._stack.addWidget(self._build_full_scan_page())    # 2
        self._stack.addWidget(self._build_custom_scan_page())  # 3
        self._stack.addWidget(self._build_threats_page())      # 4
        self._stack.addWidget(self._build_quarantine_page())   # 5
        self._stack.addWidget(self._build_history_page())      # 6
        self._stack.addWidget(self._build_settings_page())     # 7
        self._section_scroll = QScrollArea()
        self._section_scroll.setWidgetResizable(True)
        self._section_scroll.setWidget(self._stack)
        root.addWidget(self._section_scroll, 1)

    def _build_overview_page(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setSpacing(SP_3)

        # Protection status + engine badges
        status_panel = BentoPanel("Protection Status & Detection Engines")
        self._ov_status_badge = Badge("Offline Ready", level="ok")
        status_panel.add_header_widget(self._ov_status_badge)

        badges_row = QHBoxLayout()
        self._ov_sha_badge = Badge("SHA-256 DB: Ready", level="ok")
        self._ov_heur_badge = Badge("Static Heuristics: Active", level="ok")
        self._ov_yara_badge = Badge("YARA: Checking...")
        self._ov_clam_badge = Badge("ClamAV: Checking...")
        self._ov_net_badge = Badge("Offline Mode: Strict")
        for b in (
            self._ov_sha_badge,
            self._ov_heur_badge,
            self._ov_yara_badge,
            self._ov_clam_badge,
            self._ov_net_badge,
        ):
            badges_row.addWidget(b)
        badges_row.addStretch(1)
        status_panel.body.addLayout(badges_row)

        metrics_row = QHBoxLayout()
        self._m_scans = MetricTile("Total Scans", "0", divider=False)
        self._m_threats = MetricTile("Threats Detected", "0")
        self._m_quarantined = MetricTile("Quarantined Files", "0")
        self._m_sigs = MetricTile("Known Signatures", "0")
        for m in (self._m_scans, self._m_threats, self._m_quarantined, self._m_sigs):
            metrics_row.addWidget(m, 1)
        status_panel.body.addLayout(metrics_row)

        act_row = QHBoxLayout()
        b_quick = Button("Start Quick Scan", variant="primary")
        b_quick.clicked.connect(lambda: self.set_section(1))
        b_full = Button("Open Full Scan", variant="secondary")
        b_full.clicked.connect(lambda: self.set_section(2))
        b_custom = Button("Custom / APK / ZIP Scan", variant="secondary")
        b_custom.clicked.connect(lambda: self.set_section(3))
        b_quar = Button("Open Quarantine Vault", variant="secondary")
        b_quar.clicked.connect(lambda: self.set_section(5))
        for b in (b_quick, b_full, b_custom, b_quar):
            act_row.addWidget(b)
        act_row.addStretch(1)
        status_panel.body.addLayout(act_row)
        lay.addWidget(status_panel)

        # Supported types & safety limitations
        info_panel = BentoPanel("Supported File Types, Scanning Scope & Safety Guarantees")
        info_lbl = QLabel(
            "Supported Formats: Android Packages (.apk), ZIP/JAR/Archives (.zip, .jar, .xapk), "
            "DEX/SO/ELF/PE executables, Python/JS/Shell scripts, config & payload artifacts.\n"
            "Safety & Limitations:\n"
            "• Never executes uploaded APKs/binaries and never installs analyzed applications.\n"
            "• Enforces ZIP-bomb expansion limits, encrypted-archive detection, and path traversal filtering.\n"
            "• Static analysis inspects hashes, YARA patterns, ClamAV signatures, and code/archive heuristics only; "
            "it cannot observe runtime behavioral execution or uninspected encrypted payloads.\n"
            "• Removing suspicious entries from a folder does NOT disinfect a signed APK without rebuilding and re-signing."
        )
        info_lbl.setWordWrap(True)
        info_lbl.setStyleSheet(f"color: {GRAY_5};")
        info_panel.body.addWidget(info_lbl)
        lay.addWidget(info_panel)

        self._ov_recent_lbl = QLabel("Last scan: No protection scan recorded yet.")
        self._ov_recent_lbl.setWordWrap(True)
        self._ov_recent_lbl.setStyleSheet(f"color: {ACCENT};")
        lay.addWidget(self._ov_recent_lbl)
        lay.addStretch(1)
        return page

    def _build_scan_runner_panel(
        self,
        *,
        panel_title: str,
        mode_name: str,
        default_path: str,
        allow_dir: bool,
        allow_file: bool,
        include_mode_combo: bool = False,
    ) -> tuple[QWidget, Dict[str, Any]]:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setSpacing(SP_3)

        ctrl = BentoPanel(panel_title)
        mode_combo: Optional[QComboBox] = None
        if include_mode_combo:
            mrow = QHBoxLayout()
            mrow.addWidget(QLabel("Scan Mode:"))
            mode_combo = QComboBox()
            for m in ("Custom File Scan", "Folder Scan", "APK Scan", "ZIP/Archive Scan"):
                mode_combo.addItem(m)
            mrow.addWidget(mode_combo, 1)
            ctrl.body.addLayout(mrow)

        prow = QHBoxLayout()
        path_edit = QLineEdit(default_path)
        path_edit.setPlaceholderText("Select target file or directory...")
        prow.addWidget(path_edit, 1)
        if allow_file:
            b_file = Button("Browse File", variant="secondary")
            prow.addWidget(b_file)
        else:
            b_file = None
        if allow_dir:
            b_dir = Button("Browse Folder", variant="secondary")
            prow.addWidget(b_dir)
        else:
            b_dir = None
        ctrl.body.addLayout(prow)

        scope_lbl = QLabel()
        scope_lbl.setWordWrap(True)
        scope_lbl.setStyleSheet(f"color: {GRAY_5};")
        ctrl.body.addWidget(scope_lbl)

        def _update_scope(m_name: str) -> None:
            info = SCAN_MODE_INFO.get(m_name, {})
            scope_lbl.setText(
                f"Scope: {info.get('description', '')}\n"
                f"Supported Types: {info.get('supported_types', '')}\n"
                f"Limitations: {info.get('limitations', '')}"
            )

        _update_scope(mode_name)
        if mode_combo is not None:
            mode_combo.currentTextChanged.connect(_update_scope)

        btn_row = QHBoxLayout()
        start_btn = Button(f"Start {mode_name}", variant="primary")
        cancel_btn = Button("Cancel Scan", variant="danger")
        cancel_btn.setEnabled(False)
        btn_row.addWidget(start_btn)
        btn_row.addWidget(cancel_btn)
        btn_row.addStretch(1)
        ctrl.body.addLayout(btn_row)
        lay.addWidget(ctrl)

        progress = ProgressPanel()
        lay.addWidget(progress)

        log_panel = BentoPanel("Scan Activity Log")
        log_box = QTextEdit()
        log_box.setReadOnly(True)
        log_box.setStyleSheet(f"background: {GRAY_2}; border: 1px solid {GRAY_4};")
        log_panel.body.addWidget(log_box)
        lay.addWidget(log_panel, 1)

        if b_file is not None:
            def _pick_file() -> None:
                flt = "All Files (*.*);;APK / Archives (*.apk *.zip *.xapk)"
                p, _ = QFileDialog.getOpenFileName(self, "Select Target File", path_edit.text(), flt)
                if p:
                    path_edit.setText(p)
            b_file.clicked.connect(_pick_file)

        if b_dir is not None:
            def _pick_dir() -> None:
                p = QFileDialog.getExistingDirectory(self, "Select Target Folder", path_edit.text())
                if p:
                    path_edit.setText(p)
            b_dir.clicked.connect(_pick_dir)

        def _on_start() -> None:
            chosen_mode = mode_combo.currentText() if mode_combo is not None else mode_name
            self.start_scan(
                target_path=Path(path_edit.text().strip()),
                scan_mode=chosen_mode,
                progress_panel=progress,
                log_box=log_box,
                start_btn=start_btn,
                cancel_btn=cancel_btn,
            )

        start_btn.clicked.connect(_on_start)
        cancel_btn.clicked.connect(self.cancel_scan)

        refs = {
            "path_edit": path_edit,
            "mode_combo": mode_combo,
            "scope_lbl": scope_lbl,
            "start_btn": start_btn,
            "cancel_btn": cancel_btn,
            "progress": progress,
            "log_box": log_box,
        }
        return page, refs

    def _build_quick_scan_page(self) -> QWidget:
        page, refs = self._build_scan_runner_panel(
            panel_title="Quick Scan — Workspace & Upload Triage",
            mode_name="Quick Scan",
            default_path=str(_default_workspace_scan_dir()),
            allow_dir=True,
            allow_file=True,
        )
        self._quick_refs = refs
        return page

    def _build_full_scan_page(self) -> QWidget:
        page, refs = self._build_scan_runner_panel(
            panel_title="Full Scan — Comprehensive Multi-Engine Inspection",
            mode_name="Full Scan",
            default_path=str(Path.home()),
            allow_dir=True,
            allow_file=True,
        )
        self._full_refs = refs
        return page

    def _build_custom_scan_page(self) -> QWidget:
        page, refs = self._build_scan_runner_panel(
            panel_title="Custom Scan — File, Folder, APK & ZIP/Archive Modes",
            mode_name="Custom File Scan",
            default_path="",
            allow_dir=True,
            allow_file=True,
            include_mode_combo=True,
        )
        self._custom_refs = refs
        return page

    def _build_threats_page(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setSpacing(SP_3)

        top = QHBoxLayout()
        self._th_verdict_badge = Badge("Verdict: No Scan Yet", level="info")
        self._th_summary_lbl = QLabel("Run a scan or select a detection to inspect evidence and cleanup actions.")
        self._th_summary_lbl.setWordWrap(True)
        self._th_summary_lbl.setObjectName("Muted")
        top.addWidget(self._th_verdict_badge)
        top.addWidget(self._th_summary_lbl, 1)

        self._th_rescan_btn = Button("Re-scan to Verify", variant="primary")
        self._th_cancel_btn = Button("Cancel", variant="danger")
        self._th_cancel_btn.setEnabled(False)
        self._th_export_json_btn = Button("Export JSON", variant="secondary")
        self._th_export_html_btn = Button("Export HTML", variant="secondary")
        self._th_rescan_btn.clicked.connect(self.rescan_last_target)
        self._th_cancel_btn.clicked.connect(self.cancel_scan)
        self._th_export_json_btn.clicked.connect(lambda: self._export_last("json"))
        self._th_export_html_btn.clicked.connect(lambda: self._export_last("html"))
        top.addWidget(self._th_rescan_btn)
        top.addWidget(self._th_cancel_btn)
        top.addWidget(self._th_export_json_btn)
        top.addWidget(self._th_export_html_btn)
        lay.addLayout(top)

        self._th_rescan_progress = ProgressPanel()
        self._th_rescan_progress.hide()
        lay.addWidget(self._th_rescan_progress)

        split = QSplitter(Qt.Orientation.Vertical)
        self._th_table = DataTable([
            "Severity",
            "Threat Name",
            "Category",
            "Affected File",
            "Engine",
            "Confidence",
            "Status",
            "Recommended Action",
        ])
        self._th_table.itemSelectionChanged.connect(self._on_threat_selected)
        split.addWidget(self._th_table)

        detail_panel = BentoPanel("Threat Evidence, Safe Cleanup & User-Approved Actions")
        self._th_detail_box = QTextEdit()
        self._th_detail_box.setReadOnly(True)
        self._th_detail_box.setStyleSheet(f"background: {GRAY_2}; border: 1px solid {GRAY_4};")
        detail_panel.body.addWidget(self._th_detail_box, 1)

        act_row = QHBoxLayout()
        self._btn_quarantine = Button("Quarantine File", variant="primary")
        self._btn_remove = Button("Remove Safely (Backup)", variant="danger")
        self._btn_fp = Button("Report False Positive", variant="secondary")
        self._btn_quarantine.clicked.connect(self._ui_quarantine_selected)
        self._btn_remove.clicked.connect(self._ui_remove_selected)
        self._btn_fp.clicked.connect(self._ui_report_fp_selected)
        act_row.addWidget(self._btn_quarantine)
        act_row.addWidget(self._btn_remove)
        act_row.addWidget(self._btn_fp)
        act_row.addStretch(1)
        detail_panel.body.addLayout(act_row)
        self._th_rescan_log = QTextEdit()
        self._th_rescan_log.setReadOnly(True)
        self._th_rescan_log.setMaximumHeight(95)
        self._th_rescan_log.setStyleSheet(f"background: {GRAY_2}; border: 1px solid {GRAY_4};")
        self._th_rescan_log.hide()
        detail_panel.body.addWidget(self._th_rescan_log)
        split.addWidget(detail_panel)
        split.setSizes([300, 260])

        lay.addWidget(split, 1)
        return page

    def _build_quarantine_page(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setSpacing(SP_3)

        hdr = QHBoxLayout()
        info = QLabel(
            "Quarantined files are safely isolated in the encrypted-metadata vault (.quar) "
            "with SHA-256 verification and original path/timestamp metadata preserved."
        )
        info.setWordWrap(True)
        info.setObjectName("Muted")
        hdr.addWidget(info, 1)
        self._q_refresh_btn = Button("Refresh", variant="secondary")
        self._q_refresh_btn.clicked.connect(self.refresh_quarantine)
        hdr.addWidget(self._q_refresh_btn)
        lay.addLayout(hdr)

        self._q_table = DataTable([
            "ID",
            "Status",
            "Threat Name",
            "Original File",
            "Size (bytes)",
            "SHA-256",
            "Quarantined At",
        ])
        self._q_table.itemSelectionChanged.connect(self._on_quarantine_selected)
        lay.addWidget(self._q_table, 1)

        self._q_detail = QTextEdit()
        self._q_detail.setReadOnly(True)
        self._q_detail.setMaximumHeight(110)
        self._q_detail.setStyleSheet(f"background: {GRAY_2}; border: 1px solid {GRAY_4};")
        lay.addWidget(self._q_detail)

        act = QHBoxLayout()
        self._q_restore_btn = Button("Restore Selected", variant="primary")
        self._q_delete_btn = Button("Delete Permanently", variant="danger")
        self._q_restore_btn.clicked.connect(self._ui_restore_selected_quarantine)
        self._q_delete_btn.clicked.connect(self._ui_delete_selected_quarantine)
        act.addWidget(self._q_restore_btn)
        act.addWidget(self._q_delete_btn)
        act.addStretch(1)
        lay.addLayout(act)
        return page

    def _build_history_page(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setSpacing(SP_3)

        hdr = QHBoxLayout()
        lbl = QLabel("Protection Scan History (local persistent ledger across protection modes and malware scans).")
        lbl.setObjectName("Muted")
        lbl.setWordWrap(True)
        hdr.addWidget(lbl, 1)
        self._h_rescan_btn = Button("Re-scan Selected", variant="primary")
        self._h_cancel_btn = Button("Cancel", variant="danger")
        self._h_cancel_btn.setEnabled(False)
        self._h_del_btn = Button("Delete Entry", variant="secondary")
        self._h_clear_btn = Button("Clear History", variant="danger")
        self._h_rescan_btn.clicked.connect(self._ui_rescan_history_selected)
        self._h_cancel_btn.clicked.connect(self.cancel_scan)
        self._h_del_btn.clicked.connect(self._ui_delete_history_selected)
        self._h_clear_btn.clicked.connect(self._ui_clear_history)
        hdr.addWidget(self._h_rescan_btn)
        hdr.addWidget(self._h_cancel_btn)
        hdr.addWidget(self._h_del_btn)
        hdr.addWidget(self._h_clear_btn)
        lay.addLayout(hdr)

        self._h_rescan_progress = ProgressPanel()
        self._h_rescan_progress.hide()
        lay.addWidget(self._h_rescan_progress)

        self._h_table = DataTable([
            "Scan ID",
            "Timestamp",
            "Mode",
            "Target",
            "Verdict",
            "Threats",
            "Files",
            "Duration (s)",
        ])
        lay.addWidget(self._h_table, 1)

        self._h_rescan_log = QTextEdit()
        self._h_rescan_log.setReadOnly(True)
        self._h_rescan_log.setMaximumHeight(110)
        self._h_rescan_log.setStyleSheet(f"background: {GRAY_2}; border: 1px solid {GRAY_4};")
        self._h_rescan_log.hide()
        lay.addWidget(self._h_rescan_log)
        return page

    def _build_settings_page(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setSpacing(SP_3)

        engines_panel = BentoPanel("Detection Engines & Resource Limits")
        self._s_sha = QCheckBox("Enable Built-in & Custom SHA-256 Signature Matching")
        self._s_heur = QCheckBox("Enable Static Malware & Obfuscation Heuristics")
        self._s_yara = QCheckBox("Enable YARA Rule Scanning (when yara-python is available)")
        self._s_clam = QCheckBox("Enable ClamAV Engine Integration (when clamd/clamscan is installed)")
        self._s_arch = QCheckBox("Inspect Archives (ZIP / APK / JAR) with ZIP-Bomb & Traversal Defenses")
        self._s_backup = QCheckBox("Create Backup Copy (.bak) Before User-Approved Threat File Removal")
        for cb in (self._s_sha, self._s_heur, self._s_yara, self._s_clam, self._s_arch, self._s_backup):
            engines_panel.body.addWidget(cb)

        lim_row = QHBoxLayout()
        lim_row.addWidget(QLabel("Max Single File Size (MB):"))
        self._s_max_mb = QSpinBox()
        self._s_max_mb.setRange(1, 1024)
        lim_row.addWidget(self._s_max_mb)
        lim_row.addWidget(QLabel("Max Archive Entries:"))
        self._s_max_entries = QSpinBox()
        self._s_max_entries.setRange(10, 50000)
        lim_row.addWidget(self._s_max_entries)
        lim_row.addStretch(1)
        engines_panel.body.addLayout(lim_row)

        yrow = QHBoxLayout()
        yrow.addWidget(QLabel("YARA Rule Paths:"))
        self._s_yara_edit = QLineEdit()
        self._s_yara_edit.setPlaceholderText("Semicolon-separated .yar / .yara rule paths...")
        b_yara = Button("Add YARA Rules", variant="secondary")
        b_yara.clicked.connect(self._on_browse_yara)
        yrow.addWidget(self._s_yara_edit, 1)
        yrow.addWidget(b_yara)
        engines_panel.body.addLayout(yrow)
        lay.addWidget(engines_panel)

        # Online reputation explicit opt-in
        online_panel = BentoPanel("Privacy & Optional Online Reputation (Disabled by Default)")
        self._s_online_enabled = QCheckBox("Allow optional online hash reputation lookup (requires consent below)")
        self._s_online_consent = QCheckBox(
            "Explicit User Consent: I understand SHA-256 hashes would only be queried with explicit approval"
        )
        online_panel.body.addWidget(self._s_online_enabled)
        online_panel.body.addWidget(self._s_online_consent)
        lay.addWidget(online_panel)

        # Custom SHA-256 signature helper
        sig_panel = BentoPanel("Custom Local Threat Signatures (SHA-256)")
        srow = QHBoxLayout()
        self._s_sig_sha = QLineEdit()
        self._s_sig_sha.setPlaceholderText("64-char SHA-256 hex digest...")
        self._s_sig_name = QLineEdit()
        self._s_sig_name.setPlaceholderText("Signature Name (e.g. Lab.Test.Payload)")
        b_add_sig = Button("Add Custom SHA-256", variant="secondary")
        b_add_sig.clicked.connect(self._on_add_custom_signature)
        srow.addWidget(self._s_sig_sha, 2)
        srow.addWidget(self._s_sig_name, 1)
        srow.addWidget(b_add_sig)
        sig_panel.body.addLayout(srow)
        lay.addWidget(sig_panel)

        save_row = QHBoxLayout()
        self._s_save_btn = Button("Save Protection Settings", variant="primary")
        self._s_save_btn.clicked.connect(self._on_save_settings)
        save_row.addWidget(self._s_save_btn)
        save_row.addStretch(1)
        lay.addLayout(save_row)
        lay.addStretch(1)
        return page

    # ------------------------------------------------------------------
    # Public navigation & refresh helpers
    # ------------------------------------------------------------------

    def set_section(self, index: int) -> None:
        idx = max(0, min(len(SECTION_TITLES) - 1, int(index)))
        if idx != self._current_section:
            self._section_scroll.verticalScrollBar().setValue(0)
        self._current_section = idx
        self._stack.setCurrentIndex(idx)
        self._section_badge.setText(f"Section: {SECTION_TITLES[idx]}")
        for i, btn in enumerate(self._tab_buttons):
            btn.setChecked(i == idx)
        if idx == 0:
            self.refresh_overview()
        elif idx == 4:
            self._render_last_result()
        elif idx == 5:
            self.refresh_quarantine()
        elif idx == 6:
            self.refresh_history()
        elif idx == 7:
            self._load_settings_into_ui()

    def refresh_all(self) -> None:
        self.refresh_overview()
        self.refresh_quarantine()
        self.refresh_history()
        self._load_settings_into_ui()

    def refresh_overview(self) -> None:
        self._settings = load_protection_settings()
        yara = get_yara_status()
        clam = get_clamav_status()
        stats = get_signature_stats()
        history = load_malware_history()
        quar = list_quarantine_records()

        self._ov_yara_badge.setText("YARA: Ready" if yara.get("available") else "YARA: Not Installed")
        self._ov_clam_badge.setText("ClamAV: Ready" if clam.get("available") else "ClamAV: Not Installed")
        if self._settings.get("online_reputation_enabled") and self._settings.get("online_consent_confirmed"):
            self._ov_net_badge.setText("Online Opt-In: Consented")
        else:
            self._ov_net_badge.setText("Offline Mode: Strict")

        active_quar = [q for q in quar if q.get("status") == "Quarantined"]
        threat_total = sum(int(h.get("detection_count", 0)) for h in history)

        self._m_scans.set_value(len(history))
        self._m_threats.set_value(threat_total)
        self._m_quarantined.set_value(len(active_quar))
        self._m_sigs.set_value(stats.get("total", 0))

        if history:
            latest = history[0]
            self._ov_recent_lbl.setText(
                f"Last scan: [{latest.get('scan_mode', 'Scan')}] {latest.get('file_name', '')} — "
                f"Verdict: {latest.get('verdict', 'Unknown')} ({latest.get('detection_count', 0)} threat(s)) "
                f"at {latest.get('timestamp', '')}"
            )
        else:
            self._ov_recent_lbl.setText("Last scan: No protection scan recorded yet.")

    # ------------------------------------------------------------------
    # Scanning Execution & Worker Management
    # ------------------------------------------------------------------

    def start_scan(
        self,
        *,
        target_path: Path,
        scan_mode: str,
        progress_panel: Optional[ProgressPanel] = None,
        log_box: Optional[QTextEdit] = None,
        start_btn: Optional[Button] = None,
        cancel_btn: Optional[Button] = None,
    ) -> bool:
        txt = str(target_path or "").strip()
        if not txt:
            self._notice.show_notice("Select a valid target file or folder first.", level="warn")
            return False
        target = Path(txt)
        if not target.exists():
            self._notice.show_notice(f"Target path does not exist: {target}", level="error")
            return False
        if self._thread is not None:
            self._notice.show_notice("A protection scan is already running.", level="warn")
            return False

        self._settings = load_protection_settings()
        self._last_target_path = target
        self._last_scan_mode = scan_mode
        self._active_progress = progress_panel
        self._active_log = log_box
        self._active_start_btn = start_btn
        self._active_cancel_btn = cancel_btn

        if log_box is not None:
            log_box.show()
            log_box.clear()
            log_box.append(f"Starting {scan_mode}: {target}")
        if progress_panel is not None:
            progress_panel.show()
            progress_panel.show_progress(0, f"Initializing {scan_mode}...")
        if start_btn is not None:
            start_btn.setEnabled(False)
        if cancel_btn is not None:
            cancel_btn.setEnabled(True)

        consent = bool(
            self._settings.get("online_reputation_enabled")
            and self._settings.get("online_consent_confirmed")
        )
        self._worker = _ProtectionWorker(
            target,
            scan_mode=scan_mode,
            settings=self._settings,
            yara_rules=self._yara_rule_paths or None,
            online_consent=consent,
        )
        self._worker.progress.connect(self._on_progress, Qt.QueuedConnection)
        self._worker.finished.connect(self._on_finished, Qt.QueuedConnection)
        self._worker.failed.connect(self._on_failed, Qt.QueuedConnection)
        self._thread = WorkerThread(self, self._worker)
        self._thread.finished.connect(self._cleanup_thread)
        self._thread.start()
        return True

    def cancel_scan(self) -> None:
        if self._worker is not None:
            self._worker.request_cancel()
            if self._active_log is not None:
                self._active_log.append("Cancellation requested...")
            if getattr(self, "_active_cancel_btn", None) is not None:
                self._active_cancel_btn.setEnabled(False)

    def shutdown_worker(self, timeout_ms: int = 3000) -> bool:
        return self._thread is None or self._thread.shutdown(timeout_ms)

    @Slot()
    def _cleanup_thread(self) -> None:
        thread = self.sender()
        if thread is not self._thread or thread is None:
            return
        thread.wait()
        thread.deleteLater()
        self._worker = None
        self._thread = None
        if getattr(self, "_active_start_btn", None) is not None:
            self._active_start_btn.setEnabled(True)
        if getattr(self, "_active_cancel_btn", None) is not None:
            self._active_cancel_btn.setEnabled(False)

    def _on_progress(self, pct: int, msg: str) -> None:
        if self._active_progress is not None:
            self._active_progress.show_progress(pct, msg)
        if self._active_log is not None:
            self._active_log.append(f"[{pct}%] {msg}")

    def _on_finished(self, result: MalwareScanResult) -> None:
        self._last_result = result
        if self._active_progress is not None:
            st = "Complete" if not result.cancelled else "Cancelled"
            self._active_progress.show_progress(100 if not result.cancelled else 0, f"{st}: {result.verdict}", st)
        if self._active_log is not None:
            self._active_log.append(
                f"Completed ({result.scan_mode}): Verdict={result.verdict}, "
                f"Detections={len(result.detections)}, Files={result.files_scanned}"
            )
            for w in result.warnings:
                self._active_log.append(f"[WARN] {w}")

        level = (
            "success"
            if result.verdict == "Clean"
            else ("warn" if result.verdict in ("Suspicious", "Inconclusive", "Cancelled") else "error")
        )
        self._notice.show_notice(
            f"{result.scan_mode} finished: {result.verdict} ({len(result.detections)} threat(s), "
            f"{result.files_scanned} file(s), {result.entries_scanned} archive entries).",
            level=level,
        )
        self._render_last_result()
        self.refresh_overview()
        self.refresh_history()
        if result.detections and self._current_section in (1, 2, 3):
            self.set_section(4)

    def _on_failed(self, err: str) -> None:
        self._notice.show_notice(f"Protection scan failed: {err}", level="error")
        if self._active_log is not None:
            self._active_log.append(f"[ERROR] {err}")

    # ------------------------------------------------------------------
    # Threat Results, Safe Cleanup, Quarantine & False Positives
    # ------------------------------------------------------------------

    def _render_last_result(self) -> None:
        res = self._last_result
        self._th_table.setRowCount(0)
        if res is None:
            self._th_verdict_badge.setText("Verdict: No Scan Yet")
            self._th_summary_lbl.setText("Run a scan or select a detection to inspect evidence and cleanup actions.")
            self._th_detail_box.clear()
            return

        self._th_verdict_badge.setText(f"Verdict: {res.verdict} ({res.confidence})")
        self._th_summary_lbl.setText(
            f"Target: {res.file_name} | Mode: {res.scan_mode} | Files: {res.files_scanned} | "
            f"Archive Entries: {res.entries_scanned} | SHA-256: {res.sha256 or 'N/A'}"
        )
        self._th_table.setSortingEnabled(False)
        for idx, d in enumerate(res.detections):
            self._th_table.insertRow(idx)
            status = "False Positive" if d.false_positive else d.classification
            vals = [
                d.severity,
                d.title,
                d.category,
                d.affected_file or res.target_path,
                d.engine,
                d.confidence,
                status,
                d.recommended_action or "Inspect / Quarantine",
            ]
            for cidx, val in enumerate(vals):
                item = QTableWidgetItem(str(val))
                if cidx == 0:
                    color = RED if val == "Critical" else (ORANGE if val == "High" else (AMBER if val == "Medium" else GREEN))
                    item.setForeground(QColor(color))
                item.setData(Qt.ItemDataRole.UserRole, d)
                self._th_table.setItem(idx, cidx, item)
        self._th_table.setSortingEnabled(True)

    def _selected_detection(self) -> Optional[MalwareDetection]:
        items = self._th_table.selectedItems()
        if not items:
            return None
        return items[0].data(Qt.ItemDataRole.UserRole)

    def _on_threat_selected(self) -> None:
        d = self._selected_detection()
        if d is None or self._last_result is None:
            return
        target_file = Path(d.affected_file or self._last_result.target_path)
        cleanup = assess_threat_cleanup(
            target_file,
            target_item=d.target_item,
            classification=d.classification,
            indicator_id=d.indicator_id,
        )
        steps_txt = "\n".join(f"  {i + 1}. {s}" for i, s in enumerate(cleanup["steps"]))
        self._th_detail_box.setPlainText(
            f"Threat: {d.title} [{d.severity} | {d.classification}]\n"
            f"Category: {d.category} | Engine: {d.engine} | Confidence: {d.confidence}\n"
            f"Affected File: {target_file}\n"
            f"Target Entry: {d.target_item}\n"
            f"Evidence: {d.evidence}\n"
            f"Recommended Action: {d.recommended_action}\n\n"
            f"--- Safe Cleanup & Repair Assessment (Removable Standalone: {cleanup['safely_removable']}) ---\n"
            f"{cleanup['explanation']}\n"
            f"Guidance:\n{steps_txt}\n\n"
            f"Remediation Notes: {d.remediation}"
        )

    def _ui_quarantine_selected(self) -> None:
        d = self._selected_detection()
        if d is None or self._last_result is None:
            self._notice.show_notice("Select a threat finding first.", level="warn")
            return
        fpath = Path(d.affected_file or self._last_result.target_path)
        if not fpath.exists() or not fpath.is_file():
            self._notice.show_notice(f"File is no longer present at {fpath}.", level="warn")
            return
        reply = QMessageBox.question(
            self,
            "Confirm Quarantine",
            f"Move '{fpath.name}' into the isolated Quarantine Vault?\n\n"
            f"Threat: {d.title} ({d.severity})\nOriginal metadata will be preserved so it can be restored.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return
        rec = quarantine_file(
            fpath,
            threat_name=d.title,
            severity=d.severity,
            engine=d.engine,
            evidence=d.evidence,
            user_approved=True,
        )
        self._notice.show_notice(
            f"Quarantined '{fpath.name}' (Vault ID: {rec['quarantine_id']}). Re-scan to verify.",
            level="success",
        )
        self.refresh_quarantine()
        self.refresh_overview()

    def _ui_remove_selected(self) -> None:
        d = self._selected_detection()
        if d is None or self._last_result is None:
            self._notice.show_notice("Select a threat finding first.", level="warn")
            return
        fpath = Path(d.affected_file or self._last_result.target_path)
        if not fpath.exists() or not fpath.is_file():
            self._notice.show_notice(f"File is not present at {fpath}.", level="warn")
            return
        cleanup = assess_threat_cleanup(
            fpath, target_item=d.target_item, classification=d.classification, indicator_id=d.indicator_id
        )
        reply = QMessageBox.question(
            self,
            "Confirm User-Approved Removal",
            f"Remove '{fpath.name}' from disk (with safety backup)?\n\n"
            f"{cleanup['explanation']}\n\nProceed only if you explicitly approve removing this file.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return
        create_backup = bool(load_protection_settings().get("backup_before_cleanup", True))
        res = remove_threat_file(
            fpath,
            threat_name=d.title,
            create_backup=create_backup,
            user_approved=True,
        )
        bmsg = f" Backup saved at {res['backup_path']}." if res.get("backup_path") else ""
        self._notice.show_notice(f"Removed '{fpath.name}'.{bmsg} Re-scan to verify.", level="success")
        self.refresh_overview()

    def _ui_report_fp_selected(self) -> None:
        d = self._selected_detection()
        if d is None or self._last_result is None:
            self._notice.show_notice("Select a threat finding first.", level="warn")
            return
        report_malware_false_positive(
            indicator_id=d.indicator_id,
            sha256=d.sha256 or self._last_result.sha256,
            target_item=d.target_item,
            reason="Reported as false positive by user in Protection Center",
        )
        d.false_positive = True
        self._render_last_result()
        self._notice.show_notice(f"Marked '{d.title}' as false positive for future scans.", level="info")

    def rescan_last_target(self) -> None:
        target = self._last_target_path or (Path(self._last_result.target_path) if self._last_result else None)
        if target is None:
            self._notice.show_notice("No previous scan target available to re-scan.", level="warn")
            return
        mode = self._last_scan_mode or "Custom File Scan"
        self.start_scan(
            target_path=target,
            scan_mode=mode,
            progress_panel=self._th_rescan_progress,
            log_box=self._th_rescan_log,
            start_btn=self._th_rescan_btn,
            cancel_btn=self._th_cancel_btn,
        )

    def _export_last(self, fmt: str) -> None:
        if self._last_result is None:
            self._notice.show_notice("Run a protection scan first before exporting.", level="warn")
            return
        ext = "json" if fmt == "json" else "html"
        path, _ = QFileDialog.getSaveFileName(self, f"Export Protection Report ({ext.upper()})", f"protection_report.{ext}")
        if not path:
            return
        out = Path(path)
        if fmt == "json":
            export_malware_report_json(self._last_result, out)
        else:
            export_malware_report_html(self._last_result, out)
        self._notice.show_notice(f"Exported protection report to {out.name}.", level="success")

    # ------------------------------------------------------------------
    # Quarantine Vault UI
    # ------------------------------------------------------------------

    def refresh_quarantine(self) -> None:
        records = list_quarantine_records()
        self._q_table.setSortingEnabled(False)
        self._q_table.setRowCount(0)
        for idx, rec in enumerate(records):
            self._q_table.insertRow(idx)
            vals = [
                rec.get("quarantine_id", ""),
                rec.get("status", ""),
                rec.get("threat_name", ""),
                rec.get("original_path", ""),
                str(rec.get("size_bytes", 0)),
                (rec.get("sha256", "")[:16] + "...") if rec.get("sha256") else "",
                rec.get("quarantined_at", ""),
            ]
            for cidx, val in enumerate(vals):
                item = QTableWidgetItem(str(val))
                item.setData(Qt.ItemDataRole.UserRole, rec)
                self._q_table.setItem(idx, cidx, item)
        self._q_table.setSortingEnabled(True)

    def _selected_quarantine_record(self) -> Optional[Dict[str, Any]]:
        items = self._q_table.selectedItems()
        if not items:
            return None
        return items[0].data(Qt.ItemDataRole.UserRole)

    def _on_quarantine_selected(self) -> None:
        rec = self._selected_quarantine_record()
        if not rec:
            return
        self._q_detail.setPlainText(
            f"ID: {rec.get('quarantine_id')} | Status: {rec.get('status')}\n"
            f"Threat: {rec.get('threat_name')} ({rec.get('severity')}) via {rec.get('engine')}\n"
            f"Original Path: {rec.get('original_path')}\n"
            f"SHA-256: {rec.get('sha256')} | Evidence: {rec.get('evidence')}"
        )

    def _ui_restore_selected_quarantine(self) -> None:
        rec = self._selected_quarantine_record()
        if not rec:
            self._notice.show_notice("Select a quarantined item to restore.", level="warn")
            return
        if rec.get("status") != "Quarantined":
            self._notice.show_notice("Selected record is already restored or deleted.", level="warn")
            return
        reply = QMessageBox.question(
            self,
            "Confirm Restore",
            f"Restore '{rec.get('file_name', rec.get('original_path'))}' to:\n{rec.get('original_path')}?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return
        res = restore_quarantined_file(rec["quarantine_id"], user_approved=True)
        self._notice.show_notice(f"Restored file to {res['restored_to']}.", level="success")
        self.refresh_quarantine()
        self.refresh_overview()

    def _ui_delete_selected_quarantine(self) -> None:
        rec = self._selected_quarantine_record()
        if not rec:
            self._notice.show_notice("Select a quarantined item to delete.", level="warn")
            return
        reply = QMessageBox.question(
            self,
            "Confirm Permanent Deletion",
            f"Permanently delete quarantined artifact '{rec.get('file_name', rec.get('original_path'))}'? This cannot be undone.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return
        delete_quarantined_file(rec["quarantine_id"], user_approved=True)
        self._notice.show_notice("Quarantined item permanently deleted.", level="info")
        self.refresh_quarantine()
        self.refresh_overview()

    # ------------------------------------------------------------------
    # Scan History UI
    # ------------------------------------------------------------------

    def refresh_history(self) -> None:
        history = load_malware_history()
        self._h_table.setSortingEnabled(False)
        self._h_table.setRowCount(0)
        for idx, rec in enumerate(history):
            self._h_table.insertRow(idx)
            vals = [
                rec.get("scan_id", ""),
                rec.get("timestamp", ""),
                rec.get("scan_mode", ""),
                rec.get("target_path", ""),
                rec.get("verdict", ""),
                str(rec.get("detection_count", 0)),
                str(rec.get("files_scanned", 0)),
                str(rec.get("duration_seconds", 0.0)),
            ]
            for cidx, val in enumerate(vals):
                item = QTableWidgetItem(str(val))
                item.setData(Qt.ItemDataRole.UserRole, rec)
                self._h_table.setItem(idx, cidx, item)
        self._h_table.setSortingEnabled(True)

    def _selected_history_record(self) -> Optional[Dict[str, Any]]:
        items = self._h_table.selectedItems()
        if not items:
            return None
        return items[0].data(Qt.ItemDataRole.UserRole)

    def _ui_rescan_history_selected(self) -> None:
        rec = self._selected_history_record()
        if not rec:
            self._notice.show_notice("Select a history entry to re-scan.", level="warn")
            return
        target = Path(str(rec.get("target_path", "")))
        mode = str(rec.get("scan_mode", "Custom File Scan"))
        self.start_scan(
            target_path=target,
            scan_mode=mode,
            progress_panel=self._h_rescan_progress,
            log_box=self._h_rescan_log,
            start_btn=self._h_rescan_btn,
            cancel_btn=self._h_cancel_btn,
        )

    def _ui_delete_history_selected(self) -> None:
        rec = self._selected_history_record()
        if not rec:
            return
        delete_malware_history_record(str(rec.get("scan_id", "")))
        self.refresh_history()
        self.refresh_overview()

    def _ui_clear_history(self) -> None:
        reply = QMessageBox.question(
            self,
            "Clear Protection History",
            "Clear all stored protection scan history records?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return
        clear_malware_history()
        self.refresh_history()
        self.refresh_overview()

    # ------------------------------------------------------------------
    # Protection Settings UI
    # ------------------------------------------------------------------

    def _load_settings_into_ui(self) -> None:
        cfg = load_protection_settings()
        self._settings = cfg
        self._s_sha.setChecked(bool(cfg.get("use_sha256_db", True)))
        self._s_heur.setChecked(bool(cfg.get("use_heuristics", True)))
        self._s_yara.setChecked(bool(cfg.get("use_yara", True)))
        self._s_clam.setChecked(bool(cfg.get("use_clamav", True)))
        self._s_arch.setChecked(bool(cfg.get("scan_archives", True)))
        self._s_backup.setChecked(bool(cfg.get("backup_before_cleanup", True)))
        self._s_max_mb.setValue(int(cfg.get("max_file_size_mb", 100)))
        self._s_max_entries.setValue(int(cfg.get("max_archive_entries", 5000)))
        self._s_yara_edit.setText("; ".join(cfg.get("yara_rule_paths", [])))
        self._s_online_enabled.setChecked(bool(cfg.get("online_reputation_enabled", False)))
        self._s_online_consent.setChecked(bool(cfg.get("online_consent_confirmed", False)))

    def _on_browse_yara(self) -> None:
        paths, _ = QFileDialog.getOpenFileNames(self, "Select YARA Rule Files", "", "YARA Rules (*.yar *.yara)")
        if paths:
            existing = [p.strip() for p in self._s_yara_edit.text().split(";") if p.strip()]
            combined = list(dict.fromkeys(existing + list(paths)))
            self._s_yara_edit.setText("; ".join(combined))
            self._yara_rule_paths = [Path(p) for p in combined]

    def _on_add_custom_signature(self) -> None:
        sha = self._s_sig_sha.text().strip().lower()
        name = self._s_sig_name.text().strip() or "Custom.Local.Indicator"
        if len(sha) != 64:
            self._notice.show_notice("Enter a valid 64-character SHA-256 hex digest.", level="warn")
            return
        try:
            add_custom_signature(sha, name)
        except Exception as exc:
            self._notice.show_notice(f"Failed to add signature: {exc}", level="error")
            return
        self._s_sig_sha.clear()
        self._s_sig_name.clear()
        self.refresh_overview()
        self._notice.show_notice(f"Added local SHA-256 signature '{name}'.", level="success")

    def _on_save_settings(self) -> None:
        yara_list = [p.strip() for p in self._s_yara_edit.text().split(";") if p.strip()]
        online_req = self._s_online_enabled.isChecked()
        consent = self._s_online_consent.isChecked()
        if online_req and not consent:
            self._notice.show_notice(
                "Online reputation remains disabled until explicit user consent is confirmed.",
                level="warn",
            )
        new_cfg = save_protection_settings({
            "use_sha256_db": self._s_sha.isChecked(),
            "use_heuristics": self._s_heur.isChecked(),
            "use_yara": self._s_yara.isChecked(),
            "use_clamav": self._s_clam.isChecked(),
            "scan_archives": self._s_arch.isChecked(),
            "backup_before_cleanup": self._s_backup.isChecked(),
            "max_file_size_mb": self._s_max_mb.value(),
            "max_archive_entries": self._s_max_entries.value(),
            "yara_rule_paths": yara_list,
            "online_reputation_enabled": online_req and consent,
            "online_consent_confirmed": consent,
        })
        self._settings = new_cfg
        self._yara_rule_paths = [Path(p) for p in new_cfg.get("yara_rule_paths", [])]
        self._load_settings_into_ui()
        self.refresh_overview()
        self._notice.show_notice("Protection settings saved.", level="success")
