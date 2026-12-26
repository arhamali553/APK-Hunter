"""Independent Malware / Virus Scanner GUI page for APK Hunter.

Runs scans off the GUI thread using a QThread worker with cooperative
cancellation, drag-and-drop / browse support, SHA-256 verification, optional
YARA & ClamAV status badges, scan logs, threat table, and report export.
"""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Any, Dict, List, Optional

from PySide6.QtCore import QObject, Qt, QThread, Signal
from PySide6.QtGui import QColor, QDragEnterEvent, QDropEvent
from PySide6.QtWidgets import (
    QCheckBox,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QSplitter,
    QTableWidgetItem,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from app.core.clamav_integration import get_clamav_status
from app.core.malware_protection import record_malware_scan
from app.core.malware_scanner import (
    MalwareScanResult,
    export_malware_report_html,
    export_malware_report_json,
    scan_file_for_malware,
)
from app.core.malware_signatures import get_signature_stats
from app.core.theme import ACCENT, AMBER, GRAY_1, GRAY_2, GRAY_4, GRAY_5, GRAY_6, GREEN, RED, SP_2, SP_3, SP_4
from app.core.yara_engine import get_yara_status
from app.gui.components import Badge, BentoPanel, Button, DataTable, NoticeLabel, ProgressPanel


class _MalwareWorker(QObject):
    progress = Signal(int, str)
    finished = Signal(object)
    failed = Signal(str)

    def __init__(
        self,
        target_path: Path,
        *,
        yara_rules: Optional[List[Path]] = None,
        use_clamav: bool = True,
    ):
        super().__init__()
        self._target_path = Path(target_path)
        self._yara_rules = list(yara_rules or [])
        self._use_clamav = use_clamav
        self._cancel_event = threading.Event()

    def request_cancel(self) -> None:
        self._cancel_event.set()

    def run(self) -> None:
        try:
            res = scan_file_for_malware(
                self._target_path,
                yara_rule_paths=self._yara_rules or None,
                use_clamav=self._use_clamav,
                progress_callback=lambda pct, msg: self.progress.emit(pct, msg),
                cancel_check=self._cancel_event.is_set,
                record_audit=True,
            )
            self.finished.emit(res)
        except Exception as exc:
            self.failed.emit(str(exc))


class VirusScannerView(QWidget):
    """Dedicated Independent Malware & Virus Scanner page."""

    open_protection_center_requested = Signal()

    def __init__(self, parent: Optional[QWidget] = None):
        super().__init__(parent)
        self.setAcceptDrops(True)
        self._selected_path: Optional[Path] = None
        self._yara_rule_paths: List[Path] = []
        self._last_result: Optional[MalwareScanResult] = None
        self._thread: Optional[QThread] = None
        self._worker: Optional[_MalwareWorker] = None
        self._build_ui()
        self._refresh_engine_badges()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(SP_4, SP_4, SP_4, SP_4)
        root.setSpacing(SP_3)

        hdr = QHBoxLayout()
        tbox = QVBoxLayout()
        title = QLabel("Independent Malware & Virus Scanner")
        title.setObjectName("PageTitle")
        sub = QLabel(
            "Offline static threat inspection for APKs, ZIPs, binaries, and scripts. "
            "Never executes scanned artifacts or uploads files externally."
        )
        sub.setWordWrap(True)
        sub.setObjectName("Muted")
        tbox.addWidget(title)
        tbox.addWidget(sub)
        hdr.addLayout(tbox, 1)

        self._open_pc_btn = Button("Open Protection Center", variant="primary")
        self._export_json_btn = Button("Export JSON", variant="secondary")
        self._export_html_btn = Button("Export HTML", variant="secondary")
        self._open_pc_btn.clicked.connect(self.open_protection_center_requested.emit)
        self._export_json_btn.clicked.connect(lambda: self._export("json"))
        self._export_html_btn.clicked.connect(lambda: self._export("html"))
        hdr.addWidget(self._open_pc_btn)
        hdr.addWidget(self._export_json_btn)
        hdr.addWidget(self._export_html_btn)
        root.addLayout(hdr)

        # Engine status strip
        eng_row = QHBoxLayout()
        eng_row.setSpacing(SP_2)
        self._badge_sha = Badge("SHA-256 DB: Ready", level="ok")
        self._badge_yara = Badge("YARA: Checking...", level="neutral")
        self._badge_clam = Badge("ClamAV: Checking...", level="neutral")
        self._badge_verdict = Badge("Verdict: Idle", level="neutral")
        for b in (self._badge_sha, self._badge_yara, self._badge_clam, self._badge_verdict):
            eng_row.addWidget(b)
        eng_row.addStretch(1)
        root.addLayout(eng_row)

        # Input row
        in_panel = BentoPanel("Target File & Engine Options (Drag & Drop Supported)")
        ilay = in_panel.body
        row1 = QHBoxLayout()
        self._path_edit = QLineEdit()
        self._path_edit.setPlaceholderText("Select or drop an .apk, .zip, binary, or script file...")
        self._browse_btn = Button("Browse File...", variant="secondary")
        self._yara_btn = Button("Load YARA Rules...", variant="secondary")
        self._scan_btn = Button("Start Scan", variant="primary")
        self._cancel_btn = Button("Cancel", variant="destructive")
        self._cancel_btn.setEnabled(False)

        self._browse_btn.clicked.connect(self._on_browse)
        self._yara_btn.clicked.connect(self._on_browse_yara)
        self._scan_btn.clicked.connect(self.start_scan)
        self._cancel_btn.clicked.connect(self.cancel_scan)

        row1.addWidget(self._path_edit, 1)
        row1.addWidget(self._browse_btn)
        row1.addWidget(self._yara_btn)
        row1.addWidget(self._scan_btn)
        row1.addWidget(self._cancel_btn)
        ilay.addLayout(row1)

        row2 = QHBoxLayout()
        self._clam_chk = QCheckBox("Use local ClamAV if installed")
        self._clam_chk.setChecked(True)
        self._sha_label = QLabel("SHA-256: —")
        self._sha_label.setStyleSheet(f"color: {GRAY_6}; font-family: Consolas, monospace;")
        row2.addWidget(self._clam_chk)
        row2.addStretch(1)
        row2.addWidget(self._sha_label)
        ilay.addLayout(row2)
        root.addWidget(in_panel)

        self._notice = NoticeLabel()
        root.addWidget(self._notice)

        self._progress = ProgressPanel()
        root.addWidget(self._progress)

        splitter = QSplitter(Qt.Horizontal)
        self._table = DataTable(["Engine", "Class", "Severity", "Indicator", "Target", "Evidence"])
        self._table.itemSelectionChanged.connect(self._on_row_selected)
        splitter.addWidget(self._table)

        right = BentoPanel("Scan Log & Threat Details")
        self._log_box = QTextEdit()
        self._log_box.setReadOnly(True)
        right.body.addWidget(self._log_box)
        splitter.addWidget(right)
        splitter.setSizes([640, 360])
        root.addWidget(splitter, 1)

    def _refresh_engine_badges(self) -> None:
        sig = get_signature_stats()
        self._badge_sha.setText(f"SHA-256 DB: {sig['total_signatures']} sigs")
        y = get_yara_status()
        if y["available"]:
            self._badge_yara.setText("YARA: Available")
        else:
            self._badge_yara.setText("YARA: Not Installed")
        c = get_clamav_status()
        if c["available"]:
            self._badge_clam.setText("ClamAV: Available")
        else:
            self._badge_clam.setText("ClamAV: Unavailable")

    def dragEnterEvent(self, event: QDragEnterEvent) -> None:
        if event.mimeData().hasUrls():
            event.acceptProposedAction()

    def dropEvent(self, event: QDropEvent) -> None:
        urls = event.mimeData().urls()
        if urls:
            local = Path(urls[0].toLocalFile())
            if local.is_file():
                self.set_target_file(local)

    def set_target_file(self, path: Path) -> None:
        self._selected_path = Path(path)
        self._path_edit.setText(str(self._selected_path))

    def _on_browse(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self,
            "Select File to Scan for Malware",
            "",
            "All Files (*.*);;APK / Archives (*.apk *.zip)",
        )
        if path:
            self.set_target_file(Path(path))

    def _on_browse_yara(self) -> None:
        paths, _ = QFileDialog.getOpenFileNames(
            self,
            "Select YARA Rule Files",
            "",
            "YARA Rules (*.yar *.yara)",
        )
        if paths:
            self._yara_rule_paths = [Path(p) for p in paths]
            self._log_box.append(f"Loaded {len(self._yara_rule_paths)} YARA rule file(s).")

    def start_scan(self) -> None:
        txt = self._path_edit.text().strip()
        if not txt:
            self._notice.show_notice("Select a file to scan first.", level="warn")
            return
        target = Path(txt)
        if not target.exists() or not target.is_file():
            self._notice.show_notice(f"File not found: {target}", level="error")
            return
        if self._thread is not None and self._thread.isRunning():
            return

        self._table.setRowCount(0)
        self._log_box.clear()
        self._log_box.append(f"Starting offline malware scan: {target.name}")
        self._scan_btn.setEnabled(False)
        self._cancel_btn.setEnabled(True)
        self._badge_verdict.setText("Verdict: Scanning...")
        self._progress.show_progress(0, f"Scanning {target.name}...")

        self._thread = QThread(self)
        self._worker = _MalwareWorker(
            target,
            yara_rules=self._yara_rule_paths or None,
            use_clamav=self._clam_chk.isChecked(),
        )
        self._worker.moveToThread(self._thread)
        self._thread.started.connect(self._worker.run)
        self._worker.progress.connect(self._on_progress)
        self._worker.finished.connect(self._on_finished)
        self._worker.failed.connect(self._on_failed)
        self._worker.finished.connect(self._thread.quit)
        self._worker.failed.connect(self._thread.quit)
        self._thread.finished.connect(self._cleanup_thread)
        self._thread.start()

    def cancel_scan(self) -> None:
        if self._worker is not None:
            self._worker.request_cancel()
            self._log_box.append("Cancellation requested...")
            self._cancel_btn.setEnabled(False)

    def shutdown_worker(self, timeout_ms: int = 3000) -> None:
        """Cooperative shutdown hook for MainWindow.closeEvent."""
        if self._worker is not None:
            self._worker.request_cancel()
        if self._thread is not None and self._thread.isRunning():
            self._thread.quit()
            self._thread.wait(timeout_ms)

    def _cleanup_thread(self) -> None:
        if self._worker is not None:
            self._worker.deleteLater()
            self._worker = None
        if self._thread is not None:
            self._thread.deleteLater()
            self._thread = None
        self._scan_btn.setEnabled(True)
        self._cancel_btn.setEnabled(False)

    def _on_progress(self, pct: int, msg: str) -> None:
        self._progress.show_progress(pct, msg)
        self._log_box.append(f"[{pct}%] {msg}")

    def _on_finished(self, result: MalwareScanResult) -> None:
        self._last_result = result
        try:
            record_malware_scan(result.to_dict())
        except Exception:
            pass
        self._sha_label.setText(f"SHA-256: {result.sha256 or '—'}")
        self._badge_verdict.setText(f"Verdict: {result.verdict} ({result.confidence})")

        level = "success" if result.verdict == "Clean" else ("warn" if result.verdict in ("Suspicious", "Inconclusive", "Cancelled") else "error")
        self._notice.show_notice(
            f"Scan completed: {result.verdict} ({len(result.detections)} indicator(s), {result.entries_scanned} entries).",
            level=level,
        )

        self._table.setRowCount(0)
        for idx, d in enumerate(result.detections):
            self._table.insertRow(idx)
            vals = [d.engine, d.classification, d.severity, d.title, d.target_item, d.evidence]
            for cidx, val in enumerate(vals):
                item = QTableWidgetItem(str(val))
                if cidx == 1:
                    item.setForeground(QColor(RED if val == "Malicious" else AMBER))
                item.setData(Qt.UserRole, d)
                self._table.setItem(idx, cidx, item)

        for w in result.warnings:
            self._log_box.append(f"[WARN] {w}")

    def _on_failed(self, err: str) -> None:
        self._notice.show_notice(f"Malware scan failed: {err}", level="error")
        self._badge_verdict.setText("Verdict: Error")
        self._log_box.append(f"[ERROR] {err}")

    def _on_row_selected(self) -> None:
        items = self._table.selectedItems()
        if not items:
            return
        d = items[0].data(Qt.UserRole)
        if d is None:
            return
        self._log_box.append(
            f"\n--- Selected Detection ---\n"
            f"Engine: {d.engine} | Class: {d.classification} | Severity: {d.severity}\n"
            f"Target: {d.target_item}\n"
            f"Evidence: {d.evidence}\n"
            f"Remediation: {d.remediation}"
        )

    def _export(self, fmt: str) -> None:
        if not self._last_result:
            self._notice.show_notice("Run a malware scan first.", level="warn")
            return
        ext = "json" if fmt == "json" else "html"
        path, _ = QFileDialog.getSaveFileName(self, f"Export Malware Report ({ext.upper()})", f"malware_scan.{ext}")
        if not path:
            return
        out = Path(path)
        if fmt == "json":
            export_malware_report_json(self._last_result, out)
        else:
            export_malware_report_html(self._last_result, out)
        self._notice.show_notice(f"Exported malware scan report to {out.name}.", level="success")
