"""
Scan worker: runs the analysis engine in a background QThread.

This module replaces the previous workers.py which incorrectly contained
a copy of DashboardPage. This is the correct worker implementation.

Architecture:
  - ScanWorker(QObject) + QThread: safe signal-slot design.
  - HashWorker(QObject) + QThread: background SHA-256 calculation.
  - All GUI updates happen via signals; no widget access from worker threads.
  - Cancellation is cooperative (a flag is checked between stages).
  - QThread references are kept alive by the caller until finished.

Usage (in MainWindow):
    self._thread = QThread()
    self._worker = ScanWorker(apk_path, apk_metadata, sha256, mode)
    self._worker.moveToThread(self._thread)
    self._thread.started.connect(self._worker.run)
    self._worker.finished.connect(self._thread.quit)
    self._worker.finished.connect(self._worker.deleteLater)
    self._thread.finished.connect(self._thread.deleteLater)
    self._worker.scan_completed.connect(self._on_scan_completed)
    self._worker.scan_failed.connect(self._on_scan_failed)
    self._worker.progress.connect(self._on_progress)
    self._worker.status.connect(self._on_status)
    self._thread.start()
"""

from __future__ import annotations

import threading
import time

from PySide6.QtCore import QObject, QThread, Signal, Slot


# ---------------------------------------------------------------------------
# Hash Worker (background SHA-256)
# ---------------------------------------------------------------------------

class HashWorker(QObject):
    """Calculate SHA-256 of a file in a background thread."""

    progress = Signal(int)       # 0–100
    finished_hash = Signal(str)  # hex digest
    failed = Signal(str)         # error message
    finished = Signal()

    def __init__(self, apk_path: str, parent=None) -> None:
        super().__init__(parent)
        self._apk_path = apk_path
        self._cancel_requested = threading.Event()

    def request_cancel(self) -> None:
        """Thread-safe cancellation request."""
        self._cancel_requested.set()

    def _cancelled(self) -> bool:
        return self._cancel_requested.is_set()

    @Slot()
    def run(self) -> None:
        try:
            from app.core.apk_loader import calculate_sha256
            digest = calculate_sha256(
                self._apk_path,
                progress_callback=self.progress.emit,
                cancel_check=self._cancelled,
            )
            if not self._cancelled():
                self.finished_hash.emit(digest)
            else:
                self.failed.emit("Hash calculation cancelled.")
        except Exception as exc:
            if not self._cancelled():
                self.failed.emit(str(exc))
        finally:
            # Ensure the thread's event loop quits even if wait() blocks the main thread
            thread = QThread.currentThread()
            if thread is not None:
                thread.quit()
            self.finished.emit()


# ---------------------------------------------------------------------------
# Scan Worker
# ---------------------------------------------------------------------------

class ScanWorker(QObject):
    """
    Runs the selected scan engine in a background thread.

    Signals:
        progress(int)       — 0–100 overall percentage
        status(str)         — human-readable current stage name
        scan_completed(dict)— full result dict on success
        scan_failed(str)    — error message on failure
        finished()          — always emitted at the end (success or failure)
    """

    progress = Signal(int)
    status = Signal(str)
    scan_completed = Signal(dict)
    scan_failed = Signal(str)
    finished = Signal()

    def __init__(
        self,
        apk_path: str,
        apk_metadata: dict,
        sha256: str,
        mode: str,
        parent=None,
    ) -> None:
        super().__init__(parent)
        self._apk_path = apk_path
        self._apk_metadata = apk_metadata
        self._sha256 = sha256
        self._mode = mode.lower().replace(" ", "_")
        self._cancel_requested = threading.Event()

    def request_cancel(self) -> None:
        """Thread-safe cancellation request."""
        self._cancel_requested.set()

    def _cancelled(self) -> bool:
        return self._cancel_requested.is_set()

    @Slot()
    def run(self) -> None:
        try:
            self._run_scan()
        except Exception as exc:
            self.scan_failed.emit(str(exc))
        finally:
            self.finished.emit()

    def _run_scan(self) -> None:
        from app.core.resource_manager import AdaptiveResourceManager
        from app.core.scan_cache import load_cached_result, save_cached_result

        # Normalize mode.
        mode_key = self._mode
        if mode_key in ("quick_scan", "quick"):
            mode_key = "quick"
        elif mode_key in ("standard_scan", "standard"):
            mode_key = "standard"
        elif mode_key in ("deep_scan", "deep"):
            mode_key = "deep"

        self._rm = AdaptiveResourceManager(target_path=self._apk_path)
        ok_res, res_msg = self._rm.check_budget()
        if not ok_res:
            self.scan_failed.emit(res_msg)
            return

        # --- Cache check ---
        self.status.emit("Checking cache...")
        self.progress.emit(2)
        cached = load_cached_result(self._sha256, mode_key)
        if cached is not None:
            cached["cache_hit"] = True
            self.status.emit("Loaded from cache.")
            self.progress.emit(100)
            self.scan_completed.emit(cached)
            return

        if self._cancelled():
            self.scan_failed.emit("Scan cancelled before it started.")
            return

        # --- Run selected engine ---
        self.status.emit("Starting analysis...")
        self.progress.emit(5)

        if mode_key == "quick":
            result = self._run_quick()
        elif mode_key == "standard":
            result = self._run_standard()
        elif mode_key == "deep":
            result = self._run_deep()
        else:
            raise ValueError(f"Unknown scan mode: {self._mode!r}")

        if result.get("canceled"):
            self.scan_failed.emit("Scan was cancelled.")
            return

        # --- Cache the result (only when scan is complete, not partial) ---
        result["cache_hit"] = False
        if not result.get("partial"):
            save_cached_result(self._sha256, mode_key, result)

        self.progress.emit(100)
        self.status.emit("Scan complete (Partial)." if result.get("partial") else "Scan complete.")
        self.scan_completed.emit(result)

    # ------------------------------------------------------------------
    # Engine dispatchers
    # ------------------------------------------------------------------

    def _run_quick(self) -> dict:
        self.status.emit("Running Quick Scan: manifest analysis...")
        self.progress.emit(10)
        from app.engine.quick_scan import run_quick_scan
        result = run_quick_scan(
            self._apk_path,
            self._apk_metadata,
            self._sha256,
            cancel_check=self._cancelled,
        )
        self.progress.emit(90)
        return result

    def _run_standard(self) -> dict:
        self.status.emit("Running Standard Scan: manifest analysis...")
        self.progress.emit(10)

        self.status.emit("Running Standard Scan: loading DEX files...")
        self.progress.emit(25)

        from app.engine.standard_scan import run_standard_scan
        try:
            result = run_standard_scan(
                self._apk_path,
                self._apk_metadata,
                self._sha256,
                cancel_check=self._cancelled,
                resource_manager=getattr(self, "_rm", None),
            )
        except TypeError:
            result = run_standard_scan(
                self._apk_path,
                self._apk_metadata,
                self._sha256,
                cancel_check=self._cancelled,
            )
        self.progress.emit(90)
        return result

    def _run_deep(self) -> dict:
        self.status.emit("Running Deep Scan: manifest analysis...")
        self.progress.emit(5)

        self.status.emit("Running Deep Scan: loading and analyzing DEX files...")
        self.progress.emit(15)

        from app.engine.deep_scan import run_deep_scan
        try:
            result = run_deep_scan(
                self._apk_path,
                self._apk_metadata,
                self._sha256,
                cancel_check=self._cancelled,
                resource_manager=getattr(self, "_rm", None),
            )
        except TypeError:
            result = run_deep_scan(
                self._apk_path,
                self._apk_metadata,
                self._sha256,
                cancel_check=self._cancelled,
            )
        self.progress.emit(90)
        return result


# ---------------------------------------------------------------------------
# Report Export Worker (background report generation)
# ---------------------------------------------------------------------------

class ExportWorker(QObject):
    """Generates and atomically writes reports in a background QThread."""

    progress = Signal(int)
    export_completed = Signal(str)
    export_failed = Signal(str)
    finished = Signal()

    def __init__(self, result: dict, output_path: str, config, parent=None) -> None:
        super().__init__(parent)
        self._result = result
        self._output_path = output_path
        self._config = config
        self._cancel_requested = threading.Event()

    def request_cancel(self) -> None:
        self._cancel_requested.set()

    def _cancelled(self) -> bool:
        return self._cancel_requested.is_set()

    @Slot()
    def run(self) -> None:
        try:
            if self._cancel_requested.is_set():
                self.export_failed.emit("Export cancelled.")
                return
            from app.core.reporting import export_report
            written = export_report(
                self._result,
                self._output_path,
                self._config,
                progress_callback=self.progress.emit,
                cancel_check=self._cancelled,
            )
            if not self._cancel_requested.is_set():
                self.export_completed.emit(str(written))
        except Exception as exc:
            self.export_failed.emit(str(exc))
        finally:
            self.finished.emit()

