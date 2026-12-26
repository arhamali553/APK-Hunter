"""SBOM & Dependency Intelligence GUI page for APK Hunter."""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Any, Dict, List, Optional

from PySide6.QtCore import QObject, Qt, QThread, Signal
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QSplitter,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from app.core.dependency_intelligence import analyze_dependencies
from app.core.sbom import SBOMComponent, export_sbom, extract_dependencies_from_path
from app.core.theme import AMBER, GRAY_2, GRAY_4, GREEN, ORANGE, RED, SP_2, SP_3, SP_4
from app.gui.components import BentoPanel, Button, DataTable, EmptyState, MetricTile, NoticeLabel


class _SBOMWorker(QObject):
    finished = Signal(list, str)
    failed = Signal(str)

    def __init__(self, target_path: Path, project_name: str):
        super().__init__()
        self._target_path = Path(target_path)
        self._project_name = project_name
        self._cancel_event = threading.Event()

    def request_cancel(self) -> None:
        self._cancel_event.set()

    def run(self) -> None:
        try:
            if self._cancel_event.is_set():
                self.finished.emit([], self._project_name)
                return
            comps = extract_dependencies_from_path(self._target_path)
            if self._cancel_event.is_set():
                self.finished.emit([], self._project_name)
                return
            self.finished.emit(comps, self._project_name)
        except Exception as exc:
            self.failed.emit(str(exc))


class SBOMView(QWidget):
    """Displays extracted SBOM components, offline CVE matches, and CycloneDX/SPDX export."""

    def __init__(self, parent: Optional[QWidget] = None):
        super().__init__(parent)
        self._project_name: str = "APK Hunter Project"
        self._components: List[SBOMComponent | Dict[str, Any]] = []
        self._analysis: Dict[str, Any] = {}
        self._thread: Optional[QThread] = None
        self._worker: Optional[_SBOMWorker] = None
        self._last_loaded_key: str = ""
        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(SP_4, SP_4, SP_4, SP_4)
        root.setSpacing(SP_3)

        hdr = QHBoxLayout()
        tbox = QVBoxLayout()
        title = QLabel("SBOM & Dependency Intelligence")
        title.setObjectName("PageTitle")
        sub = QLabel(
            "Offline dependency extraction (Gradle, Maven, npm, PyPI, native libs), "
            "CycloneDX 1.5 / SPDX 2.3 export, and local advisory matching."
        )
        sub.setWordWrap(True)
        sub.setObjectName("Muted")
        tbox.addWidget(title)
        tbox.addWidget(sub)
        hdr.addLayout(tbox, 1)

        self._load_btn = Button("Inspect Target...", variant="secondary")
        self._cancel_btn = Button("Cancel", variant="destructive")
        self._cancel_btn.setEnabled(False)
        self._cdx_btn = Button("Export CycloneDX", variant="primary")
        self._spdx_btn = Button("Export SPDX", variant="secondary")
        self._load_btn.clicked.connect(self._on_browse_target)
        self._cancel_btn.clicked.connect(self.cancel_extraction)
        self._cdx_btn.clicked.connect(lambda: self._on_export("cyclonedx"))
        self._spdx_btn.clicked.connect(lambda: self._on_export("spdx"))
        hdr.addWidget(self._load_btn)
        hdr.addWidget(self._cancel_btn)
        hdr.addWidget(self._cdx_btn)
        hdr.addWidget(self._spdx_btn)
        root.addLayout(hdr)

        kpi = QHBoxLayout()
        kpi.setSpacing(SP_2)
        self._tile_comps = MetricTile("Dependencies", "0")
        self._tile_matches = MetricTile("CVE Matches", "0")
        self._tile_conf = MetricTile("Confirmed Version Match", "0")
        self._tile_uncert = MetricTile("Uncertain Version", "0", divider=False)
        for t in (self._tile_comps, self._tile_matches, self._tile_conf, self._tile_uncert):
            kpi.addWidget(t)
        root.addLayout(kpi)

        self._search = QLineEdit()
        self._search.setPlaceholderText("Filter dependencies or CVE IDs...")
        self._search.textChanged.connect(self._render_tables)
        root.addWidget(self._search)

        self._notice = NoticeLabel()
        root.addWidget(self._notice)

        self._empty = EmptyState(
            "No Dependencies Extracted",
            "Run a scan or click 'Inspect Target...' to analyze build.gradle, pom.xml, package.json, requirements.txt, or APK libraries.",
        )
        root.addWidget(self._empty)

        self._splitter = QSplitter(Qt.Vertical)
        comp_panel = BentoPanel("Extracted Components")
        self._comp_table = DataTable(["Name", "Version", "Ecosystem", "Version Certain", "PURL", "Source"])
        comp_panel.body.addWidget(self._comp_table)
        self._splitter.addWidget(comp_panel)

        vuln_panel = BentoPanel("Offline Advisory Matches")
        self._vuln_table = DataTable(["CVE ID", "Severity", "Match Confidence", "Package", "Version", "Title", "Remediation"])
        vuln_panel.body.addWidget(self._vuln_table)
        self._splitter.addWidget(vuln_panel)
        self._splitter.hide()
        root.addWidget(self._splitter, 1)

    def load_from_path(self, target_path: Path, *, project_name: Optional[str] = None) -> None:
        comps = extract_dependencies_from_path(Path(target_path))
        self.set_components(comps, project_name=project_name or Path(target_path).name)

    def set_components(self, components: List[SBOMComponent | Dict[str, Any]], *, project_name: str = "Project") -> None:
        self._project_name = project_name or "Project"
        self._components = list(components or [])
        self._analysis = analyze_dependencies(self._components)

        self._tile_comps.set_value(str(self._analysis.get("component_count", 0)))
        self._tile_matches.set_value(str(self._analysis.get("match_count", 0)))
        self._tile_conf.set_value(str(self._analysis.get("confirmed_vulnerable_count", 0)))
        self._tile_uncert.set_value(str(self._analysis.get("uncertain_match_count", 0)))

        has_data = bool(self._components)
        self._empty.setVisible(not has_data)
        self._splitter.setVisible(has_data)
        self._render_tables()

    def _render_tables(self) -> None:
        q = self._search.text().strip().lower()
        self._comp_table.setRowCount(0)
        for raw in self._components:
            c = raw if isinstance(raw, dict) else raw.to_dict()
            if q and q not in f"{c.get('name', '')} {c.get('ecosystem', '')} {c.get('source', '')}".lower():
                continue
            r = self._comp_table.rowCount()
            self._comp_table.insertRow(r)
            vals = [
                str(c.get("name") or ""),
                str(c.get("version") or "Unknown"),
                str(c.get("ecosystem") or ""),
                "Yes" if c.get("version_certain") else "No",
                str(c.get("purl") or ""),
                str(c.get("source") or ""),
            ]
            for cidx, val in enumerate(vals):
                self._comp_table.setItem(r, cidx, QTableWidgetItem(val))

        self._vuln_table.setRowCount(0)
        for m in self._analysis.get("matches") or []:
            if q and q not in f"{m.get('cve_id', '')} {m.get('package', '')} {m.get('title', '')}".lower():
                continue
            r = self._vuln_table.rowCount()
            self._vuln_table.insertRow(r)
            vals = [
                str(m.get("cve_id") or ""),
                str(m.get("severity") or ""),
                str(m.get("match_confidence") or ""),
                str(m.get("package") or ""),
                str(m.get("version") or ""),
                str(m.get("title") or ""),
                str(m.get("remediation") or ""),
            ]
            for cidx, val in enumerate(vals):
                item = QTableWidgetItem(val)
                if cidx == 1:
                    sev_col = {"Critical": RED, "High": ORANGE, "Medium": AMBER}.get(val, GRAY_4)
                    item.setForeground(QColor(sev_col))
                elif cidx == 2:
                    item.setForeground(QColor(GREEN if val == "Confirmed" else AMBER))
                self._vuln_table.setItem(r, cidx, item)

    def load_from_path_async(self, target_path: Path, *, project_name: Optional[str] = None) -> bool:
        """Extract dependencies in a background QThread without blocking the GUI."""
        path = Path(target_path)
        if not path.exists():
            self._notice.show_notice(f"Target not found: {path}", level="error")
            return False
        if self._thread is not None and self._thread.isRunning():
            return False

        proj = project_name or path.name
        self._load_btn.setEnabled(False)
        self._cancel_btn.setEnabled(True)
        self._notice.show_notice(f"Extracting SBOM dependencies from {path.name}...", level="info")

        self._thread = QThread(self)
        self._worker = _SBOMWorker(path, proj)
        self._worker.moveToThread(self._thread)
        self._thread.started.connect(self._worker.run)
        self._worker.finished.connect(self._on_worker_finished)
        self._worker.failed.connect(self._on_worker_failed)
        self._worker.finished.connect(self._thread.quit)
        self._worker.failed.connect(self._thread.quit)
        self._thread.finished.connect(self._cleanup_worker)
        self._thread.start()
        return True

    def cancel_extraction(self) -> None:
        if self._worker is not None:
            self._worker.request_cancel()
            self._notice.show_notice("Cancelling SBOM extraction...", level="warn")
            self._cancel_btn.setEnabled(False)

    def shutdown_worker(self, timeout_ms: int = 3000) -> None:
        if self._worker is not None:
            self._worker.request_cancel()
        if self._thread is not None and self._thread.isRunning():
            self._thread.quit()
            self._thread.wait(timeout_ms)

    def _cleanup_worker(self) -> None:
        if self._worker is not None:
            self._worker.deleteLater()
            self._worker = None
        if self._thread is not None:
            self._thread.deleteLater()
            self._thread = None
        self._load_btn.setEnabled(True)
        self._cancel_btn.setEnabled(False)

    def _on_worker_finished(self, comps: list, project_name: str) -> None:
        self.set_components(comps, project_name=project_name)
        self._notice.show_notice(f"Extracted {len(comps)} dependencies from {project_name}.", level="success")

    def _on_worker_failed(self, err: str) -> None:
        self._notice.show_notice(f"SBOM extraction failed: {err}", level="error")

    def _on_browse_target(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self,
            "Select APK, ZIP, or Dependency Manifest",
            "",
            "Supported Files (*.apk *.zip *.gradle *.kts *.xml *.json *.txt);;All Files (*.*)",
        )
        if not path:
            return
        self.load_from_path_async(Path(path))

    def _on_export(self, fmt: str) -> None:
        if not self._components:
            self._notice.show_notice("No dependencies available to export.", level="warn")
            return
        default_name = f"sbom_{fmt}.json"
        path, _ = QFileDialog.getSaveFileName(self, f"Export {fmt.upper()} SBOM", default_name, "JSON (*.json)")
        if not path:
            return
        out = export_sbom(Path(path), self._project_name, self._components, fmt=fmt, record_audit=True)
        self._notice.show_notice(f"Exported {fmt.upper()} SBOM to {out.name}.", level="success")
