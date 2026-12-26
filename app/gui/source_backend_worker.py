"""Background worker for Source / Backend Analysis scanning individual files."""

from __future__ import annotations

import os
import threading
import time
from pathlib import Path

from PySide6.QtCore import QObject, Signal, Slot


class SourceBackendScanWorker(QObject):
    """Scan worker for individual source/backend files (not ZIP archives)."""

    progress = Signal(int)
    status = Signal(str)
    scan_completed = Signal(dict)
    scan_failed = Signal(str)
    finished = Signal()

    def __init__(self, file_paths: list[str], mode: str = "Standard Scan", parent=None):
        super().__init__(parent)
        self.file_paths = file_paths
        self.mode = mode
        self._cancel_requested = threading.Event()

    def request_cancel(self):
        self._cancel_requested.set()

    def _cancelled(self):
        return self._cancel_requested.is_set()

    @Slot()
    def run(self):
        start_time = time.perf_counter()

        try:
            from app.analyzers.source_analyzer import (
                RULES as SOURCE_RULES,
                analyze_project_files,
            )
            from app.analyzers.backend_analyzer import (
                RULES as BACKEND_RULES,
            )
            from app.core.dependency_intelligence import scan_project_dependencies
            from app.core.findings_db import store_scan_findings
            from app.core.project_loader import detect_project_profile
            from app.core.resource_manager import AdaptiveResourceManager

            rm = AdaptiveResourceManager()
            self.status.emit("Validating input files...")
            self.progress.emit(5)

            if self._cancelled():
                raise RuntimeError("Scan cancelled.")

            # Build file_info dicts for the analyzers
            files_info = []
            for fp in self.file_paths:
                path = Path(fp)
                if path.is_file():
                    files_info.append({
                        "name": path.name,
                        "path": str(path),
                        "size": path.stat().st_size,
                        "extension": path.suffix.lower(),
                    })

            if not files_info:
                raise ValueError("No valid files to analyze.")

            total_files = len(files_info)
            self.status.emit(f"Analyzing {total_files} file(s)...")
            self.progress.emit(25)

            if self._cancelled():
                raise RuntimeError("Scan cancelled.")

            result = analyze_project_files(
                files_info,
                parallel=True,
                max_file_bytes=rm.budget.max_single_source_bytes,
                cancel_check=self._cancelled,
                resource_manager=rm,
                progress_callback=lambda done, tot: self.progress.emit(min(88, 25 + int((done / max(1, tot)) * 60))),
            )

            if self._cancelled():
                raise RuntimeError("Scan cancelled.")

            findings = list(result.get("findings", []))
            summary = result.get("summary", {})
            project_profile = detect_project_profile(files_info)
            sbom_findings, sbom_summary = scan_project_dependencies(
                files_info,
                max_file_bytes=rm.budget.max_single_source_bytes,
                cancel_check=self._cancelled,
            )
            if sbom_findings:
                seen_keys = {
                    (f.get("rule_id", f.get("id", "")), f.get("affected_file", ""), f.get("line_number", 0))
                    for f in findings
                }
                for sf in sbom_findings:
                    k = (sf.get("rule_id", sf.get("id", "")), sf.get("affected_file", ""), sf.get("line_number", 0))
                    if k not in seen_keys:
                        seen_keys.add(k)
                        findings.append(sf)
            files_failed = int(summary.get("files_failed", 0) or 0)
            files_skipped = int(summary.get("files_skipped", 0) or 0)
            is_partial = bool(summary.get("partial") or files_failed > 0 or files_skipped > 0)
            db_scan_id = f"DB-SB-{int(time.time() * 1000)}"
            store_scan_findings(
                db_scan_id,
                findings,
                target=self.file_paths[0] if self.file_paths else "source_files",
                scan_mode=self.mode,
                status="Partial" if is_partial else "Completed",
                partial=is_partial,
                limit_reason="; ".join(list(summary.get("warnings") or [])[:3]),
                total_files=total_files,
                processed_files=int(summary.get("files_analyzed", total_files)),
                failed_files=files_failed,
                skipped_files=files_skipped,
            )

            # Build severity counts
            severity_counts = {
                "Critical": 0,
                "High": 0,
                "Medium": 0,
                "Low": 0,
                "Informational": 0,
            }
            rules_triggered: set[str] = set()
            for finding in findings:
                severity = finding.get("severity", "Informational")
                if severity in severity_counts:
                    severity_counts[severity] += 1
                if finding.get("rule_id"):
                    rules_triggered.add(finding["rule_id"])

            duration = time.perf_counter() - start_time

            emit_findings = [] if len(findings) > 500 else findings
            findings_in_db = len(findings) > 500

            # Package result in same format as ProjectScanWorker for consistency
            scan_result = {
                "success": True,
                "canceled": False,
                "partial": is_partial,
                "db_scan_id": db_scan_id,
                "findings_in_db": findings_in_db,
                "findings": emit_findings,
                "summary": {
                    "total_findings": len(findings),
                    "severity_counts": severity_counts,
                    "scan_duration": duration,
                    "timings": {
                        "total": round(duration, 3),
                    },
                    "files_analyzed": summary.get("files_analyzed", total_files),
                    "files_failed": files_failed,
                    "files_skipped": files_skipped,
                    "partial": is_partial,
                    "warnings": list(summary.get("warnings") or []),
                    "rules_triggered": sorted(rules_triggered),
                },
                "metadata": {
                    "package_name": os.path.basename(self.file_paths[0]) if self.file_paths else "Source Files",
                    "app_name": "Source / Backend Analysis",
                    "file_name": os.path.basename(self.file_paths[0]) if len(self.file_paths) == 1 else f"{len(self.file_paths)} files",
                    "input_type": "source_files",
                    "scan_mode": self.mode,
                    "source_rules": len(SOURCE_RULES),
                    "backend_rules": len(BACKEND_RULES),
                    "files_count": len(self.file_paths),
                    "project_profile": project_profile,
                    "sbom_summary": sbom_summary,
                },
                "scan_mode": self.mode,
                "input_type": "source_files",
                "cache_hit": False,
            }

            self.progress.emit(100)
            status_suffix = " (Partial: incomplete/resource-limited)" if is_partial else ""
            self.status.emit(
                f"Analysis complete{status_suffix} — {len(findings)} finding(s) across {total_files} file(s)."
            )
            self.scan_completed.emit(scan_result)

        except Exception as exc:
            self.scan_failed.emit(str(exc))

        finally:
            self.finished.emit()