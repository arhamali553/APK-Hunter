"""Background project/ZIP/directory scan worker with adaptive resources, parallel workers,
incremental caching, SQLite checkpoint/resume, and profiling."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import hashlib
import os
import shutil
import threading
import time

from PySide6.QtCore import QObject, Signal, Slot


class ProjectScanWorker(QObject):
    progress = Signal(int)
    status = Signal(str)
    scan_completed = Signal(dict)
    scan_failed = Signal(str)
    finished = Signal()

    def __init__(
        self,
        archive_path,
        mode="Standard Scan",
        parent=None,
        *,
        adaptive: bool = True,
        resume_checkpoint: bool = True,
    ):
        super().__init__(parent)
        self.archive_path = archive_path
        self.mode = mode
        self.adaptive = bool(adaptive)
        self.resume_checkpoint = bool(resume_checkpoint)
        self._cancel_requested = threading.Event()

    def request_cancel(self):
        self._cancel_requested.set()

    def _cancelled(self):
        return self._cancel_requested.is_set()

    @Slot()
    def run(self):
        project_dir = None
        is_dir_target = False
        start_time = time.perf_counter()

        try:
            from app.core.apk_loader import calculate_sha256
            from app.core.findings_db import (
                clear_checkpoint,
                load_checkpoint_map,
                save_checkpoint_batch,
                store_scan_findings,
            )
            from app.core.incremental_cache import (
                compute_file_sha256,
                load_project_index,
                lookup_cached_file,
                save_project_index,
            )
            from app.core.dependency_intelligence import scan_project_dependencies
            from app.core.performance import PerformanceTracker
            from app.core.project_loader import (
                detect_project_profile,
                discover_project_files,
                extract_project_archive,
            )
            from app.core.resource_manager import AdaptiveResourceManager
            from app.core.scan_cache import (
                ANALYZER_VERSION,
                RULE_VERSION,
                load_cached_result,
                save_cached_result,
            )
            import app.analyzers.source_analyzer as sa_mod
            from app.analyzers.source_analyzer import (
                RULES as SOURCE_RULES,
                ensure_finding_ids,
            )
            import app.analyzers.backend_analyzer as ba_mod
            from app.analyzers.backend_analyzer import (
                RULES as BACKEND_RULES,
                is_backend_file,
            )

            rm = AdaptiveResourceManager(target_path=self.archive_path)
            tracker = PerformanceTracker()
            is_dir_target = os.path.isdir(self.archive_path)
            limit_warnings: list[str] = []
            partial = False

            if is_dir_target:
                self.status.emit("Scanning project directory tree...")
                self.progress.emit(5)
            else:
                self.status.emit("Validating project archive...")
                self.progress.emit(5)

            if self._cancelled():
                raise RuntimeError("Project scan cancelled.")

            ok_budget, budget_msg = rm.check_budget()
            if not ok_budget:
                raise RuntimeError(budget_msg)

            project_key_name = os.path.basename(os.path.abspath(self.archive_path)) or str(self.archive_path)
            inc_project_id = os.path.normcase(os.path.abspath(self.archive_path))
            mode_key = f"project_{self.mode.lower().replace(' ', '_')}"

            if not is_dir_target:
                tracker.start("hash_sha256")
                archive_sha256 = calculate_sha256(
                    self.archive_path,
                    cancel_check=self._cancelled,
                    chunk_size=rm.recommended_chunk_bytes(),
                )
                tracker.stop("hash_sha256")

                cached_archive = load_cached_result(archive_sha256, mode_key)
                if cached_archive is not None:
                    cached_archive["cache_hit"] = True
                    cached_archive.setdefault("summary", {})
                    cached_archive["summary"]["cache_hits"] = 1
                    cached_archive["summary"]["cache_misses"] = 0
                    self.status.emit("Loaded project scan from cache.")
                    self.progress.emit(100)
                    self.scan_completed.emit(cached_archive)
                    return

                if self._cancelled():
                    raise RuntimeError("Project scan cancelled.")

                tracker.start("archive_extract")
                extracted = extract_project_archive(
                    self.archive_path,
                    cancel_check=self._cancelled,
                    adaptive=self.adaptive,
                    resource_manager=rm,
                )
                tracker.stop("archive_extract")

                if not extracted["success"]:
                    raise ValueError(extracted["error"])

                project_dir = extracted["project_dir"]
                files = extracted["files"]
                skipped_extraction = int(extracted.get("skipped_files") or 0)
                limit_warnings.extend(extracted.get("skipped_reasons") or [])
            else:
                archive_sha256 = hashlib.sha256(inc_project_id.encode("utf-8")).hexdigest()
                disc_stats: dict = {}
                max_f_bytes = (
                    rm.budget.max_single_source_bytes
                    if self.adaptive
                    else 5 * 1024 * 1024
                )
                tracker.start("directory_discover")
                files = discover_project_files(
                    self.archive_path,
                    max_file_bytes=max_f_bytes,
                    max_files=rm.budget.max_archive_entries,
                    cancel_check=self._cancelled,
                    progress_callback=lambda n: self.status.emit(f"Discovered {n} source/config files..."),
                    stats_out=disc_stats,
                )
                tracker.stop("directory_discover")
                if self._cancelled():
                    raise RuntimeError("Project scan cancelled.")
                skipped_extraction = (
                    int(disc_stats.get("skipped_oversized", 0))
                    + int(disc_stats.get("skipped_depth", 0))
                    + int(disc_stats.get("skipped_unreadable", 0))
                )
                limit_warnings.extend(disc_stats.get("warnings") or [])
                if disc_stats.get("limit_reached"):
                    partial = True

            if not files:
                raise ValueError(
                    "No supported source or configuration files found in this project target."
                )

            inc_index = load_project_index(inc_project_id)
            cp_map = load_checkpoint_map(inc_project_id, mode_key) if self.resume_checkpoint else {}
            new_inc_index: dict[str, dict] = {}
            checkpoint_batch: list[dict] = []

            source_findings: list[dict] = []
            backend_findings: list[dict] = []
            backend_file_count = 0
            files_failed = 0
            files_skipped_runtime = skipped_extraction
            resumed_hits = 0
            source_duration = 0.0
            backend_duration = 0.0
            rules_triggered: set[str] = set()

            total_files = len(files)
            max_file_cap = rm.budget.max_single_source_bytes if self.adaptive else 5 * 1024 * 1024
            workers = rm.recommended_workers()
            self.status.emit(
                f"Analyzing {total_files} files (concurrency={workers}, chunk={rm.recommended_chunk_bytes() // 1024}KB)..."
            )
            self.progress.emit(25)

            uncached_queue: list[tuple[str, str, int, bool, str]] = []

            for idx, file_info in enumerate(files):
                if self._cancelled():
                    if checkpoint_batch:
                        save_checkpoint_batch(inc_project_id, mode_key, checkpoint_batch)
                    raise RuntimeError("Project scan cancelled.")

                rel_name = file_info.get("name") or file_info.get("path") or ""
                file_path = file_info.get("path") or ""
                file_size = int(file_info.get("size") or 0)
                is_backend = is_backend_file(file_info)
                if is_backend:
                    backend_file_count += 1

                try:
                    file_sha = compute_file_sha256(file_path, chunk_size=rm.recommended_chunk_bytes())
                except OSError:
                    files_failed += 1
                    continue

                cached_pair = lookup_cached_file(inc_index, rel_name, file_sha, file_size)
                if cached_pair is None and cp_map:
                    cp_entry = cp_map.get(rel_name)
                    if (
                        isinstance(cp_entry, dict)
                        and cp_entry.get("status", "done") == "done"
                        and cp_entry.get("sha256") == file_sha
                        and cp_entry.get("file_size") == file_size
                    ):
                        cached_pair = (
                            list(cp_entry.get("source_findings") or []),
                            list(cp_entry.get("backend_findings") or []),
                        )
                        resumed_hits += 1

                if cached_pair is not None:
                    src_f, bak_f = cached_pair
                    source_findings.extend(src_f)
                    backend_findings.extend(bak_f)
                    for bf in bak_f:
                        if bf.get("rule_id"):
                            rules_triggered.add(bf["rule_id"])
                    new_inc_index[rel_name] = {
                        "sha256": file_sha,
                        "size": file_size,
                        "source_findings": src_f,
                        "backend_findings": bak_f,
                    }
                    tracker.increment("cache_hits")
                    tracker.increment("files_processed")
                else:
                    uncached_queue.append((rel_name, file_path, file_size, is_backend, file_sha))

            def _analyze_one(item):
                r_name, f_path, f_size, is_bak, f_sha = item
                finfo = {
                    "name": r_name,
                    "path": f_path,
                    "size": f_size,
                    "extension": os.path.splitext(r_name)[1].lower(),
                }
                src_f: list[dict] = []
                bak_f: list[dict] = []
                err_count = 0
                t0 = time.perf_counter()
                try:
                    if self.adaptive:
                        try:
                            src_f = sa_mod.analyze_source_file(
                                finfo,
                                max_file_bytes=max_file_cap,
                                cancel_check=self._cancelled,
                            )
                        except TypeError:
                            src_f = sa_mod.analyze_source_file(finfo)
                    else:
                        src_f = sa_mod.analyze_source_file(finfo)
                except RuntimeError as exc:
                    if "cancel" in str(exc).lower():
                        raise
                    err_count += 1
                except Exception:
                    err_count += 1
                s_dur = time.perf_counter() - t0

                b_dur = 0.0
                if is_bak:
                    t1 = time.perf_counter()
                    try:
                        if self.adaptive:
                            try:
                                bak_f = ba_mod.analyze_backend_file(
                                    finfo,
                                    max_file_bytes=max_file_cap,
                                    cancel_check=self._cancelled,
                                )
                            except TypeError:
                                bak_f = ba_mod.analyze_backend_file(finfo)
                        else:
                            bres = ba_mod.analyze_backend_files([finfo])
                            bak_f = bres.get("findings", [])
                            err_count += int(bres.get("summary", {}).get("files_failed", 0))
                    except RuntimeError as exc:
                        if "cancel" in str(exc).lower():
                            raise
                        err_count += 1
                    except Exception:
                        err_count += 1
                    b_dur = time.perf_counter() - t1
                return r_name, f_sha, f_size, src_f, bak_f, err_count, s_dur, b_dur

            uncached_total = len(uncached_queue)
            use_pool = (workers > 1 and uncached_total >= 32)
            processed_uncached = 0

            def _record_analyzed(res_tuple):
                nonlocal files_failed, source_duration, backend_duration
                r_name, f_sha, f_size, src_f, bak_f, err_cnt, s_dur, b_dur = res_tuple
                files_failed += err_cnt
                source_duration += s_dur
                backend_duration += b_dur
                source_findings.extend(src_f)
                backend_findings.extend(bak_f)
                for bf in bak_f:
                    if bf.get("rule_id"):
                        rules_triggered.add(bf["rule_id"])
                if err_cnt == 0:
                    entry_obj = {
                        "sha256": f_sha,
                        "size": f_size,
                        "source_findings": src_f,
                        "backend_findings": bak_f,
                    }
                    new_inc_index[r_name] = entry_obj
                    checkpoint_batch.append({
                        "rel_path": r_name,
                        "sha256": f_sha,
                        "file_size": f_size,
                        "status": "done",
                        "source_findings": src_f,
                        "backend_findings": bak_f,
                    })
                else:
                    # Never cache or checkpoint failed files as clean/"done".
                    new_inc_index.pop(r_name, None)
                tracker.increment("cache_misses")
                tracker.increment("files_processed")
                if len(checkpoint_batch) >= 25:
                    save_checkpoint_batch(inc_project_id, mode_key, checkpoint_batch)
                    checkpoint_batch.clear()

            last_budget_ts = time.monotonic()
            if use_pool:
                batch_window = max(workers * 2, 8)
                idx_cursor = 0
                pool = ThreadPoolExecutor(max_workers=workers)
                abort_pool = False
                try:
                    while idx_cursor < uncached_total:
                        if self._cancelled():
                            abort_pool = True
                            if checkpoint_batch:
                                save_checkpoint_batch(inc_project_id, mode_key, checkpoint_batch)
                            raise RuntimeError("Project scan cancelled.")
                        ok_res, res_msg = rm.check_budget()
                        last_budget_ts = time.monotonic()
                        if not ok_res:
                            partial = True
                            abort_pool = True
                            limit_warnings.append(res_msg)
                            files_skipped_runtime += (uncached_total - idx_cursor)
                            break

                        slice_items = uncached_queue[idx_cursor: idx_cursor + batch_window]
                        idx_cursor += len(slice_items)
                        futs = [pool.submit(_analyze_one, item) for item in slice_items]
                        for fut_idx, fut in enumerate(futs):
                            if self._cancelled():
                                abort_pool = True
                                for rem in futs[fut_idx:]:
                                    rem.cancel()
                                if checkpoint_batch:
                                    save_checkpoint_batch(inc_project_id, mode_key, checkpoint_batch)
                                raise RuntimeError("Project scan cancelled.")
                            if time.monotonic() - last_budget_ts >= 0.5:
                                last_budget_ts = time.monotonic()
                                ok_res, res_msg = rm.check_budget()
                                if not ok_res:
                                    partial = True
                                    abort_pool = True
                                    for rem in futs[fut_idx:]:
                                        rem.cancel()
                                    limit_warnings.append(res_msg)
                                    files_skipped_runtime += (len(futs) - fut_idx) + (uncached_total - idx_cursor)
                                    break
                            try:
                                _record_analyzed(fut.result())
                            except Exception as exc:
                                if "cancel" in str(exc).lower():
                                    abort_pool = True
                                    for rem in futs[fut_idx + 1:]:
                                        rem.cancel()
                                    if checkpoint_batch:
                                        save_checkpoint_batch(inc_project_id, mode_key, checkpoint_batch)
                                    raise RuntimeError("Project scan cancelled.")
                                files_failed += 1
                            processed_uncached += 1
                        if abort_pool:
                            break
                        pct = 25 + int((processed_uncached / max(1, uncached_total)) * 60)
                        self.progress.emit(min(85, pct))
                        self.status.emit(f"Analyzed {processed_uncached}/{uncached_total} files...")
                finally:
                    pool.shutdown(wait=not abort_pool, cancel_futures=abort_pool)
            else:
                for item in uncached_queue:
                    if self._cancelled():
                        if checkpoint_batch:
                            save_checkpoint_batch(inc_project_id, mode_key, checkpoint_batch)
                        raise RuntimeError("Project scan cancelled.")
                    now_ts = time.monotonic()
                    if (processed_uncached % 10 == 0) or (now_ts - last_budget_ts >= 0.5):
                        last_budget_ts = now_ts
                        ok_res, res_msg = rm.check_budget()
                        if not ok_res:
                            partial = True
                            limit_warnings.append(res_msg)
                            files_skipped_runtime += (uncached_total - processed_uncached)
                            break
                    try:
                        _record_analyzed(_analyze_one(item))
                    except Exception as exc:
                        if "cancel" in str(exc).lower():
                            if checkpoint_batch:
                                save_checkpoint_batch(inc_project_id, mode_key, checkpoint_batch)
                            raise RuntimeError("Project scan cancelled.")
                        files_failed += 1
                    processed_uncached += 1
                    if uncached_total > 10 and processed_uncached % max(1, uncached_total // 10) == 0:
                        pct = 25 + int((processed_uncached / uncached_total) * 60)
                        self.progress.emit(min(85, pct))

            if checkpoint_batch:
                save_checkpoint_batch(inc_project_id, mode_key, checkpoint_batch)
                checkpoint_batch.clear()

            if self._cancelled():
                raise RuntimeError("Project scan cancelled.")

            # --- Project profile & offline SBOM/CVE analysis ---
            project_profile = detect_project_profile(files)
            sbom_findings: list[dict] = []
            sbom_summary: dict = {"component_count": 0, "match_count": 0, "confirmed_vulnerable_count": 0, "uncertain_match_count": 0}
            if not self._cancelled():
                try:
                    sbom_findings, sbom_summary = scan_project_dependencies(
                        files,
                        max_file_bytes=max_file_cap,
                        cancel_check=self._cancelled,
                    )
                    for sf in sbom_findings:
                        if sf.get("rule_id"):
                            rules_triggered.add(sf["rule_id"])
                except Exception:
                    pass

            # --- Merge + deduplicate ---
            all_findings_raw = source_findings + backend_findings + sbom_findings
            seen: set[tuple] = set()
            findings: list[dict] = []
            for f in all_findings_raw:
                key = (
                    f.get("rule_id", f.get("id", "")),
                    f.get("affected_file", ""),
                    f.get("line_number", 0),
                )
                if key not in seen:
                    seen.add(key)
                    findings.append(f)

            ensure_finding_ids(findings)
            self.progress.emit(90)

            severity_counts = {
                "Critical": 0,
                "High": 0,
                "Medium": 0,
                "Low": 0,
                "Informational": 0,
            }
            for finding in findings:
                severity = finding.get("severity", "Informational")
                if severity in severity_counts:
                    severity_counts[severity] += 1

            duration = time.perf_counter() - start_time
            tracker.set_metric("findings_generated", len(findings))
            metrics = tracker.all_metrics()

            if files_failed > 0:
                partial = True
                fail_msg = f"{files_failed} file(s) failed during analysis."
                if fail_msg not in limit_warnings:
                    limit_warnings.append(fail_msg)
            elif files_skipped_runtime > 0:
                partial = True

            is_partial = bool(partial)
            db_scan_id = f"DB-{archive_sha256[:12]}-{int(time.time() * 1000)}"
            store_scan_findings(
                db_scan_id,
                findings,
                target=self.archive_path,
                project_identity=f"project:{'dir' if is_dir_target else 'zip'}:{project_key_name.lower()}",
                scan_mode=self.mode,
                status="Partial" if is_partial else "Completed",
                partial=is_partial,
                limit_reason="; ".join(limit_warnings[:3]),
                total_files=total_files,
                processed_files=int(metrics.get("files_processed", 0)),
                failed_files=files_failed,
                skipped_files=files_skipped_runtime,
                resumed=resumed_hits > 0,
            )

            emit_findings = [] if len(findings) > 500 else findings
            findings_in_db = len(findings) > 500

            result = {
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
                        "source_analyzer": round(source_duration, 3),
                        "backend_analyzer": round(backend_duration, 3),
                        "total": round(duration, 3),
                        **tracker.all_timings(),
                    },
                    "files_analyzed": max(0, len(files) - max(0, files_skipped_runtime - skipped_extraction) - files_failed),
                    "files_failed": files_failed,
                    "files_skipped": files_skipped_runtime,
                    "backend_files": backend_file_count,
                    "rules_triggered": sorted(rules_triggered),
                    "cache_hits": metrics["cache_hits"],
                    "cache_misses": metrics["cache_misses"],
                    "resumed_checkpoint_hits": resumed_hits,
                    "peak_memory_mb": metrics["peak_memory_mb"],
                    "partial": is_partial,
                    "warnings": limit_warnings,
                    "workers_used": workers if use_pool else 1,
                },
                "metadata": {
                    "package_name": project_key_name,
                    "app_name": "Source Project" if not is_dir_target else "Local Project Directory",
                    "file_name": project_key_name,
                    "input_type": "project_directory" if is_dir_target else "project_archive",
                    "sha256": archive_sha256,
                    "scan_mode": self.mode,
                    "analyzer_version": ANALYZER_VERSION,
                    "rule_version": RULE_VERSION,
                    "source_files": len(files),
                    "backend_files": backend_file_count,
                    "source_rules": len(SOURCE_RULES),
                    "backend_rules": len(BACKEND_RULES),
                    "project_profile": project_profile,
                    "sbom_summary": sbom_summary,
                },
                "sha256": archive_sha256,
                "scan_mode": self.mode,
                "project_path": self.archive_path,
                "input_type": "project_directory" if is_dir_target else "project_archive",
                "cache_hit": False,
            }

            if not self._cancelled():
                save_project_index(inc_project_id, new_inc_index)
                if not is_partial:
                    clear_checkpoint(inc_project_id, mode_key)
                    if not is_dir_target:
                        save_cached_result(archive_sha256, mode_key, result)

            self.progress.emit(100)
            status_suffix = " (Partial: resource budget reached or files failed)" if is_partial else ""
            self.status.emit(
                f"Analysis complete{status_suffix} — {len(findings)} finding(s) across "
                f"{len(files)} file(s)."
            )
            self.scan_completed.emit(result)

        except Exception as exc:
            self.scan_failed.emit(str(exc))

        finally:
            if project_dir and not is_dir_target and os.path.isdir(project_dir):
                shutil.rmtree(project_dir, ignore_errors=True)
            self.finished.emit()
