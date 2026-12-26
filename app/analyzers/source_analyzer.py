
"""Static security analyzer for source and configuration files."""

from concurrent.futures import ThreadPoolExecutor, as_completed
import re
import time
from collections import deque
from pathlib import Path
from typing import Callable, Optional

from app.core.intelligence import (
    assess_finding_context,
    is_comment_line,
    is_safe_xml_namespace_url,
)
from app.core.security_assistant import enrich_finding, redact_secrets
from app.engine.finding_manager import ensure_finding_ids, generate_finding_id

RULES = [
    {
        "id": "SECRET001",
        "title": "Possible Hardcoded Secret",
        "severity": "High",
        "pattern": r"""(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|password)\b\s*[:=]\s*["'][^"']{6,}["']""",
        "description": "A possible hardcoded credential was detected.",
        "impact": "Exposed credentials may allow unauthorized access.",
        "remediation": "Move secrets to protected environment variables or a secret manager. Rotate exposed credentials.",
        "confidence": "Medium",
    },
    {
        "id": "SQL001",
        "title": "Possible SQL Injection",
        "severity": "High",
        "pattern": r"""(?i)(?:execute|executemany|raw|query)\s*\([^)]*(?:\+\s*\w+|%\s*\w+|\.format\s*\(|f["'])""",
        "description": "A database query may use dynamically constructed input.",
        "impact": "Unsafe query construction may allow database query manipulation.",
        "remediation": "Use parameterized queries and prepared statements.",
        "confidence": "Low",
    },
    {
        "id": "CMD001",
        "title": "Potential Unsafe Command Execution",
        "severity": "High",
        "pattern": r"""(?i)\b(?:os\.system|subprocess\.Popen|subprocess\.call|subprocess\.run|Runtime\.getRuntime\(\)\.exec|exec)\s*\(""",
        "description": "A command execution function was detected.",
        "impact": "Untrusted input reaching this function may create command injection risk.",
        "remediation": "Avoid shell execution. Use argument lists, shell=False and strict input validation.",
        "confidence": "Low",
    },
    {
        "id": "HTTP001",
        "title": "Insecure HTTP URL",
        "severity": "Medium",
        "pattern": r"""http://[^\s"'<>]+""",
        "description": "An unencrypted HTTP URL was detected.",
        "impact": "Network traffic may be intercepted or modified.",
        "remediation": "Use HTTPS and validate TLS certificates.",
        "confidence": "Medium",
    },
    {
        "id": "CRYPTO001",
        "title": "Weak Cryptographic Algorithm",
        "severity": "Medium",
        "pattern": r"""(?i)\b(?:MD5|SHA1|DES|RC4)\b""",
        "description": "A weak or deprecated cryptographic algorithm was referenced.",
        "impact": "Security-sensitive operations may have reduced protection.",
        "remediation": "Use modern cryptographic algorithms appropriate to the operation.",
        "confidence": "Low",
    },
    {
        "id": "DEBUG001",
        "title": "Debug Mode Enabled",
        "severity": "Medium",
        "pattern": r"""(?i)\bDEBUG\s*=\s*(?:True|true|1|["']true["'])""",
        "description": "A configuration may have debug mode enabled.",
        "impact": "Debug output may expose internal application details.",
        "remediation": "Disable debug mode in production.",
        "confidence": "Medium",
    },
]

_COMPILED_RULES = [
    (
        rule,
        re.compile(rule["pattern"]),
        {
            "SECRET001": ("key", "token", "password"),
            "SQL001": ("execute", "raw", "query"),
            "CMD001": ("exec", "system", "popen", "call", "run"),
            "HTTP001": ("http://",),
            "CRYPTO001": ("md5", "sha1", "des", "rc4"),
            "DEBUG001": ("debug",),
        }.get(rule["id"]),
    )
    for rule in RULES
]


def analyze_source_file(
    file_info,
    *,
    max_file_bytes: Optional[int] = 5 * 1024 * 1024,
    cancel_check: Optional[Callable[[], bool]] = None,
):
    """Analyze one source file (path string/Path or file-info dict) and return potential findings."""

    if isinstance(file_info, dict):
        file_path = file_info.get("path", "") or file_info.get("name", "")
        display_name = file_info.get("name", file_path)
    else:
        file_path = str(file_info)
        display_name = file_path

    path = Path(file_path)
    findings = []

    if not path.is_file():
        return findings

    try:
        size = path.stat().st_size
        if max_file_bytes is not None and max_file_bytes > 0 and size > max_file_bytes:
            return findings

        # Stream with a small rolling window so context evaluation stays O(1) RAM.
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            window_lines: deque[tuple[int, str]] = deque(maxlen=7)

            def _process_center(center_idx: int) -> None:
                line_number, raw_line = window_lines[center_idx]
                if is_comment_line(raw_line):
                    return
                stripped = raw_line.strip()
                snippet = stripped[:500]
                raw_lower = raw_line.lower()
                ctx: list[str] | None = None
                for rule, compiled, req_tokens in _COMPILED_RULES:
                    if req_tokens is not None and not any(tok in raw_lower for tok in req_tokens):
                        continue
                    if rule["id"] == "HTTP001" and is_safe_xml_namespace_url(raw_line):
                        continue
                    if compiled.search(raw_line):
                        if ctx is None:
                            ctx = [l for _, l in window_lines]
                        evidence = f"Rule {rule['id']} matched at line {line_number}."
                        intel = assess_finding_context(
                            rule_id=rule["id"],
                            base_confidence=rule["confidence"],
                            line=raw_line,
                            context_lines=ctx,
                            file_path=display_name,
                        )
                        finding_id = generate_finding_id(
                            rule_id=rule["id"],
                            affected_file=display_name,
                            line_number=line_number,
                            code_snippet=snippet,
                            evidence=evidence,
                            prefix="SRC",
                        )
                        findings.append(enrich_finding({
                            "id": finding_id,
                            "severity": rule["severity"],
                            "title": rule["title"],
                            "description": rule["description"],
                            "affected_file": display_name,
                            "line_number": line_number,
                            "code_snippet": snippet,
                            "evidence": redact_secrets(evidence),
                            "confidence": intel["confidence"],
                            "confidence_reason": intel["confidence_reason"],
                            "supporting_indicators": intel["supporting_indicators"],
                            "mitigating_indicators": intel["mitigating_indicators"],
                            "impact": rule["impact"],
                            "remediation": rule["remediation"],
                            "status": "Potential",
                            "proof_level": intel["proof_level"],
                            "analyzer": "Source Analyzer",
                            "rule_id": rule["id"],
                            "analysis_context": "source_code",
                        }))

            total_seen = 0
            for line_number, raw_line in enumerate(f, 1):
                if cancel_check and (line_number & 0x1FFF) == 0 and cancel_check():
                    raise RuntimeError("Source scan cancelled.")
                total_seen += 1
                window_lines.append((line_number, raw_line))
                if total_seen == 7:
                    # Window just filled up: process centers 0,1,2,3 (lines 1-4)
                    for i in range(4):
                        _process_center(i)
                elif total_seen > 7:
                    # Window sliding: process center 3 (the line now at position 3)
                    _process_center(3)

            # Flush remaining lines at EOF
            if total_seen < 7:
                for i in range(len(window_lines)):
                    _process_center(i)
            else:
                for i in range(4, len(window_lines)):
                    _process_center(i)
    except OSError:
        return findings

    return findings


def analyze_project_files(
    files,
    *,
    parallel: bool = True,
    max_workers: Optional[int] = None,
    max_file_bytes: Optional[int] = 5 * 1024 * 1024,
    cancel_check: Optional[Callable[[], bool]] = None,
    resource_manager=None,
    progress_callback: Optional[Callable[[int, int], None]] = None,
):
    """
    Analyze multiple project files using both the generic source rules and
    the dedicated backend / API analyzer with bounded adaptive concurrency.
    """
    from app.analyzers.backend_analyzer import analyze_backend_file, analyze_backend_files, is_backend_file
    from app.core.resource_manager import AdaptiveResourceManager

    file_list = list(files or [])
    rm = resource_manager or (AdaptiveResourceManager() if parallel and len(file_list) > 8 else None)
    workers = max_workers if max_workers is not None else (rm.recommended_workers() if rm is not None else 1)

    all_findings = []
    analyzed_files = 0
    failed_files = 0
    skipped_files = 0
    partial = False
    warnings: list[str] = []

    def _scan_single(finfo):
        src_f = (
            analyze_source_file(finfo)
            if max_file_bytes == 5 * 1024 * 1024 and cancel_check is None
            else analyze_source_file(finfo, max_file_bytes=max_file_bytes, cancel_check=cancel_check)
        )
        bak_f = []
        if is_backend_file(finfo):
            bak_f = (
                analyze_backend_file(finfo)
                if max_file_bytes == 5 * 1024 * 1024 and cancel_check is None
                else analyze_backend_file(finfo, max_file_bytes=max_file_bytes, cancel_check=cancel_check)
            )
        return src_f, bak_f

    total_n = len(file_list)
    last_budget_ts = time.monotonic()
    if parallel and workers > 1 and total_n > 4:
        pool = ThreadPoolExecutor(max_workers=workers)
        abort_pool = False
        try:
            futures = {}
            for idx, finfo in enumerate(file_list):
                if cancel_check and cancel_check():
                    partial = True
                    abort_pool = True
                    warnings.append("Scan cancelled before scheduling remaining files.")
                    skipped_files += total_n - idx
                    break
                now_ts = time.monotonic()
                if rm is not None and ((idx % 10 == 0) or (now_ts - last_budget_ts >= 0.5)):
                    last_budget_ts = now_ts
                    ok_res, res_msg = rm.check_budget()
                    if not ok_res:
                        partial = True
                        abort_pool = True
                        warnings.append(res_msg)
                        skipped_files += total_n - idx
                        break
                futures[pool.submit(_scan_single, finfo)] = finfo

            done_cnt = 0
            for fut in as_completed(futures):
                if cancel_check and cancel_check():
                    partial = True
                    abort_pool = True
                    warnings.append("Scan cancelled during project analysis.")
                    for rem in futures:
                        if rem is not fut and not rem.done():
                            rem.cancel()
                    skipped_files += max(0, len(futures) - done_cnt)
                    break
                now_ts = time.monotonic()
                if rm is not None and ((done_cnt % 10 == 0) or (now_ts - last_budget_ts >= 0.5)):
                    last_budget_ts = now_ts
                    ok_res, res_msg = rm.check_budget()
                    if not ok_res:
                        partial = True
                        abort_pool = True
                        warnings.append(res_msg)
                        for rem in futures:
                            if rem is not fut and not rem.done():
                                rem.cancel()
                        skipped_files += max(0, len(futures) - done_cnt)
                        break

                done_cnt += 1
                try:
                    s_f, b_f = fut.result()
                    all_findings.extend(s_f)
                    all_findings.extend(b_f)
                    analyzed_files += 1
                except Exception as exc:
                    if "cancel" in str(exc).lower():
                        partial = True
                        abort_pool = True
                        for rem in futures:
                            if not rem.done():
                                rem.cancel()
                        skipped_files += max(0, len(futures) - done_cnt)
                        break
                    failed_files += 1
                if progress_callback and (done_cnt % 10 == 0 or done_cnt == total_n):
                    progress_callback(done_cnt, total_n)
        finally:
            pool.shutdown(wait=not abort_pool, cancel_futures=abort_pool)
    else:
        for idx, finfo in enumerate(file_list):
            if cancel_check and cancel_check():
                partial = True
                warnings.append("Scan cancelled during project analysis.")
                skipped_files += total_n - idx
                break
            now_ts = time.monotonic()
            if rm is not None and ((idx % 10 == 0) or (now_ts - last_budget_ts >= 0.5)):
                last_budget_ts = now_ts
                ok_res, res_msg = rm.check_budget()
                if not ok_res:
                    partial = True
                    warnings.append(res_msg)
                    skipped_files += total_n - idx
                    break
            try:
                all_findings.extend(
                    analyze_source_file(finfo)
                    if max_file_bytes == 5 * 1024 * 1024 and cancel_check is None
                    else analyze_source_file(finfo, max_file_bytes=max_file_bytes, cancel_check=cancel_check)
                )
                analyzed_files += 1
            except Exception as exc:
                if "cancel" in str(exc).lower():
                    partial = True
                    skipped_files += total_n - idx
                    break
                failed_files += 1
            if progress_callback and ((idx + 1) % 10 == 0 or (idx + 1) == total_n):
                progress_callback(idx + 1, total_n)

        if not partial:
            try:
                backend_result = analyze_backend_files(
                    file_list,
                    max_file_bytes=max_file_bytes,
                    cancel_check=cancel_check,
                    resource_manager=rm,
                )
                all_findings.extend(backend_result["findings"])
                bsum = backend_result["summary"]
                failed_files += int(bsum.get("files_failed", 0) or 0)
                if bsum.get("partial"):
                    partial = True
                    skipped_files += int(bsum.get("files_skipped", 0) or 0)
                    warnings.extend(list(bsum.get("warnings") or []))
            except Exception:
                failed_files += 1

    if failed_files > 0:
        partial = True
        fail_msg = f"{failed_files} file(s) failed during analysis."
        if fail_msg not in warnings:
            warnings.append(fail_msg)
    elif skipped_files > 0:
        partial = True

    # Deduplicate: same rule_id + affected_file + line_number
    seen: set[tuple] = set()
    deduped: list[dict] = []
    for f in all_findings:
        key = (
            f.get("rule_id", f.get("id", "")),
            f.get("affected_file", ""),
            f.get("line_number", 0),
        )
        if key not in seen:
            seen.add(key)
            deduped.append(f)

    ensure_finding_ids(deduped)

    return {
        "findings": deduped,
        "summary": {
            "files_analyzed": analyzed_files,
            "files_failed": failed_files,
            "files_skipped": skipped_files,
            "total_findings": len(deduped),
            "partial": partial,
            "warnings": warnings,
        },
    }
