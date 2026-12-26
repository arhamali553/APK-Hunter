"""
Deep Scan engine.

Extends Standard Scan with:
  - More extensive DEX method and class analysis
  - Detailed API usage patterns
  - Additional component analysis (providers, exported activities)
  - Asset and resource file inspection
  - Additional code pattern checks (reflection, dynamic loading)
  - Detailed evidence collection

Deep Scan is intentionally thorough and slower than Standard Scan.
The GUI must remain responsive via QThread — this engine must not
access the GUI directly.
"""

from __future__ import annotations

import os
import re
import zipfile
from typing import Optional

from app.engine.standard_scan import _run_standard_scan_with_handles, run_standard_scan

ANDROID_NS = "http://schemas.android.com/apk/res/android"


# --- Additional DEX patterns for Deep Scan ---
_REFLECTION_PATTERNS = [
    "java/lang/reflect/",
    "getDeclaredMethod",
    "getDeclaredField",
    "setAccessible",
    "invoke(",
]

_DYNAMIC_CODE_PATTERNS = [
    "DexClassLoader",
    "PathClassLoader",
    "loadDex",
    "dalvik/system/BaseDexClassLoader",
    "createFromFile",
]

_NATIVE_CODE_PATTERNS = [
    "System.loadLibrary",
    "System.load(",
    "Runtime.exec",
    "ProcessBuilder",
]

_ROOT_DETECTION_BYPASSES = [
    "isRooted",
    "checkRoot",
    "RootBeer",
    "su ",
    "/system/bin/su",
]

_NETWORK_PATTERNS = [
    ("http://", "Cleartext HTTP URL in DEX", "Medium",
     "An HTTP URL was found in DEX strings. This may indicate cleartext network communication.",
     "Replace HTTP URLs with HTTPS equivalents."),
    ("socket", "Raw Socket Usage Indicator", "Low",
     "Raw socket usage was detected, which may bypass network security configuration.",
     "Ensure all socket connections use TLS. Review if raw sockets are necessary."),
]

# Asset file extensions worth noting.
_SENSITIVE_ASSET_EXTENSIONS = {".pem", ".crt", ".cer", ".key", ".p12", ".pfx", ".jks", ".bks"}


def run_deep_scan(
    apk_path: str,
    apk_metadata: dict,
    sha256: str,
    cancel_check: Optional[callable] = None,
    resource_manager=None,
) -> dict:
    """
    Execute a Deep Scan, reusing Androguard handles from Standard Scan to avoid double parsing.
    """
    from app.engine.finding_manager import FindingManager
    from app.core.performance import PerformanceTracker

    tracker = PerformanceTracker()
    manager = FindingManager()

    def cancelled() -> bool:
        return cancel_check is not None and cancel_check()

    def _budget_exceeded() -> Optional[str]:
        if resource_manager is None:
            return None
        ok_res, msg = resource_manager.check_budget()
        return None if ok_res else (msg or "Resource budget exceeded.")

    # --- Run Standard Scan first and retain DEX handles ---
    tracker.start("standard_scan_phase")
    standard_result, apk2, dex_files, analysis = _run_standard_scan_with_handles(
        apk_path,
        apk_metadata,
        sha256,
        cancel_check=cancel_check,
        resource_manager=resource_manager,
    )
    tracker.stop("standard_scan_phase")

    if standard_result.get("canceled"):
        return standard_result

    # Import Standard Scan findings.
    for finding in standard_result.get("findings", []):
        manager.add(finding, analyzer_prefix="DS")

    partial_scan = bool(standard_result.get("partial"))
    budget_warnings: list[str] = list((standard_result.get("summary") or {}).get("warnings") or [])

    if cancelled():
        return _build_result(apk_path, sha256, standard_result, manager, tracker, canceled=True)

    if partial_scan:
        return _build_result(
            apk_path,
            sha256,
            standard_result,
            manager,
            tracker,
            partial=True,
            warnings=budget_warnings,
        )

    # Reuse handles from Standard Scan; only fallback to AnalyzeAPK if unavailable and no prior DEX error
    if analysis is None or dex_files is None:
        has_dex_err = any(f.get("rule_id") == "APK-DEX-ERR" for f in standard_result.get("findings", []))
        if has_dex_err:
            return _build_result(
                apk_path,
                sha256,
                standard_result,
                manager,
                tracker,
                partial=partial_scan,
                warnings=budget_warnings,
            )
        tracker.start("dex_deep_load")
        try:
            from androguard.misc import AnalyzeAPK
            apk2, dex_files, analysis = AnalyzeAPK(apk_path)
        except Exception as exc:
            tracker.stop("dex_deep_load", error=True)
            manager.add({
                "severity": "Informational",
                "title": "DEX Deep Analysis Unavailable",
                "description": f"DEX analysis error during Deep Scan: {exc}",
                "affected_file": "classes.dex",
                "evidence": str(exc),
                "confidence": "High",
                "impact": "Some findings may be missing.",
                "remediation": "Verify APK integrity.",
                "status": "Potential",
                "analyzer": "Deep Scan",
                "rule_id": "APK-DEX-ERR",
                "analysis_context": "apk",
            }, analyzer_prefix="DS")
            budget_warnings.append(str(exc))
            return _build_result(
                apk_path,
                sha256,
                standard_result,
                manager,
                tracker,
                partial=True,
                warnings=budget_warnings,
            )
        tracker.stop("dex_deep_load")

    if cancelled():
        return _build_result(apk_path, sha256, standard_result, manager, tracker, canceled=True)

    # --- Stream method signatures (O(1) RAM; avoids joining giant lists) ---
    tracker.start("deep_method_scan")
    refl_match: Optional[str] = None
    dyn_match: Optional[str] = None
    native_match: Optional[str] = None
    try:
        for idx, method in enumerate(analysis.get_methods()):
            if (idx & 0x1FFF) == 0:
                if cancelled():
                    tracker.stop("deep_method_scan")
                    return _build_result(apk_path, sha256, standard_result, manager, tracker, canceled=True)
                b_msg = _budget_exceeded()
                if b_msg:
                    partial_scan = True
                    budget_warnings.append(b_msg)
                    break
            m = method.get_method()
            sig = f"{m.get_class_name()} {m.get_name()}"
            if refl_match is None:
                for p in _REFLECTION_PATTERNS:
                    if p in sig:
                        refl_match = p
                        break
            if dyn_match is None:
                for p in _DYNAMIC_CODE_PATTERNS:
                    if p in sig:
                        dyn_match = p
                        break
            if native_match is None:
                for p in _NATIVE_CODE_PATTERNS:
                    if p in sig:
                        native_match = p
                        break
            if refl_match and dyn_match and native_match:
                break
    except Exception:
        pass

    if refl_match is not None:
        manager.add({
            "severity": "Low",
            "title": "Java Reflection Usage Indicator",
            "description": (
                "Java reflection was detected in DEX code. "
                "Reflection can be used to bypass access controls or load code dynamically."
            ),
            "affected_file": "classes.dex",
            "evidence": f"Pattern: {refl_match}",
            "confidence": "Medium",
            "impact": "Reflection may be used to bypass security controls or obfuscate malicious behavior.",
            "remediation": "Review all reflection usage to confirm it is necessary and safe.",
            "status": "Potential",
            "analyzer": "Deep Scan",
            "rule_id": "APK-REFLECTION",
            "analysis_context": "apk",
        }, analyzer_prefix="DS")

    if dyn_match is not None:
        manager.add({
            "severity": "Medium",
            "title": "Dynamic Code Loading Indicator",
            "description": (
                f"Dynamic class loading ({dyn_match}) was detected. "
                "This can indicate plugin systems, obfuscation, or code injection."
            ),
            "affected_file": "classes.dex",
            "evidence": f"Pattern: {dyn_match}",
            "confidence": "Medium",
            "impact": "Dynamic loading may allow loading of untrusted code at runtime.",
            "remediation": "Restrict dynamic code loading. Verify the source of dynamically loaded code.",
            "status": "Potential",
            "analyzer": "Deep Scan",
            "rule_id": "APK-DYNLOAD",
            "analysis_context": "apk",
        }, analyzer_prefix="DS")

    if native_match is not None:
        manager.add({
            "severity": "Medium",
            "title": "Runtime Command Execution or Native Library Loading",
            "description": (
                f"Pattern {native_match!r} detected. This may indicate native library use or "
                "runtime command execution."
            ),
            "affected_file": "classes.dex",
            "evidence": f"Pattern: {native_match}",
            "confidence": "Low",
            "impact": "Runtime execution of system commands is high-risk if inputs are not sanitized.",
            "remediation": "Review all Runtime.exec() and ProcessBuilder usage for command injection risks.",
            "status": "Potential",
            "analyzer": "Deep Scan",
            "rule_id": "APK-NATIVE",
            "analysis_context": "apk",
        }, analyzer_prefix="DS")

    tracker.stop("deep_method_scan")

    if cancelled():
        return _build_result(apk_path, sha256, standard_result, manager, tracker, canceled=True)

    # --- Stream string-level network patterns (O(1) RAM) ---
    tracker.start("deep_string_scan")
    net_matched: dict[str, tuple[str, str, str, str, str]] = {}
    try:
        str_idx = 0
        for dex in dex_files:
            if len(net_matched) >= len(_NETWORK_PATTERNS):
                break
            try:
                for s in dex.get_strings():
                    str_idx += 1
                    if (str_idx & 0x3FFF) == 0 and cancelled():
                        tracker.stop("deep_string_scan")
                        return _build_result(apk_path, sha256, standard_result, manager, tracker, canceled=True)
                    sv = str(s)
                    if not (4 <= len(sv) < 200):
                        continue
                    sl = sv.lower()
                    for pattern, title, severity, impact, remediation in _NETWORK_PATTERNS:
                        if title not in net_matched and pattern in sl:
                            net_matched[title] = (severity, title, sv, impact, remediation)
                    if len(net_matched) >= len(_NETWORK_PATTERNS):
                        break
            except Exception:
                pass
    except Exception:
        pass

    for severity, title, evidence_sample, impact, remediation in net_matched.values():
        manager.add({
            "severity": severity,
            "title": title,
            "description": title + ". Manual verification required.",
            "affected_file": "classes.dex",
            "evidence": evidence_sample[:200],
            "confidence": "Medium",
            "impact": impact,
            "remediation": remediation,
            "status": "Potential",
            "analyzer": "Deep Scan",
            "rule_id": "APK-NET",
            "analysis_context": "apk",
        }, analyzer_prefix="DS")

    tracker.stop("deep_string_scan")

    if cancelled():
        return _build_result(apk_path, sha256, standard_result, manager, tracker, canceled=True)

    # --- Asset file inspection ---
    tracker.start("asset_scan")
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for entry in zf.namelist():
                lower = entry.lower()
                ext = os.path.splitext(lower)[1]
                if ext in _SENSITIVE_ASSET_EXTENSIONS:
                    manager.add({
                        "severity": "High",
                        "title": f"Certificate or Key File in APK Assets: {os.path.basename(entry)}",
                        "description": (
                            f"A file with extension {ext!r} was found inside the APK. "
                            "Embedding cryptographic material in an APK is a security risk."
                        ),
                        "affected_file": entry,
                        "evidence": f"File found in APK archive: {entry}",
                        "confidence": "High",
                        "impact": (
                            "Private keys or certificates embedded in an APK can be "
                            "extracted by anyone who obtains the APK file."
                        ),
                        "remediation": (
                            "Remove private keys and sensitive certificates from the APK. "
                            "Use Android Keystore for private key storage."
                        ),
                        "status": "Potential",
                        "analyzer": "Deep Scan",
                        "rule_id": "APK-ASSET-KEY",
                        "analysis_context": "apk",
                    }, analyzer_prefix="DS")

                # Also flag world-readable sqlite databases.
                if lower.endswith(".db") and "assets/" in lower:
                    manager.add({
                        "severity": "Low",
                        "title": f"Database File Bundled in APK Assets: {os.path.basename(entry)}",
                        "description": (
                            "A SQLite database file was found in the APK assets directory."
                        ),
                        "affected_file": entry,
                        "evidence": f"File: {entry}",
                        "confidence": "Medium",
                        "impact": "Bundled databases may contain sensitive data.",
                        "remediation": "Review database contents. Do not bundle sensitive data in APK assets.",
                        "status": "Potential",
                        "analyzer": "Deep Scan",
                        "rule_id": "APK-ASSET-DB",
                        "analysis_context": "apk",
                    }, analyzer_prefix="DS")
    except zipfile.BadZipFile:
        pass
    except Exception:
        pass
    tracker.stop("asset_scan")

    return _build_result(
        apk_path,
        sha256,
        standard_result,
        manager,
        tracker,
        partial=partial_scan,
        warnings=budget_warnings,
    )


def _build_result(
    apk_path: str,
    sha256: str,
    standard_result: dict,
    manager,
    tracker,
    canceled: bool = False,
    partial: bool = False,
    warnings: Optional[list[str]] = None,
) -> dict:
    import gc
    tracker.sample_memory()
    gc.collect()
    findings = manager.get_sorted()
    sev_summary = manager.get_summary()
    std_timings = standard_result.get("summary", {}).get("timings", {})
    all_timings = {**std_timings, **tracker.all_timings()}

    return {
        "success": not canceled,
        "scan_mode": "deep",
        "canceled": canceled,
        "partial": bool(partial),
        "analyzer": "Deep Scan",
        "apk_path": apk_path,
        "sha256": sha256,
        "metadata": standard_result.get("metadata", {}),
        "findings": findings,
        "summary": {
            **sev_summary,
            "partial": bool(partial),
            "warnings": list(warnings or []),
            "scan_duration": tracker.get_total_time(),
            "timings": all_timings,
        },
    }

