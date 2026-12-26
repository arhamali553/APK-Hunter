"""
Standard Scan engine.

Extends Quick Scan with selected DEX inspection:
  - Hardcoded secrets indicators (API keys, passwords, tokens)
  - Insecure WebView configuration indicators
  - Weak cryptographic algorithm indicators
  - Insecure random number generation indicators
  - Potential insecure storage indicators
  - Network communication indicators

DEX analysis uses AnalyzeAPK() and is slower than Quick Scan.
Findings are marked Potential unless strong evidence exists.
"""

from __future__ import annotations

import re
from typing import Optional

from app.engine.quick_scan import run_quick_scan

ANDROID_NS = "http://schemas.android.com/apk/res/android"


# --- Patterns for string scanning ---
# Each entry: (pattern_re, title, severity, confidence, impact, remediation)
_SECRET_PATTERNS = [
    (
        re.compile(r'(?i)(api[_-]?key|apikey)\s*[=:]\s*["\']([A-Za-z0-9_\-]{16,})["\']'),
        "Potential Hardcoded API Key",
        "High",
        "Medium",
        "Hardcoded API keys may be extracted from the APK and misused to authenticate against external services.",
        "Store API keys in secure server-side configuration, not in client-side code.",
    ),
    (
        re.compile(r'(?i)(password|passwd|secret|private[_-]?key)\s*[=:]\s*["\']([^"\']{6,})["\']'),
        "Potential Hardcoded Credential",
        "High",
        "Low",
        "Hardcoded credentials embedded in client code may allow unauthorized access if the APK is decompiled.",
        "Remove hardcoded credentials. Use secure storage and retrieve secrets at runtime.",
    ),
    (
        re.compile(r'(?i)(access[_-]?token|auth[_-]?token|bearer[_-]?token)\s*[=:]\s*["\']([A-Za-z0-9_\-\.]{20,})["\']'),
        "Potential Hardcoded Authentication Token",
        "High",
        "Medium",
        "Hardcoded authentication tokens may allow an attacker to impersonate the application.",
        "Do not embed tokens in APK code. Obtain tokens at runtime through a secure authentication flow.",
    ),
    (
        re.compile(r'-----BEGIN (RSA |EC )?PRIVATE KEY-----'),
        "Potential Embedded Private Key",
        "Critical",
        "High",
        "An embedded private key could allow an attacker to impersonate the server or decrypt communications.",
        "Remove all private keys from client-side code immediately. Rotate any exposed keys.",
    ),
    (
        re.compile(r'(?i)(mongodb|mysql|postgresql|jdbc)\+?://[^\s"\'<>]{8,}'),
        "Potential Database Connection String",
        "High",
        "Medium",
        "Database credentials embedded in the APK can be extracted and used for unauthorized database access.",
        "Never embed database connection strings in client applications.",
    ),
]

_WEBVIEW_PATTERNS = [
    "setJavaScriptEnabled",
    "addJavascriptInterface",
    "setAllowFileAccess",
    "setAllowContentAccess",
    "setAllowFileAccessFromFileURLs",
    "setAllowUniversalAccessFromFileURLs",
]

_WEAK_CRYPTO = [
    ("DES", "Weak Cipher: DES", "High",
     "DES uses a 56-bit key and is considered cryptographically broken.",
     "Replace DES with AES-256-GCM or AES-256-CBC with HMAC."),
    ("RC4", "Weak Cipher: RC4", "High",
     "RC4 is a stream cipher with known weaknesses and should not be used.",
     "Replace RC4 with AES-256-GCM."),
    ("MD5", "Weak Hash: MD5", "Medium",
     "MD5 is collision-prone and should not be used for security-sensitive operations.",
     "Replace MD5 with SHA-256 or SHA-3 for integrity checks. Use bcrypt/scrypt/Argon2 for passwords."),
    ("SHA1", "Weak Hash: SHA-1", "Medium",
     "SHA-1 is deprecated and vulnerable to collision attacks.",
     "Replace SHA-1 with SHA-256 or stronger."),
    ("ECB", "Insecure Cipher Mode: ECB", "Medium",
     "ECB mode does not provide semantic security; identical plaintext blocks produce identical ciphertext.",
     "Use GCM or CBC mode with a random IV."),
]

_INSECURE_RANDOM = ["java/util/Random", "new Random("]

_INSECURE_STORAGE = [
    "getSharedPreferences",
    "openFileOutput",
    "SQLiteDatabase",
    "ExternalStorageDirectory",
    "getExternalFilesDir",
]


def _run_standard_scan_with_handles(
    apk_path: str,
    apk_metadata: dict,
    sha256: str,
    cancel_check: Optional[callable] = None,
    resource_manager=None,
) -> tuple[dict, Any, Any, Any]:
    """Execute Standard Scan and return `(result, apk_obj, dex_files, analysis)` for Deep Scan reuse."""
    from app.engine.finding_manager import FindingManager, build_severity_counts
    from app.core.performance import PerformanceTracker
    from app.core.security_assistant import redact_secrets

    tracker = PerformanceTracker()
    manager = FindingManager()

    def cancelled() -> bool:
        return cancel_check is not None and cancel_check()

    def _budget_exceeded() -> Optional[str]:
        if resource_manager is None:
            return None
        ok_res, msg = resource_manager.check_budget()
        return None if ok_res else (msg or "Resource budget exceeded.")

    # --- Run Quick Scan checks first ---
    tracker.start("quick_scan_phase")
    quick_result = run_quick_scan(apk_path, apk_metadata, sha256, cancel_check)
    tracker.stop("quick_scan_phase")

    if quick_result.get("canceled"):
        return quick_result, None, None, None

    # Import Quick Scan findings.
    for finding in quick_result.get("findings", []):
        manager.add(finding, analyzer_prefix="QS")

    if cancelled():
        return _build_result(apk_path, sha256, quick_result, manager, tracker, canceled=True), None, None, None

    b_err = _budget_exceeded()
    if b_err:
        res = _build_result(apk_path, sha256, quick_result, manager, tracker, partial=True, warnings=[b_err])
        return res, None, None, None

    # --- Load full DEX analysis ---
    tracker.start("dex_load")
    try:
        from androguard.misc import AnalyzeAPK
        apk2, dex_files, analysis = AnalyzeAPK(apk_path)
    except Exception as exc:
        tracker.stop("dex_load", error=True)
        # DEX analysis failed — return Quick Scan results with a note.
        manager.add({
            "severity": "Informational",
            "title": "DEX Analysis Unavailable",
            "description": f"DEX file parsing encountered an error: {exc}. "
                           "Only manifest-level findings are available.",
            "affected_file": "classes.dex",
            "evidence": str(exc),
            "confidence": "High",
            "impact": "Some vulnerability indicators may not have been checked.",
            "remediation": "Verify the APK is not corrupt and try Deep Scan.",
            "status": "Potential",
            "analyzer": "Standard Scan",
            "rule_id": "APK-DEX-ERR",
            "analysis_context": "apk",
        }, analyzer_prefix="SS")
        return _build_result(apk_path, sha256, quick_result, manager, tracker, partial=True, warnings=[str(exc)]), None, None, None
    tracker.stop("dex_load")

    if cancelled():
        return _build_result(apk_path, sha256, quick_result, manager, tracker, canceled=True), None, None, None

    # --- Stream strings in DEX files (O(1) RAM; no giant string list copy) ---
    tracker.start("string_scan")
    matched_secret_titles: set[str] = set()
    random_matched: Optional[str] = None
    partial_scan = False
    budget_warnings: list[str] = []
    try:
        str_idx = 0
        for dex in dex_files:
            if partial_scan:
                break
            try:
                for string in dex.get_strings():
                    str_idx += 1
                    if (str_idx & 0x3FFF) == 0:
                        if cancelled():
                            tracker.stop("string_scan")
                            return _build_result(apk_path, sha256, quick_result, manager, tracker, canceled=True), None, None, None
                        b_msg = _budget_exceeded()
                        if b_msg:
                            partial_scan = True
                            budget_warnings.append(b_msg)
                            break
                    s = str(string)
                    if random_matched is None:
                        for rp in _INSECURE_RANDOM:
                            if rp in s:
                                random_matched = rp
                                break
                    if 8 <= len(s) <= 512 and len(matched_secret_titles) < len(_SECRET_PATTERNS):
                        for pattern, title, severity, confidence, impact, remediation in _SECRET_PATTERNS:
                            if title in matched_secret_titles:
                                continue
                            if pattern.search(s):
                                matched_secret_titles.add(title)
                                manager.add({
                                    "severity": severity,
                                    "title": title,
                                    "description": title + ". This indicator requires manual verification.",
                                    "affected_file": "classes.dex",
                                    "evidence": redact_secrets(s[:200]),
                                    "confidence": confidence,
                                    "impact": impact,
                                    "remediation": remediation,
                                    "status": "Potential",
                                    "analyzer": "Standard Scan",
                                    "rule_id": "APK-SECRET",
                                    "analysis_context": "apk",
                                }, analyzer_prefix="SS")
            except Exception:
                pass
    except Exception:
        pass

    tracker.stop("string_scan")

    if cancelled():
        return _build_result(apk_path, sha256, quick_result, manager, tracker, canceled=True)

    # --- Stream method signatures (O(1) RAM) ---
    tracker.start("api_scan")
    webview_found: set[str] = set()
    crypto_found: set[str] = set()
    storage_found: set[str] = set()

    try:
        for m_idx, method in enumerate(analysis.get_methods()):
            if partial_scan:
                break
            if (m_idx & 0x1FFF) == 0:
                if cancelled():
                    tracker.stop("api_scan")
                    return _build_result(apk_path, sha256, quick_result, manager, tracker, canceled=True), None, None, None
                b_msg = _budget_exceeded()
                if b_msg:
                    partial_scan = True
                    budget_warnings.append(b_msg)
                    break
            m = method.get_method()
            sig = f"{m.get_class_name()} {m.get_name()}"

            if len(webview_found) < len(_WEBVIEW_PATTERNS):
                for pattern in _WEBVIEW_PATTERNS:
                    if pattern not in webview_found and pattern in sig:
                        webview_found.add(pattern)
                        manager.add({
                            "severity": "Medium",
                            "title": f"Insecure WebView Configuration Indicator: {pattern}",
                            "description": (
                                f"The method {pattern!r} was found in the application. "
                                "If misconfigured, WebView can expose the application to "
                                "JavaScript injection, file access, and content spoofing."
                            ),
                            "affected_file": "classes.dex",
                            "evidence": f"Method call: {pattern}",
                            "confidence": "Medium",
                            "impact": "Depends on the actual configuration; may allow XSS or file access.",
                            "remediation": (
                                "Review all WebView configuration calls. Disable JavaScript "
                                "if not required. Restrict file access. Validate all loaded URLs."
                            ),
                            "status": "Potential",
                            "analyzer": "Standard Scan",
                            "rule_id": f"APK-WEBVIEW-{pattern.upper()}",
                            "analysis_context": "apk",
                        }, analyzer_prefix="SS")

            if len(crypto_found) < len(_WEAK_CRYPTO):
                for crypto_name, title, severity, impact, remediation in _WEAK_CRYPTO:
                    if crypto_name not in crypto_found and crypto_name in sig:
                        crypto_found.add(crypto_name)
                        manager.add({
                            "severity": severity,
                            "title": title,
                            "description": f"Usage of {crypto_name} was detected in DEX method signatures.",
                            "affected_file": "classes.dex",
                            "evidence": f"Method signature contains: {crypto_name}",
                            "confidence": "Medium",
                            "impact": impact,
                            "remediation": remediation,
                            "status": "Potential",
                            "analyzer": "Standard Scan",
                            "rule_id": f"APK-CRYPTO-{crypto_name.upper()}",
                            "analysis_context": "apk",
                        }, analyzer_prefix="SS")

            if random_matched is None:
                for rp in _INSECURE_RANDOM:
                    if rp in sig:
                        random_matched = rp
                        break

            if len(storage_found) < len(_INSECURE_STORAGE):
                for sp in _INSECURE_STORAGE:
                    if sp not in storage_found and sp in sig:
                        storage_found.add(sp)
                        manager.add({
                            "severity": "Low",
                            "title": f"Potential Insecure Storage Indicator: {sp}",
                            "description": (
                                f"Usage of {sp!r} was detected. "
                                "Data stored using this API may be accessible to other apps "
                                "or via physical access, depending on configuration."
                            ),
                            "affected_file": "classes.dex",
                            "evidence": f"Method: {sp}",
                            "confidence": "Low",
                            "impact": "Sensitive data stored insecurely may be exfiltrated.",
                            "remediation": (
                                "Use Android Keystore for cryptographic material. "
                                "Use EncryptedSharedPreferences for sensitive key-value data. "
                                "Avoid storing sensitive data on external storage."
                            ),
                            "status": "Potential",
                            "analyzer": "Standard Scan",
                            "rule_id": f"APK-STORAGE-{sp.upper()}",
                            "analysis_context": "apk",
                        }, analyzer_prefix="SS")
    except Exception:
        pass

    if random_matched is not None:
        manager.add({
            "severity": "Low",
            "title": "Insecure Random Number Generator Usage Indicator",
            "description": (
                "Usage of java.util.Random was detected. "
                "This class is not cryptographically secure."
            ),
            "affected_file": "classes.dex",
            "evidence": f"Pattern: {random_matched}",
            "confidence": "Low",
            "impact": "Predictable random values may weaken security controls.",
            "remediation": "Use java.security.SecureRandom for security-sensitive operations.",
            "status": "Potential",
            "analyzer": "Standard Scan",
            "rule_id": "APK-RANDOM",
            "analysis_context": "apk",
        }, analyzer_prefix="SS")

    tracker.stop("api_scan")

    return (
        _build_result(
            apk_path,
            sha256,
            quick_result,
            manager,
            tracker,
            partial=partial_scan,
            warnings=budget_warnings,
        ),
        apk2,
        dex_files,
        analysis,
    )


def run_standard_scan(
    apk_path: str,
    apk_metadata: dict,
    sha256: str,
    cancel_check: Optional[callable] = None,
    resource_manager=None,
) -> dict:
    """
    Execute a Standard Scan.
    """
    result, _apk2, _dex_files, _analysis = _run_standard_scan_with_handles(
        apk_path,
        apk_metadata,
        sha256,
        cancel_check=cancel_check,
        resource_manager=resource_manager,
    )
    return result


def _build_result(
    apk_path: str,
    sha256: str,
    quick_result: dict,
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
    quick_timings = quick_result.get("summary", {}).get("timings", {})
    all_timings = {**quick_timings, **tracker.all_timings()}

    return {
        "success": not canceled,
        "scan_mode": "standard",
        "canceled": canceled,
        "partial": bool(partial),
        "analyzer": "Standard Scan",
        "apk_path": apk_path,
        "sha256": sha256,
        "metadata": quick_result.get("metadata", {}),
        "findings": findings,
        "summary": {
            **sev_summary,
            "partial": bool(partial),
            "warnings": list(warnings or []),
            "scan_duration": tracker.get_total_time(),
            "timings": all_timings,
        },
    }

