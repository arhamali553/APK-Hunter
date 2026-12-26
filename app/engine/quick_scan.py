"""
Lightweight Quick Scan engine.

Purpose: Fast initial security assessment using manifest and permissions only.
No DEX files are parsed. Expected time: 1–5 seconds for typical APKs.

The 143 MB castle-clashers.apk base split is unusually large; times will vary.
"""

from __future__ import annotations

import os
from typing import Optional

ANDROID_NS = "http://schemas.android.com/apk/res/android"

# Permissions that warrant a note (not automatically a vulnerability).
_SENSITIVE_PERMISSIONS = {
    "android.permission.READ_SMS",
    "android.permission.RECEIVE_SMS",
    "android.permission.SEND_SMS",
    "android.permission.READ_CONTACTS",
    "android.permission.WRITE_CONTACTS",
    "android.permission.READ_CALL_LOG",
    "android.permission.WRITE_CALL_LOG",
    "android.permission.PROCESS_OUTGOING_CALLS",
    "android.permission.RECORD_AUDIO",
    "android.permission.CAMERA",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.ACCESS_BACKGROUND_LOCATION",
    "android.permission.READ_PHONE_STATE",
    "android.permission.READ_PHONE_NUMBERS",
    "android.permission.CALL_PHONE",
    "android.permission.USE_BIOMETRIC",
    "android.permission.USE_FINGERPRINT",
    "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.SYSTEM_ALERT_WINDOW",
    "android.permission.MANAGE_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.GET_ACCOUNTS",
    "android.permission.BODY_SENSORS",
    "android.permission.ACTIVITY_RECOGNITION",
}

# Permissions that are higher risk — worth flagging at Medium.
_HIGH_RISK_PERMISSIONS = {
    "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.SYSTEM_ALERT_WINDOW",
    "android.permission.MANAGE_EXTERNAL_STORAGE",
    "android.permission.READ_SMS",
    "android.permission.RECEIVE_SMS",
    "android.permission.SEND_SMS",
    "android.permission.RECORD_AUDIO",
    "android.permission.ACCESS_BACKGROUND_LOCATION",
    "android.permission.USE_BIOMETRIC",
    "android.permission.USE_FINGERPRINT",
    "android.permission.GET_ACCOUNTS",
}


def run_quick_scan(
    apk_path: str,
    apk_metadata: dict,
    sha256: str,
    cancel_check: Optional[callable] = None,
) -> dict:
    """
    Execute a Quick Scan given pre-loaded APK metadata.

    Args:
        apk_path:     Path to the APK file.
        apk_metadata: Result dict from apk_loader.load_apk_metadata().
        sha256:       Pre-calculated SHA-256 hex digest.
        cancel_check: Optional callable() -> bool. Return True to request
                      cancellation. The scan will stop at the next safe point.

    Returns:
        Scan result dict compatible with the existing GUI and export formats.
    """
    from app.engine.finding_manager import FindingManager, build_severity_counts
    from app.core.performance import PerformanceTracker

    tracker = PerformanceTracker()
    manager = FindingManager()
    apk = apk_metadata["apk_object"]

    def cancelled() -> bool:
        return cancel_check is not None and cancel_check()

    # --- Manifest XML ---
    tracker.start("manifest_parse")
    manifest = apk.get_android_manifest_xml()
    if manifest is None:
        tracker.stop("manifest_parse", error=True)
        raise ValueError("Cannot read AndroidManifest.xml from this APK.")

    application = manifest.find("application")
    if application is None:
        tracker.stop("manifest_parse", error=True)
        raise ValueError(
            "AndroidManifest.xml does not contain an <application> element. "
            "This APK may be a resource-only split."
        )
    tracker.stop("manifest_parse")

    if cancelled():
        return _cancelled_result(apk_path, sha256, tracker)

    # --- Application security attributes ---
    tracker.start("app_security_checks")

    debuggable = application.get(f"{{{ANDROID_NS}}}debuggable")
    if debuggable == "true":
        manager.add({
            "severity": "Medium",
            "title": "Debuggable Build Flag Enabled",
            "description": (
                "The application declares android:debuggable=\"true\" in its manifest. "
                "Debug builds expose additional attack surface and should not be "
                "distributed in production."
            ),
            "affected_file": "AndroidManifest.xml",
            "evidence": "android:debuggable=\"true\" in <application>",
            "confidence": "High",
            "impact": (
                "Attackers with physical or USB access may attach a debugger, "
                "inspect memory, and extract sensitive data."
            ),
            "remediation": (
                "Remove android:debuggable or set it to false. "
                "In Gradle: debuggable true should only appear in debug build variants."
            ),
            "status": "Potential",
            "analyzer": "Quick Scan",
            "rule_id": "MAN-DEBUG",
            "analysis_context": "apk",
        }, analyzer_prefix="QS")

    cleartext = application.get(f"{{{ANDROID_NS}}}usesCleartextTraffic")
    if cleartext == "true":
        manager.add({
            "severity": "Medium",
            "title": "Cleartext Network Traffic Permitted",
            "description": (
                "android:usesCleartextTraffic=\"true\" permits the application to "
                "send and receive data over unencrypted HTTP connections."
            ),
            "affected_file": "AndroidManifest.xml",
            "evidence": "android:usesCleartextTraffic=\"true\" in <application>",
            "confidence": "High",
            "impact": (
                "Network traffic may be intercepted on untrusted networks "
                "via man-in-the-middle attacks."
            ),
            "remediation": (
                "Set android:usesCleartextTraffic=\"false\" and migrate all "
                "network communication to HTTPS. Configure a Network Security "
                "Configuration file if legacy cleartext is unavoidable."
            ),
            "status": "Potential",
            "analyzer": "Quick Scan",
            "rule_id": "MAN-CLEARTEXT",
            "analysis_context": "apk",
        }, analyzer_prefix="QS")

    allow_backup = application.get(f"{{{ANDROID_NS}}}allowBackup")
    if allow_backup == "true":
        manager.add({
            "severity": "Low",
            "title": "Application Backup Enabled",
            "description": (
                "android:allowBackup=\"true\" allows the application data to be "
                "included in Android backup operations."
            ),
            "affected_file": "AndroidManifest.xml",
            "evidence": "android:allowBackup=\"true\" in <application>",
            "confidence": "Medium",
            "impact": (
                "Application data may be extracted via adb backup (on older Android "
                "versions) or cloud backup, depending on the backup configuration."
            ),
            "remediation": (
                "Set android:allowBackup=\"false\" unless backup is required. "
                "If backup is required, use android:fullBackupContent or "
                "android:dataExtractionRules to restrict what is backed up."
            ),
            "status": "Potential",
            "analyzer": "Quick Scan",
            "rule_id": "MAN-BACKUP",
            "analysis_context": "apk",
        }, analyzer_prefix="QS")

    network_security_config = application.get(
        f"{{{ANDROID_NS}}}networkSecurityConfig"
    )
    if network_security_config:
        manager.add({
            "severity": "Informational",
            "title": "Custom Network Security Configuration Declared",
            "description": (
                "The application declares a custom networkSecurityConfig. "
                "Review the configuration to verify it does not weaken "
                "default security protections."
            ),
            "affected_file": "AndroidManifest.xml",
            "evidence": f"android:networkSecurityConfig=\"{network_security_config}\"",
            "confidence": "High",
            "impact": "Depends on the contents of the referenced configuration file.",
            "remediation": "Review the network security configuration for custom trust anchors or cleartext exceptions.",
            "status": "Potential",
            "analyzer": "Quick Scan",
            "rule_id": "MAN-NETSEC",
            "analysis_context": "apk",
        }, analyzer_prefix="QS")

    tracker.stop("app_security_checks")

    if cancelled():
        return _cancelled_result(apk_path, sha256, tracker)

    # --- Permissions ---
    tracker.start("permission_analysis")
    permissions = apk_metadata["permissions"]

    for perm in permissions:
        if perm in _HIGH_RISK_PERMISSIONS:
            manager.add({
                "severity": "Medium",
                "title": "High-Risk Permission Requested",
                "description": (
                    f"The application requests permission {perm!r}, which provides "
                    "access to sensitive system functionality or user data."
                ),
                "affected_file": "AndroidManifest.xml",
                "evidence": f"<uses-permission android:name=\"{perm}\" />",
                "confidence": "High",
                "impact": (
                    "If abused, this permission could allow access to sensitive device "
                    "capabilities. Verify this permission is strictly necessary."
                ),
                "remediation": (
                    "Confirm that this permission is required for core functionality. "
                    "Request it at the latest possible moment and handle denial gracefully."
                ),
                "status": "Potential",
                "analyzer": "Quick Scan",
                "rule_id": "MAN-PERM-HIGH",
                "analysis_context": "apk",
            }, analyzer_prefix="QS")
        elif perm in _SENSITIVE_PERMISSIONS:
            manager.add({
                "severity": "Low",
                "title": "Sensitive Permission Requested",
                "description": (
                    f"The application requests permission {perm!r}."
                ),
                "affected_file": "AndroidManifest.xml",
                "evidence": f"<uses-permission android:name=\"{perm}\" />",
                "confidence": "High",
                "impact": "Provides access to sensitive device features or user information.",
                "remediation": (
                    "Verify that the permission is necessary. "
                    "Request it only when needed and handle denial gracefully."
                ),
                "status": "Potential",
                "analyzer": "Quick Scan",
                "rule_id": "MAN-PERM",
                "analysis_context": "apk",
            }, analyzer_prefix="QS")

    tracker.stop("permission_analysis")

    if cancelled():
        return _cancelled_result(apk_path, sha256, tracker)

    # --- Exported components ---
    tracker.start("component_analysis")
    components_meta = {
        "activities": [],
        "services": [],
        "receivers": [],
        "providers": [],
    }
    component_types = [
        ("activity", "activities"),
        ("service", "services"),
        ("receiver", "receivers"),
        ("provider", "providers"),
    ]

    for tag, key in component_types:
        for elem in application.findall(tag):
            name = elem.get(f"{{{ANDROID_NS}}}name")
            exported = elem.get(f"{{{ANDROID_NS}}}exported")
            permission = elem.get(f"{{{ANDROID_NS}}}permission")
            intent_filters = elem.findall("intent-filter")
            has_intent_filter = len(intent_filters) > 0

            # On Android 12+, components with intent-filters are implicitly exported.
            effectively_exported = (
                exported == "true"
                or (exported is None and has_intent_filter)
            )

            components_meta[key].append({
                "name": name,
                "exported": exported,
                "permission": permission,
                "intent_filters": len(intent_filters),
            })

            if effectively_exported and not permission:
                evidence_parts = [f"{tag}: {name}"]
                if exported == "true":
                    evidence_parts.append("android:exported=\"true\"")
                elif exported is None and has_intent_filter:
                    evidence_parts.append(
                        "android:exported not set, but intent-filter present "
                        "(implicitly exported on Android < 12)"
                    )

                manager.add({
                    "severity": "Medium",
                    "title": f"Exported {tag.capitalize()} Without Permission Protection",
                    "description": (
                        f"The {tag} {name!r} is accessible to other applications "
                        "without requiring any permission."
                    ),
                    "affected_file": "AndroidManifest.xml",
                    "evidence": " | ".join(evidence_parts),
                    "confidence": "Medium",
                    "impact": (
                        f"Other applications may be able to start or interact with "
                        f"this {tag}. The actual risk depends on its implementation."
                    ),
                    "remediation": (
                        f"If external access is not required, set android:exported=\"false\". "
                        f"If external access is intended, add android:permission to restrict "
                        f"which callers may access this {tag}."
                    ),
                    "status": "Potential",
                    "analyzer": "Quick Scan",
                    "rule_id": f"MAN-EXPORTED-{tag.upper()}",
                    "analysis_context": "apk",
                }, analyzer_prefix="QS")

    tracker.stop("component_analysis")

    # --- Compose result ---
    findings = manager.get_sorted()
    sev_summary = manager.get_summary()

    return {
        "success": True,
        "scan_mode": "quick",
        "canceled": False,
        "analyzer": "Quick Scan",
        "apk_path": apk_path,
        "sha256": sha256,
        "metadata": {
            "package_name": apk_metadata["package_name"],
            "app_name": apk_metadata["app_name"],
            "version_name": apk_metadata["version_name"],
            "version_code": apk_metadata["version_code"],
            "min_sdk": apk_metadata["min_sdk"],
            "target_sdk": apk_metadata["target_sdk"],
            "max_sdk": apk_metadata["max_sdk"],
            "file_size": apk_metadata["file_size"],
            "file_name": apk_metadata["file_name"],
            "permissions": permissions,
            "permissions_count": len(permissions),
            "activities": components_meta["activities"],
            "services": components_meta["services"],
            "receivers": components_meta["receivers"],
            "providers": components_meta["providers"],
        },
        "findings": findings,
        "summary": {
            **sev_summary,
            "scan_duration": tracker.get_total_time(),
            "timings": tracker.all_timings(),
        },
    }


def _cancelled_result(apk_path: str, sha256: str, tracker) -> dict:
    return {
        "success": False,
        "scan_mode": "quick",
        "canceled": True,
        "analyzer": "Quick Scan",
        "apk_path": apk_path,
        "sha256": sha256,
        "metadata": {},
        "findings": [],
        "summary": {
            "total_findings": 0,
            "severity_counts": {},
            "scan_duration": tracker.get_total_time(),
            "timings": tracker.all_timings(),
        },
    }

