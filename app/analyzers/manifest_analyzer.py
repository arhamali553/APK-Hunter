"""
Updated manifest analyzer — uses lightweight APK class (no DEX parsing).

PERFORMANCE CHANGE:
  Previous:  AnalyzeAPK(apk_path)  — parses all DEX files, takes 60–300+ seconds
             for large APKs. DEX data was completely unused for manifest analysis.
  Current:   APK(apk_path)         — parses ZIP structure + manifest only, no DEX.
             Expected time: < 1 second for most APKs.

This function is kept for backward compatibility. The new scan engines
(quick_scan, standard_scan, deep_scan) use the apk_loader module directly.
"""

from __future__ import annotations

import os

from androguard.core.apk import APK

ANDROID_NS = "http://schemas.android.com/apk/res/android"


def analyze_manifest(apk_path: str) -> dict:
    """
    Perform a manifest-only security analysis of an APK.

    Uses androguard.core.apk.APK — does NOT call AnalyzeAPK().
    No DEX files are parsed.

    Returns a result dict compatible with the existing GUI and export code.

    Raises:
        FileNotFoundError, ValueError, OSError
    """
    from app.core.apk_loader import validate_apk_path, calculate_sha256

    validate_apk_path(apk_path)

    # Lightweight APK load — no DEX analysis.
    apk = APK(apk_path)

    if not apk.is_valid_APK():
        raise ValueError(
            "Androguard reports this file is not a valid Android APK. "
            "It may be a split APK component or a corrupt file."
        )

    manifest = apk.get_android_manifest_xml()
    if manifest is None:
        raise ValueError("Unable to read AndroidManifest.xml from this APK.")

    application = manifest.find("application")
    if application is None:
        raise ValueError(
            "AndroidManifest.xml does not contain an <application> element. "
            "This APK may be a resource-only split."
        )

    metadata = {
        "package_name": apk.get_package() or "",
        "app_name": application.get(f"{{{ANDROID_NS}}}label"),
        "version_name": apk.get_androidversion_name(),
        "version_code": apk.get_androidversion_code(),
        "min_sdk": apk.get_min_sdk_version(),
        "target_sdk": apk.get_target_sdk_version(),
        "max_sdk": apk.get_max_sdk_version(),
        "permissions": [],
        "activities": [],
        "services": [],
        "receivers": [],
        "providers": [],
    }

    findings = []
    _counter = [0]

    def add_finding(severity, title, affected_file, confidence, evidence, impact, remediation, rule_id="MAN-GEN"):
        from app.core.security_assistant import enrich_finding
        _counter[0] += 1
        findings.append(enrich_finding({
            "id": f"MAN-{str(_counter[0]).zfill(3)}",
            "rule_id": rule_id,
            "severity": severity,
            "title": title,
            "description": title,
            "affected_file": affected_file,
            "confidence": confidence,
            "evidence": evidence,
            "impact": impact,
            "remediation": remediation,
            "status": "Potential",
            "analyzer": "Manifest Analyzer",
            "analysis_context": "apk",
        }))

    # --- Application security attributes ---

    debuggable = application.get(f"{{{ANDROID_NS}}}debuggable")
    if debuggable == "true":
        add_finding(
            "Medium",
            "Debuggable Build Flag Enabled",
            "AndroidManifest.xml",
            "High",
            "android:debuggable=\"true\" in <application>",
            "Debug-enabled applications expose debugging capabilities and sensitive information.",
            "Remove android:debuggable or set it to false in production builds.",
            rule_id="MAN-DEBUG",
        )

    cleartext = application.get(f"{{{ANDROID_NS}}}usesCleartextTraffic")
    if cleartext == "true":
        add_finding(
            "Medium",
            "Cleartext Network Traffic Permitted",
            "AndroidManifest.xml",
            "High",
            "android:usesCleartextTraffic=\"true\" in <application>",
            "Network traffic may use unencrypted HTTP connections.",
            "Set android:usesCleartextTraffic=\"false\" and migrate to HTTPS.",
            rule_id="MAN-CLEARTEXT",
        )

    allow_backup = application.get(f"{{{ANDROID_NS}}}allowBackup")
    if allow_backup == "true":
        add_finding(
            "Low",
            "Application Backup Enabled",
            "AndroidManifest.xml",
            "Medium",
            "android:allowBackup=\"true\" in <application>",
            "Application data may be included in backup operations.",
            "Set android:allowBackup=\"false\" or configure explicit backup rules.",
            rule_id="MAN-BACKUP",
        )

    # --- Permissions ---

    _sensitive = {
        "android.permission.READ_SMS",
        "android.permission.RECEIVE_SMS",
        "android.permission.SEND_SMS",
        "android.permission.READ_CONTACTS",
        "android.permission.WRITE_CONTACTS",
        "android.permission.READ_CALL_LOG",
        "android.permission.WRITE_CALL_LOG",
        "android.permission.RECORD_AUDIO",
        "android.permission.CAMERA",
        "android.permission.ACCESS_FINE_LOCATION",
        "android.permission.ACCESS_COARSE_LOCATION",
        "android.permission.READ_PHONE_STATE",
        "android.permission.REQUEST_INSTALL_PACKAGES",
        "android.permission.SYSTEM_ALERT_WINDOW",
        "android.permission.MANAGE_EXTERNAL_STORAGE",
    }

    permissions = sorted(set(apk.get_permissions() or []))
    metadata["permissions"] = permissions

    for perm in permissions:
        if perm in _sensitive:
            add_finding(
                "Low",
                "Sensitive Permission Requested",
                "AndroidManifest.xml",
                "High",
                f"<uses-permission android:name=\"{perm}\" />",
                "This permission provides access to sensitive device features or user data.",
                "Verify the permission is necessary. Request it at runtime and handle denial gracefully.",
                rule_id="MAN-PERM",
            )

    # --- Exported components ---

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

            metadata[key].append({
                "name": name,
                "exported": exported,
                "permission": permission,
                "intent_filters": len(intent_filters),
            })

            if exported == "true" and not permission:
                add_finding(
                    "Medium",
                    "Exported Component Without Permission Protection",
                    "AndroidManifest.xml",
                    "Medium",
                    f"{tag}: {name} is exported without an explicit permission.",
                    "Other applications may interact with this component depending on its implementation.",
                    "Set android:exported=\"false\" if external access is not required, "
                    "or add android:permission to restrict callers.",
                    rule_id="MAN-EXPORTED",
                )

    # --- Summary ---

    severity_counts = {
        "Critical": 0, "High": 0, "Medium": 0,
        "Low": 0, "Informational": 0,
    }
    for finding in findings:
        severity_counts[finding["severity"]] += 1

    return {
        "success": True,
        "scan_mode": "quick",
        "cache_hit": False,
        "analyzer": "Manifest Analyzer",
        "apk_path": apk_path,
        "metadata": metadata,
        "findings": findings,
        "summary": {
            "total_findings": len(findings),
            "severity_counts": severity_counts,
            "permissions_count": len(permissions),
            "activities_count": len(metadata["activities"]),
            "services_count": len(metadata["services"]),
            "receivers_count": len(metadata["receivers"]),
            "providers_count": len(metadata["providers"]),
        },
    }
