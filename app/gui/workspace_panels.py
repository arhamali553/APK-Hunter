"""Phase 3 workspace panels: Collapsible Scan Logs, Manifest Viewer, Permission Analysis."""

from __future__ import annotations

import datetime
import re
import xml.etree.ElementTree as ET
from typing import Any

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QColor, QFont
from PySide6.QtWidgets import (
    QButtonGroup, QFrame, QHBoxLayout, QHeaderView, QLabel, QPlainTextEdit,
    QPushButton, QSplitter, QTreeWidget, QTreeWidgetItem, QVBoxLayout, QWidget,
)

from app.gui.motion import PANEL, Tween
from app.core import theme
from app.gui.components import (
    BentoPanel, Button, EmptyState, NoticeLabel,
    CyberTreeWidget
)
from app.gui.icons import make_icon
from app.gui.syntax import CodeSyntaxHighlighter


ANDROID_NS = "http://schemas.android.com/apk/res/android"


# ---------------------------------------------------------------------------
# Safe log formatting helper
# ---------------------------------------------------------------------------

_SECRET_HINT_RE = re.compile(
    r"(?i)(?:password|passwd|secret|api[_-]?key|token|bearer|private[_-]?key)\s*[=:]\s*\S+"
)

# JSON-style secret patterns: {"key": "value"} or {\"key\": \"value\"}
_JSON_SECRET_RE = re.compile(
    r'(?i)(?:\\?["\'])'
    r'(?:password|passwd|secret(?:[_-]?key)?|api[_-]?(?:key|secret)|'
    r'(?:access|auth|bearer|refresh|id|session|jwt)[_-]?token|token|'
    r'private[_-]?key|client[_-]?secret)'
    r'(?:\\?["\'])\s*:\s*(?:\\?["\'])[^"\'\r\n]{1,200}(?:\\?["\'])'
)


def sanitize_log_message(message: str) -> str:
    """Normalize log messages to single-line, redacted, size-bounded text."""
    text = " ".join(str(message or "").splitlines()).strip()
    if not text:
        return ""
    # Redact JSON-style secrets first (more specific pattern)
    text = _JSON_SECRET_RE.sub('[REDACTED]', text)
    # Then redact key=value / key: value style secrets
    text = _SECRET_HINT_RE.sub("[REDACTED]", text)
    if len(text) > 300:
        text = text[:297] + "..."
    return text


# ---------------------------------------------------------------------------
# 1. Collapsible Scan Logs Panel
# ---------------------------------------------------------------------------

class CollapsibleScanLogPanel(BentoPanel):
    """Collapsible monospace scan-log panel that preserves GUI responsiveness."""

    toggled = Signal(bool)

    _MAX_LOG_LINES = 1000

    def __init__(self, parent: QWidget | None = None, *, expanded: bool = False) -> None:
        super().__init__("Scan Logs", parent)
        self._expanded = False
        self._entry_count = 0

        self._count_label = QLabel("0 entries")
        self._count_label.setObjectName("Muted")
        self.add_header_widget(self._count_label)

        self._btn_clear_log = Button("Clear", "ghost")
        self._btn_clear_log.setToolTip("Clear scan log entries")
        self._btn_clear_log.clicked.connect(self.clear_logs)
        self.add_header_widget(self._btn_clear_log)

        self._btn_toggle = Button("Expand", "ghost", "chevron_right")
        self._btn_toggle.setToolTip("Expand or collapse scan logs")
        self._btn_toggle.clicked.connect(self.toggle)
        self.add_header_widget(self._btn_toggle)

        self._body_container = QWidget()
        bl = QVBoxLayout(self._body_container)
        bl.setContentsMargins(0, 0, 0, 0)
        bl.setSpacing(theme.SP_1)

        self._log_view = QPlainTextEdit()
        self._log_view.setReadOnly(True)
        self._log_view.setMaximumBlockCount(self._MAX_LOG_LINES)
        self._log_view.setMinimumHeight(130)
        self._log_view.setMaximumHeight(200)
        self._log_view.setPlaceholderText("Scan stages and operational events appear here.")
        bl.addWidget(self._log_view)

        self.body.addWidget(self._body_container)
        self._reveal = Tween(self, 0., self._clip_log, self._finish_log)
        self.set_expanded(expanded)

    def _clip_log(self, height):
        self._body_container.setMaximumHeight(round(height))

    def _finish_log(self):
        self._body_container.setVisible(self._expanded)
        self._body_container.setMaximumHeight(16777215)

    def is_expanded(self) -> bool:
        return self._expanded

    def toggle(self) -> None:
        self.set_expanded(not self._expanded)

    def set_expanded(self, expanded: bool) -> None:
        expanded = bool(expanded)
        changed = expanded != self._expanded
        self._expanded = expanded
        body = self._body_container
        self._reveal.value = float(0 if body.isHidden() else body.height())
        if expanded:
            self._clip_log(self._reveal.value)
            body.show()
        self._reveal.to(float(min(200, body.sizeHint().height())) if expanded else 0., PANEL)
        self._btn_toggle.setText("Collapse" if expanded else "Expand")
        icon = make_icon("chevron_left" if expanded else "chevron_right", theme.GRAY_5, theme.ACCENT)
        if changed:
            self._btn_toggle.flip_icon(icon)
        else:
            self._btn_toggle.setIcon(icon)
        self.toggled.emit(expanded)

    def append_log(self, message: str, level: str = "INFO") -> None:
        """Append a timestamped, sanitized operational log line."""
        clean = sanitize_log_message(message)
        if not clean:
            return
        ts = datetime.datetime.now().strftime("%H:%M:%S")
        tag = str(level or "INFO").upper()
        self._log_view.appendPlainText(f"[{ts}] [{tag}] {clean}")
        self._entry_count += 1
        noun = "entry" if self._entry_count == 1 else "entries"
        self._count_label.setText(f"{self._entry_count} {noun}")

    def clear_logs(self) -> None:
        self._log_view.clear()
        self._entry_count = 0
        self._count_label.setText("0 entries")

    def log_text(self) -> str:
        return self._log_view.toPlainText()

    @property
    def entry_count(self) -> int:
        return self._entry_count


# ---------------------------------------------------------------------------
# 2. Android Permission Classification Catalog
# ---------------------------------------------------------------------------

# Authoritative Android AOSP runtime ("dangerous") permission classifications
_DANGEROUS_PERMISSIONS: dict[str, tuple[str, str]] = {
    "android.permission.READ_CALENDAR": (
        "Calendar",
        "Allows reading user calendar events and schedules. Security-relevant for user privacy; review whether scheduling features require read access.",
    ),
    "android.permission.WRITE_CALENDAR": (
        "Calendar",
        "Allows creating or modifying calendar events. Verify necessity to limit unintended event tampering.",
    ),
    "android.permission.CAMERA": (
        "Camera",
        "Grants access to the device camera hardware at runtime. Security-relevant for privacy; ensure camera access aligns with documented app functionality.",
    ),
    "android.permission.READ_CONTACTS": (
        "Contacts",
        "Allows reading stored address-book contacts. Security-relevant because contact lists contain PII; confirm least-privilege usage.",
    ),
    "android.permission.WRITE_CONTACTS": (
        "Contacts",
        "Allows modifying stored contacts. Review whether contact editing is core to the application.",
    ),
    "android.permission.GET_ACCOUNTS": (
        "Contacts & Accounts",
        "Permits discovering registered accounts on the device. Can expose user identifiers/emails; verify necessity.",
    ),
    "android.permission.ACCESS_FINE_LOCATION": (
        "Location",
        "Grants precise GPS/Wi-Fi location access. High privacy relevance; verify purpose, consent, and whether coarse location suffices.",
    ),
    "android.permission.ACCESS_COARSE_LOCATION": (
        "Location",
        "Grants approximate network-based location access. Security-relevant for location privacy tracking review.",
    ),
    "android.permission.ACCESS_BACKGROUND_LOCATION": (
        "Location",
        "Permits location retrieval even while the app runs in the background. Strongly scrutinized in privacy reviews.",
    ),
    "android.permission.RECORD_AUDIO": (
        "Microphone",
        "Grants access to device audio recording hardware. Security-relevant for eavesdropping/privacy assessment.",
    ),
    "android.permission.READ_PHONE_STATE": (
        "Phone & Call Log",
        "Allows reading cellular network state, ongoing call status, and certain device/SIM identifiers depending on API level.",
    ),
    "android.permission.READ_PHONE_NUMBERS": (
        "Phone & Call Log",
        "Allows reading phone numbers associated with device SIM profiles.",
    ),
    "android.permission.CALL_PHONE": (
        "Phone & Call Log",
        "Permits initiating phone calls directly without displaying the dialer UI first.",
    ),
    "android.permission.ANSWER_PHONE_CALLS": (
        "Phone & Call Log",
        "Allows answering incoming phone calls programmatically.",
    ),
    "android.permission.READ_CALL_LOG": (
        "Phone & Call Log",
        "Allows reading call history entries. Sensitive communication metadata requiring strong justification.",
    ),
    "android.permission.WRITE_CALL_LOG": (
        "Phone & Call Log",
        "Allows modifying call history records.",
    ),
    "android.permission.ADD_VOICEMAIL": (
        "Phone & Call Log",
        "Allows adding voicemail messages into the system.",
    ),
    "android.permission.USE_SIP": (
        "Phone & Call Log",
        "Allows using SIP voice/telephony services.",
    ),
    "android.permission.PROCESS_OUTGOING_CALLS": (
        "Phone & Call Log",
        "Allows intercepting or rerouting dialed outgoing numbers (deprecated on modern Android).",
    ),
    "android.permission.READ_SMS": (
        "SMS & Messaging",
        "Grants read access to SMS messages, which frequently carry OTPs or sensitive authentication codes.",
    ),
    "android.permission.RECEIVE_SMS": (
        "SMS & Messaging",
        "Allows intercepting or inspecting incoming SMS messages in real time.",
    ),
    "android.permission.SEND_SMS": (
        "SMS & Messaging",
        "Allows sending SMS messages directly, carrying premium-SMS billing or abuse risk if misconfigured.",
    ),
    "android.permission.RECEIVE_WAP_PUSH": (
        "SMS & Messaging",
        "Allows monitoring incoming WAP push messages.",
    ),
    "android.permission.RECEIVE_MMS": (
        "SMS & Messaging",
        "Allows monitoring incoming MMS messages.",
    ),
    "android.permission.READ_EXTERNAL_STORAGE": (
        "Storage & Media",
        "Permits reading shared external storage files across apps on older/scoped storage configs.",
    ),
    "android.permission.WRITE_EXTERNAL_STORAGE": (
        "Storage & Media",
        "Permits writing files to shared external storage where other apps may read or alter unencrypted artifacts.",
    ),
    "android.permission.READ_MEDIA_IMAGES": (
        "Storage & Media",
        "Grants granular runtime read access to user photos/images on Android 13+.",
    ),
    "android.permission.READ_MEDIA_VIDEO": (
        "Storage & Media",
        "Grants granular runtime read access to user video files on Android 13+.",
    ),
    "android.permission.READ_MEDIA_AUDIO": (
        "Storage & Media",
        "Grants granular runtime read access to user audio files on Android 13+.",
    ),
    "android.permission.BODY_SENSORS": (
        "Sensors & Activity",
        "Allows reading biometric/health sensor feeds such as heart rate.",
    ),
    "android.permission.ACTIVITY_RECOGNITION": (
        "Sensors & Activity",
        "Allows detecting physical user movement/activity state (walking, driving, etc.).",
    ),
    "android.permission.POST_NOTIFICATIONS": (
        "Notifications",
        "Runtime permission (Android 13+) required to display app notifications.",
    ),
    "android.permission.BLUETOOTH_SCAN": (
        "Bluetooth & Nearby",
        "Allows scanning nearby Bluetooth devices (can infer physical proximity/location).",
    ),
    "android.permission.BLUETOOTH_CONNECT": (
        "Bluetooth & Nearby",
        "Allows connecting to paired Bluetooth peripherals.",
    ),
    "android.permission.BLUETOOTH_ADVERTISE": (
        "Bluetooth & Nearby",
        "Allows advertising presence to nearby Bluetooth receivers.",
    ),
    "android.permission.NEARBY_WIFI_DEVICES": (
        "Bluetooth & Nearby",
        "Allows discovering and connecting to nearby Wi-Fi devices without requesting location on Android 13+.",
    ),
    "android.permission.UWB_RANGING": (
        "Bluetooth & Nearby",
        "Allows ultra-wideband spatial ranging with nearby compatible devices.",
    ),
}

_SPECIAL_PERMISSIONS: dict[str, tuple[str, str]] = {
    "android.permission.SYSTEM_ALERT_WINDOW": (
        "Overlay / Privileged",
        "Permits drawing overlays on top of other apps. Security-relevant because poorly guarded overlays can facilitate tapjacking.",
    ),
    "android.permission.REQUEST_INSTALL_PACKAGES": (
        "Overlay / Privileged",
        "Allows the app to prompt the user to install third-party APK packages; requires supply-chain & intent validation review.",
    ),
    "android.permission.MANAGE_EXTERNAL_STORAGE": (
        "Storage & Media",
        "Broad All-Files access across shared storage beyond scoped media APIs; strictly reviewed under store and privacy policies.",
    ),
    "android.permission.WRITE_SETTINGS": (
        "System Configuration",
        "Permits modifying global system settings; verify user consent and scope.",
    ),
    "android.permission.PACKAGE_USAGE_STATS": (
        "System Telemetry",
        "Grants access to app usage history and foreground statistics (special settings approval required).",
    ),
    "android.permission.QUERY_ALL_PACKAGES": (
        "App Inventory",
        "Allows enumerating all installed packages on the device, increasing fingerprinting surface.",
    ),
    "android.permission.BIND_ACCESSIBILITY_SERVICE": (
        "Accessibility",
        "Requests Android Accessibility control binding; highly privileged and sensitive to misuse if unprotected.",
    ),
    "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE": (
        "Notifications",
        "Allows reading notifications posted by other installed applications.",
    ),
    "android.permission.BIND_DEVICE_ADMIN": (
        "Device Administration",
        "Enables device management capabilities (wipe/lock/policy) upon explicit user activation.",
    ),
}

_NORMAL_PERMISSIONS: dict[str, tuple[str, str]] = {
    "android.permission.INTERNET": (
        "Network",
        "Standard install-time permission allowing network sockets; inspect network security config and TLS usage rather than treating as a flaw alone.",
    ),
    "android.permission.ACCESS_NETWORK_STATE": (
        "Network",
        "Allows checking general network connectivity status (Wi-Fi/cellular availability).",
    ),
    "android.permission.ACCESS_WIFI_STATE": (
        "Network",
        "Allows reading current Wi-Fi connection status.",
    ),
    "android.permission.CHANGE_NETWORK_STATE": (
        "Network",
        "Allows toggling standard network connectivity state.",
    ),
    "android.permission.CHANGE_WIFI_STATE": (
        "Network",
        "Allows changing local Wi-Fi connectivity state.",
    ),
    "android.permission.WAKE_LOCK": (
        "Background & Power",
        "Allows preventing the processor or screen from sleeping during active tasks.",
    ),
    "android.permission.VIBRATE": (
        "Device Feedback",
        "Standard permission to trigger haptic/vibration feedback.",
    ),
    "android.permission.RECEIVE_BOOT_COMPLETED": (
        "Background & Power",
        "Allows receiving ACTION_BOOT_COMPLETED after device startup; check background service exposure.",
    ),
    "android.permission.FOREGROUND_SERVICE": (
        "Background & Power",
        "Allows running persistent foreground services with user-visible notifications.",
    ),
    "android.permission.NFC": (
        "Hardware",
        "Allows standard Near Field Communication (NFC) I/O.",
    ),
    "android.permission.BLUETOOTH": (
        "Bluetooth & Nearby",
        "Legacy normal permission (pre-Android 12) for communicating with paired Bluetooth devices.",
    ),
    "android.permission.BLUETOOTH_ADMIN": (
        "Bluetooth & Nearby",
        "Legacy normal permission (pre-Android 12) to discover and pair Bluetooth devices.",
    ),
    "android.permission.USE_BIOMETRIC": (
        "Biometrics",
        "Allows prompting system biometric authentication APIs; review accompanying CryptoObject binding.",
    ),
    "android.permission.USE_FINGERPRINT": (
        "Biometrics",
        "Deprecated biometric prompt permission superseded by USE_BIOMETRIC.",
    ),
    "android.permission.SET_WALLPAPER": (
        "Device Feedback",
        "Allows setting the device wallpaper.",
    ),
    "android.permission.FLASHLIGHT": (
        "Hardware",
        "Allows controlling the device flashlight.",
    ),
    "com.android.vending.BILLING": (
        "Store / Billing",
        "Google Play In-App Billing capability; confirm server-side receipt verification.",
    ),
    "com.google.android.c2dm.permission.RECEIVE": (
        "Messaging",
        "Standard Firebase/GCM push notification registration permission.",
    ),
    "com.google.android.gms.permission.AD_ID": (
        "Advertising",
        "Allows reading the system advertising identifier on Android 13+ (normal permission).",
    ),
}


def classify_android_permission(permission: str) -> dict[str, str]:
    """Classify an Android permission using standard AOSP categories.

    Always distinguishes dangerous/special permissions from normal/custom ones
    and frames security relevance neutrally (never claiming a vulnerability
    merely from permission presence).
    """
    perm = str(permission or "").strip()
    short_name = perm.rsplit(".", 1)[-1] if "." in perm else perm

    if perm in _DANGEROUS_PERMISSIONS:
        category, relevance = _DANGEROUS_PERMISSIONS[perm]
        return {
            "permission": perm,
            "short_name": short_name,
            "classification": "Dangerous",
            "risk": "Elevated",
            "category": category,
            "relevance": relevance,
        }

    if perm in _SPECIAL_PERMISSIONS:
        category, relevance = _SPECIAL_PERMISSIONS[perm]
        return {
            "permission": perm,
            "short_name": short_name,
            "classification": "Special / Privileged",
            "risk": "High Sensitivity",
            "category": category,
            "relevance": relevance,
        }

    if perm in _NORMAL_PERMISSIONS:
        category, relevance = _NORMAL_PERMISSIONS[perm]
        return {
            "permission": perm,
            "short_name": short_name,
            "classification": "Normal",
            "risk": "Low",
            "category": category,
            "relevance": relevance,
        }

    if perm.startswith("android.permission."):
        return {
            "permission": perm,
            "short_name": short_name,
            "classification": "Normal / Platform",
            "risk": "Low",
            "category": "Platform",
            "relevance": (
                "Standard Android platform permission not listed among dangerous runtime permissions; "
                "verify protectionLevel in target SDK documentation during review."
            ),
        }

    return {
        "permission": perm or "(unnamed)",
        "short_name": short_name or "(unnamed)",
        "classification": "Custom / Third-Party",
        "risk": "Review",
        "category": "Custom",
        "relevance": (
            "Application-defined or third-party vendor permission (for example, component IPC or library integration). "
            "Verify declared protectionLevel (normal, signature, or dangerous) in the defining manifest."
        ),
    }


# ---------------------------------------------------------------------------
# 3. Safe AndroidManifest.xml Metadata Extractor
# ---------------------------------------------------------------------------

def _safe_xml_to_string(root_elem: Any) -> str:
    """Serialize an ElementTree or lxml element safely without executing code."""
    if root_elem is None:
        return ""
    try:
        import lxml.etree as lxml_et  # optional (installed with androguard)
        if isinstance(root_elem, lxml_et._Element):
            return lxml_et.tostring(root_elem, pretty_print=True, encoding="unicode")
    except Exception:
        pass
    try:
        return ET.tostring(root_elem, encoding="unicode")
    except Exception:
        return ""


def _parse_components_from_app_elem(app_elem: Any) -> dict[str, list[dict]]:
    components: dict[str, list[dict]] = {
        "activities": [],
        "services": [],
        "receivers": [],
        "providers": [],
    }
    if app_elem is None:
        return components

    mapping = (
        ("activity", "activities"),
        ("activity-alias", "activities"),
        ("service", "services"),
        ("receiver", "receivers"),
        ("provider", "providers"),
    )
    for tag, key in mapping:
        try:
            elements = app_elem.findall(tag)
        except Exception:
            elements = []
        for elem in elements:
            try:
                name = elem.get(f"{{{ANDROID_NS}}}name") or elem.get("android:name") or "(unnamed)"
                exported = elem.get(f"{{{ANDROID_NS}}}exported") or elem.get("android:exported")
                permission = elem.get(f"{{{ANDROID_NS}}}permission") or elem.get("android:permission")
                intent_filters = len(elem.findall("intent-filter"))
            except Exception:
                continue
            components[key].append({
                "name": str(name),
                "exported": exported,
                "permission": permission,
                "intent_filters": intent_filters,
            })
    return components


def extract_manifest_summary(
    apk_metadata: dict | None = None,
    scan_result: dict | None = None,
    xml_text: str | bytes | None = None,
) -> dict[str, Any]:
    """Build a safe, crash-proof manifest summary for the GUI viewers.

    Reads already-parsed metadata or parses raw manifest XML text via stdlib
    ElementTree cleanly without executing APK code.
    """
    summary: dict[str, Any] = {
        "available": False,
        "error": "",
        "package_name": "",
        "app_name": "",
        "version_name": "",
        "version_code": "",
        "min_sdk": "",
        "target_sdk": "",
        "max_sdk": "",
        "debuggable": "",
        "allow_backup": "",
        "uses_cleartext": "",
        "network_security_config": "",
        "activities": [],
        "services": [],
        "receivers": [],
        "providers": [],
        "permissions": [],
        "raw_xml": "",
    }

    scan_meta = (scan_result or {}).get("metadata") if isinstance(scan_result, dict) else None
    meta = dict(apk_metadata or {})
    if isinstance(scan_meta, dict):
        for k, v in scan_meta.items():
            if v not in (None, "", []) or k not in meta or meta.get(k) in (None, "", []):
                meta[k] = v

    if meta:
        summary["package_name"] = str(meta.get("package_name") or "")
        summary["app_name"] = str(meta.get("app_name") or "")
        summary["version_name"] = str(meta.get("version_name") or "")
        summary["version_code"] = str(meta.get("version_code") or "")
        summary["min_sdk"] = str(meta.get("min_sdk") or "")
        summary["target_sdk"] = str(meta.get("target_sdk") or "")
        summary["max_sdk"] = str(meta.get("max_sdk") or "")
        summary["permissions"] = sorted({str(p) for p in (meta.get("permissions") or []) if p})
        for key in ("activities", "services", "receivers", "providers"):
            if isinstance(meta.get(key), list):
                summary[key] = list(meta[key])

    # Parse manifest XML directly when supplied (e.g. testing malformed XML or restored snapshot)
    # or from apk_object.
    if xml_text is None and isinstance(meta.get("manifest_xml"), str) and meta.get("manifest_xml"):
        xml_text = meta.get("manifest_xml")
    manifest_elem = None
    if xml_text is not None:
        try:
            raw_str = xml_text.decode("utf-8", errors="replace") if isinstance(xml_text, bytes) else str(xml_text)
            if not raw_str.strip():
                summary["error"] = "AndroidManifest.xml is empty."
                return summary
            if len(raw_str) > 5 * 1024 * 1024:
                summary["error"] = "AndroidManifest.xml exceeds safe 5 MB XML parse limit."
                return summary
            head_upper = raw_str[:4096].upper()
            if "<!DOCTYPE" in head_upper or "<!ENTITY" in head_upper:
                summary["error"] = "AndroidManifest.xml contains disallowed DTD/ENTITY declarations."
                return summary
            manifest_elem = ET.fromstring(raw_str)
            summary["raw_xml"] = raw_str
        except Exception as exc:
            summary["error"] = f"Malformed AndroidManifest.xml: {exc}"
            if isinstance(xml_text, (str, bytes)):
                summary["raw_xml"] = (
                    xml_text.decode("utf-8", errors="replace") if isinstance(xml_text, bytes) else str(xml_text)
                )
            return summary
    else:
        apk_obj = meta.get("apk_object")
        if apk_obj is not None:
            try:
                manifest_elem = apk_obj.get_android_manifest_xml()
                if manifest_elem is None:
                    summary["error"] = "AndroidManifest.xml could not be decoded from the APK."
                else:
                    summary["raw_xml"] = _safe_xml_to_string(manifest_elem)
            except Exception as exc:
                summary["error"] = f"Malformed or unreadable AndroidManifest.xml: {exc}"

    if manifest_elem is not None:
        summary["available"] = True
        pkg = manifest_elem.get("package")
        if pkg and not summary["package_name"]:
            summary["package_name"] = str(pkg)
        ver_name = manifest_elem.get(f"{{{ANDROID_NS}}}versionName") or manifest_elem.get("android:versionName")
        ver_code = manifest_elem.get(f"{{{ANDROID_NS}}}versionCode") or manifest_elem.get("android:versionCode")
        if ver_name and not summary["version_name"]:
            summary["version_name"] = str(ver_name)
        if ver_code and not summary["version_code"]:
            summary["version_code"] = str(ver_code)

        uses_sdk = manifest_elem.find("uses-sdk")
        if uses_sdk is not None:
            if not summary["min_sdk"]:
                summary["min_sdk"] = str(
                    uses_sdk.get(f"{{{ANDROID_NS}}}minSdkVersion") or uses_sdk.get("android:minSdkVersion") or ""
                )
            if not summary["target_sdk"]:
                summary["target_sdk"] = str(
                    uses_sdk.get(f"{{{ANDROID_NS}}}targetSdkVersion") or uses_sdk.get("android:targetSdkVersion") or ""
                )
            if not summary["max_sdk"]:
                summary["max_sdk"] = str(
                    uses_sdk.get(f"{{{ANDROID_NS}}}maxSdkVersion") or uses_sdk.get("android:maxSdkVersion") or ""
                )

        # Permissions fallback if not already supplied by apk_metadata
        if not summary["permissions"]:
            xml_perms: set[str] = set()
            for elem in manifest_elem.findall("uses-permission"):
                pname = elem.get(f"{{{ANDROID_NS}}}name") or elem.get("android:name")
                if pname:
                    xml_perms.add(str(pname))
            summary["permissions"] = sorted(xml_perms)

        app_elem = manifest_elem.find("application")
        if app_elem is None:
            if not summary["error"]:
                summary["error"] = "AndroidManifest.xml is missing an <application> element."
        else:
            if not summary["app_name"]:
                summary["app_name"] = str(
                    app_elem.get(f"{{{ANDROID_NS}}}label") or app_elem.get("android:label") or ""
                )
            summary["debuggable"] = str(
                app_elem.get(f"{{{ANDROID_NS}}}debuggable") or app_elem.get("android:debuggable") or ""
            )
            summary["allow_backup"] = str(
                app_elem.get(f"{{{ANDROID_NS}}}allowBackup") or app_elem.get("android:allowBackup") or ""
            )
            summary["uses_cleartext"] = str(
                app_elem.get(f"{{{ANDROID_NS}}}usesCleartextTraffic")
                or app_elem.get("android:usesCleartextTraffic")
                or ""
            )
            summary["network_security_config"] = str(
                app_elem.get(f"{{{ANDROID_NS}}}networkSecurityConfig")
                or app_elem.get("android:networkSecurityConfig")
                or ""
            )
            parsed_comps = _parse_components_from_app_elem(app_elem)
            for key in ("activities", "services", "receivers", "providers"):
                if not summary[key]:
                    summary[key] = parsed_comps[key]
    elif meta and any(
        meta.get(k) for k in ("package_name", "activities", "services", "receivers", "providers", "permissions")
    ):
        summary["available"] = True

    return summary


# ---------------------------------------------------------------------------
# 4. Android Manifest Viewer Panel
# ---------------------------------------------------------------------------

class ManifestViewerPanel(QWidget):
    """Structured tree + highlighted XML viewer for AndroidManifest.xml."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(theme.SP_2)

        hdr = QHBoxLayout()
        self._status_lbl = QLabel("No APK loaded.")
        self._status_lbl.setObjectName("Muted")
        hdr.addWidget(self._status_lbl, 1)

        self._btn_toggle_xml = Button("Show XML", "ghost")
        self._btn_toggle_xml.setToolTip("Toggle raw decoded AndroidManifest.xml view")
        self._btn_toggle_xml.clicked.connect(self._toggle_xml)
        self._btn_toggle_xml.setEnabled(False)
        hdr.addWidget(self._btn_toggle_xml)
        layout.addLayout(hdr)

        self._notice = NoticeLabel()
        layout.addWidget(self._notice)

        self._empty = EmptyState(
            "No APK manifest loaded",
            "Load an Android APK (.apk) to inspect application metadata, activities, services, receivers, and providers.",
        )
        layout.addWidget(self._empty)

        self._splitter = QSplitter(Qt.Orientation.Vertical)

        self._tree = CyberTreeWidget(["Component / Attribute", "Value / Exported", "Details"])
        self._tree.setMinimumHeight(210)
        thdr = self._tree.header()
        thdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        thdr.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        thdr.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        self._splitter.addWidget(self._tree)

        self._xml_edit = QPlainTextEdit()
        self._xml_edit.setReadOnly(True)
        self._xml_edit.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self._xml_edit.setMinimumHeight(140)
        self._xml_highlighter = CodeSyntaxHighlighter(self._xml_edit.document())
        self._xml_highlighter.set_language("xml")
        self._xml_edit.hide()
        self._splitter.addWidget(self._xml_edit)

        self._splitter.hide()
        layout.addWidget(self._splitter, 1)
        self._xml_visible = False

    def _toggle_xml(self) -> None:
        self._xml_visible = not self._xml_visible
        self._xml_edit.setVisible(self._xml_visible)
        self._btn_toggle_xml.setText("Hide XML" if self._xml_visible else "Show XML")

    def clear(self, message: str | None = None) -> None:
        self._tree.clear()
        self._xml_edit.clear()
        self._notice.clear_notice()
        self._splitter.hide()
        self._xml_visible = False
        self._xml_edit.hide()
        self._btn_toggle_xml.setText("Show XML")
        self._btn_toggle_xml.setEnabled(False)
        self._empty.text_label.setText(
            message
            or "Load an Android APK (.apk) to inspect application metadata, activities, services, receivers, and providers."
        )
        self._empty.show()
        self._status_lbl.setText("No APK manifest loaded.")

    def set_manifest_data(self, data: dict[str, Any]) -> None:
        """Render parsed manifest summary dict safely."""
        self._tree.clear()
        self._notice.clear_notice()

        error = str(data.get("error") or "").strip()
        if error:
            self._notice.show_notice(error, "warn")

        if not data.get("available"):
            self._splitter.hide()
            self._btn_toggle_xml.setEnabled(bool(data.get("raw_xml")))
            if data.get("raw_xml"):
                self._xml_edit.setPlainText(str(data["raw_xml"]))
            self._empty.text_label.setText(error or "No AndroidManifest.xml metadata available.")
            self._empty.show()
            self._status_lbl.setText("Manifest unavailable.")
            return

        self._empty.hide()
        self._splitter.show()

        # 1. Application Metadata group
        meta_group = QTreeWidgetItem(self._tree, ["Application Metadata", "", ""])
        meta_group.setExpanded(True)
        meta_rows = [
            ("Package Name", data.get("package_name") or "Not specified", ""),
            ("App Label", data.get("app_name") or "Not specified", ""),
            (
                "Version",
                f"{data.get('version_name') or '—'} (code {data.get('version_code') or '—'})",
                "",
            ),
            (
                "SDK Versions",
                f"Min {data.get('min_sdk') or '?'} / Target {data.get('target_sdk') or '?'}",
                f"Max: {data.get('max_sdk') or '—'}",
            ),
            ("android:debuggable", data.get("debuggable") or "false (default)", "App flag"),
            ("android:allowBackup", data.get("allow_backup") or "true (platform default)", "App flag"),
            ("android:usesCleartextTraffic", data.get("uses_cleartext") or "unset", "App flag"),
            ("networkSecurityConfig", data.get("network_security_config") or "none", "App flag"),
        ]
        for label, val, note in meta_rows:
            child = QTreeWidgetItem(meta_group, [label, str(val), note])
            if label == "android:debuggable" and str(val).lower() == "true":
                child.setForeground(1, QColor(theme.AMBER))
            elif label == "android:usesCleartextTraffic" and str(val).lower() == "true":
                child.setForeground(1, QColor(theme.AMBER))

        # 2. Component groups
        comp_groups = [
            ("Activities", data.get("activities") or []),
            ("Services", data.get("services") or []),
            ("Broadcast Receivers", data.get("receivers") or []),
            ("Content Providers", data.get("providers") or []),
        ]
        total_comps = 0
        for group_title, items in comp_groups:
            total_comps += len(items)
            grp = QTreeWidgetItem(
                self._tree,
                [f"{group_title} ({len(items)})", "", ""],
            )
            grp.setExpanded(bool(items) and len(items) <= 25)
            for comp in items:
                name = str(comp.get("name") or "(unnamed)")
                exported_raw = comp.get("exported")
                intent_filters = int(comp.get("intent_filters") or 0)
                perm = comp.get("permission")

                if exported_raw == "true":
                    exp_label = "exported=true"
                elif exported_raw == "false":
                    exp_label = "exported=false"
                elif exported_raw is None and intent_filters > 0:
                    exp_label = "implicit (intent-filter)"
                else:
                    exp_label = "not exported"

                detail_parts = []
                if perm:
                    detail_parts.append(f"permission={perm}")
                elif exported_raw == "true" or (exported_raw is None and intent_filters > 0):
                    detail_parts.append("no permission declared")
                if intent_filters:
                    detail_parts.append(f"intent-filters={intent_filters}")
                detail_str = " | ".join(detail_parts) or "—"

                item = QTreeWidgetItem(grp, [name, exp_label, detail_str])
                if ("exported=true" in exp_label or "implicit" in exp_label) and not perm:
                    item.setForeground(1, QColor(theme.AMBER))

        raw_xml = str(data.get("raw_xml") or "")
        self._xml_edit.setPlainText(raw_xml or "Raw XML preview unavailable for cached/metadata-only results.")
        self._btn_toggle_xml.setEnabled(bool(raw_xml))

        pkg = data.get("package_name") or "APK"
        self._status_lbl.setText(f"{pkg} — {total_comps} component(s)")


# ---------------------------------------------------------------------------
# 5. Permission Analysis Panel
# ---------------------------------------------------------------------------

class PermissionAnalysisPanel(QWidget):
    """Structured Android permission analysis with clear risk classification."""

    _GROUP_ORDER = (
        ("Dangerous", "Dangerous Permissions"),
        ("Special / Privileged", "Special / Privileged Permissions"),
        ("Normal", "Normal Permissions"),
        ("Normal / Platform", "Other Platform Permissions"),
        ("Custom / Third-Party", "Custom / Third-Party Permissions"),
    )

    _RISK_COLORS = {
        "Elevated": theme.AMBER,
        "High Sensitivity": theme.RED,
        "Low": theme.GREEN,
        "Review": theme.GRAY_5,
    }

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._permissions: list[dict[str, str]] = []
        self._active_filter: str = "All"

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(theme.SP_2)

        top = QHBoxLayout()
        self._summary_lbl = QLabel("No APK permissions loaded.")
        self._summary_lbl.setObjectName("Muted")
        top.addWidget(self._summary_lbl, 1)
        layout.addLayout(top)

        # Classification filter bar
        filter_row = QHBoxLayout()
        filter_row.setSpacing(theme.SP_1)
        self._filter_group = QButtonGroup(self)
        self._filter_group.setExclusive(True)
        for idx, label in enumerate(("All", "Dangerous", "Special", "Normal", "Custom")):
            btn = QPushButton(label)
            btn.setProperty("variant", "nav")
            btn.setCheckable(True)
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            self._filter_group.addButton(btn, idx)
            filter_row.addWidget(btn)
        self._filter_group.buttons()[0].setChecked(True)
        self._filter_group.idClicked.connect(self._on_filter_changed)
        filter_row.addStretch(1)
        layout.addLayout(filter_row)

        self._empty = EmptyState(
            "No permissions loaded",
            "Load an Android APK (.apk) to classify requested permissions and review security relevance.",
        )
        layout.addWidget(self._empty)

        self._tree = CyberTreeWidget([
            "Permission", "Classification", "Risk Level", "Category", "Security Relevance"
        ])
        self._tree.setMinimumHeight(200)
        hdr = self._tree.header()
        hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        self._tree.currentItemChanged.connect(self._on_item_selected)
        self._tree.hide()
        layout.addWidget(self._tree, 1)

        self._detail_note = QLabel()
        self._detail_note.setTextFormat(Qt.TextFormat.PlainText)
        self._detail_note.setObjectName("Muted")
        self._detail_note.setWordWrap(True)
        self._detail_note.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self._detail_note.hide()
        layout.addWidget(self._detail_note)

    def clear(self, message: str | None = None) -> None:
        self._permissions = []
        self._tree.clear()
        self._tree.hide()
        self._detail_note.clear()
        self._detail_note.hide()
        self._empty.text_label.setText(
            message
            or "Load an Android APK (.apk) to classify requested permissions and review security relevance."
        )
        self._empty.show()
        self._summary_lbl.setText("No APK permissions loaded.")

    def set_permissions(self, permissions: list[str] | None) -> None:
        unique_sorted = sorted({str(p).strip() for p in (permissions or []) if str(p).strip()})
        self._permissions = [classify_android_permission(p) for p in unique_sorted]

        if not self._permissions:
            self.clear("This APK declares no <uses-permission> entries.")
            self._summary_lbl.setText("0 permissions requested.")
            return

        counts = {"Dangerous": 0, "Special": 0, "Normal": 0, "Custom": 0}
        for entry in self._permissions:
            cls = entry["classification"]
            if cls == "Dangerous":
                counts["Dangerous"] += 1
            elif cls.startswith("Special"):
                counts["Special"] += 1
            elif cls.startswith("Normal"):
                counts["Normal"] += 1
            else:
                counts["Custom"] += 1

        self._summary_lbl.setText(
            f"{len(self._permissions)} permission(s) — "
            f"{counts['Dangerous']} Dangerous, "
            f"{counts['Special']} Special, "
            f"{counts['Normal']} Normal, "
            f"{counts['Custom']} Custom"
        )
        self._rebuild_tree()

    def _on_filter_changed(self, idx: int) -> None:
        labels = ("All", "Dangerous", "Special", "Normal", "Custom")
        self._active_filter = labels[idx] if 0 <= idx < len(labels) else "All"
        if self._permissions:
            self._rebuild_tree()

    def _matches_filter(self, entry: dict[str, str]) -> bool:
        f = self._active_filter
        if f == "All":
            return True
        cls = entry["classification"]
        if f == "Dangerous":
            return cls == "Dangerous"
        if f == "Special":
            return cls.startswith("Special")
        if f == "Normal":
            return cls.startswith("Normal")
        return cls.startswith("Custom")

    def _rebuild_tree(self) -> None:
        self._tree.clear()
        filtered = [e for e in self._permissions if self._matches_filter(e)]

        if not filtered:
            self._tree.hide()
            self._detail_note.hide()
            self._empty.text_label.setText(
                f"No permissions match the '{self._active_filter}' filter."
            )
            self._empty.show()
            return

        self._empty.hide()
        self._tree.show()

        by_cls: dict[str, list[dict[str, str]]] = {}
        for entry in filtered:
            by_cls.setdefault(entry["classification"], []).append(entry)

        for cls_key, group_label in self._GROUP_ORDER:
            entries = by_cls.get(cls_key)
            if not entries:
                continue

            # Determine group color based on classification
            if cls_key == "Dangerous":
                group_color = theme.RED
            elif cls_key.startswith("Special"):
                group_color = theme.ORANGE
            elif cls_key.startswith("Normal"):
                group_color = theme.GREEN
            else:
                group_color = theme.ACCENT

            group_item = self._tree.add_group(group_label, len(entries), group_color)

            for entry in entries:
                color = self._RISK_COLORS.get(entry["risk"], theme.GRAY_5)
                self._tree.add_child(
                    group_item,
                    [
                        entry["permission"],
                        entry["classification"],
                        entry["risk"],
                        entry["category"],
                        entry["relevance"],
                    ],
                    color=color,
                    user_data=entry
                )

        self._detail_note.setText(
            "Note: Requested permissions reflect declared capability scope rather than standalone vulnerabilities. "
            "Select a permission to inspect its full security-relevance guidance."
        )
        self._detail_note.show()

    def _on_item_selected(self, current: QTreeWidgetItem | None, _prev) -> None:
        if current is None:
            return
        entry = current.data(0, Qt.ItemDataRole.UserRole)
        if isinstance(entry, dict):
            self._detail_note.setText(
                f"{entry['permission']} [{entry['classification']} | Risk: {entry['risk']}]: "
                f"{entry['relevance']}"
            )
            self._detail_note.show()

    @property
    def classified_permissions(self) -> list[dict[str, str]]:
        return list(self._permissions)

