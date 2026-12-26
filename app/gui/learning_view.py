"""Security Learning Mode workspace powered by the Developer Security Assistant knowledge base."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QComboBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QSplitter,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from app.core import theme
from app.core.security_assistant import (
    _KB,
    build_learning_module,
    classify_finding_context,
    get_context_info,
)
from app.gui.components import BentoPanel, Button, MetricTile


_TOPIC_LABELS: Dict[str, tuple[str, str]] = {
    "HARDCODED_SECRET": ("Hardcoded Secrets & API Keys", "BENV001"),
    "SQL_INJECTION": ("SQL & NoSQL Injection", "BSQL001"),
    "COMMAND_INJECTION": ("OS Command Injection & eval()", "BCMD001"),
    "INSECURE_HTTP": ("Cleartext HTTP & TLS Verification", "BHTTP001"),
    "WEAK_CRYPTO": ("Weak Cryptography & Predictable Randomness", "BCRY001"),
    "DEBUG_MODE": ("Debug Mode in Production Builds", "BSEC001"),
    "JWT_AUTH": ("JWT & Authentication Security", "BJWT002"),
    "CORS_CSRF_HEADERS": ("CORS, CSRF & Security Headers", "BSEC003"),
    "PATH_TRAVERSAL_XXE_DESER": ("Path Traversal, XXE & Deserialization", "BPATH001"),
    "ANDROID_MANIFEST_COMPONENT": ("Exported Android Components & Backups", "MAN-EXPORTED"),
    "ANDROID_PERMISSION": ("Android Sensitive Permissions", "MAN-PERM"),
    "ANDROID_WEBVIEW_STORAGE_DYNAMIC": ("Android WebView, Local Storage & Dynamic Code", "APK-WEBVIEW"),
    "RATE_INFRA_LOGIC": ("Rate Limiting, Containers & Error Handling", "BRATE001"),
    "GENERAL": ("General Secure Coding Principles", "GENERAL"),
}


class SecurityLearningView(QWidget):
    """Interactive Security Learning Mode explorer for active findings and curated topics."""

    open_remediation_requested = Signal(dict)

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self._findings: List[Dict[str, Any]] = []
        self._selected_finding: Optional[Dict[str, Any]] = None
        self._build_ui()
        self._populate_list()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(theme.SP_4, theme.SP_4, theme.SP_4, theme.SP_4)
        root.setSpacing(theme.SP_3)

        hdr = QHBoxLayout()
        tbox = QVBoxLayout()
        title = QLabel("Security Learning Mode")
        title.setObjectName("PageTitle")
        sub = QLabel(
            "Beginner-friendly and technical security lessons for findings in your project "
            "plus a built-in secure coding reference library."
        )
        sub.setWordWrap(True)
        sub.setObjectName("Muted")
        tbox.addWidget(title)
        tbox.addWidget(sub)
        hdr.addLayout(tbox, 1)

        self._btn_open_rem = Button("Open in Remediation Center", "default", "report")
        self._btn_open_rem.setEnabled(False)
        self._btn_open_rem.clicked.connect(self._on_open_remediation)
        hdr.addWidget(self._btn_open_rem)
        root.addLayout(hdr)

        kpi = QHBoxLayout()
        kpi.setSpacing(theme.SP_2)
        self._tile_topics = MetricTile("Curriculum Topics", str(len(_KB)), divider=False)
        self._tile_scan_items = MetricTile("Active Scan Findings", "0")
        self._tile_context = MetricTile("Active Lesson Context", "Library")
        for t in (self._tile_topics, self._tile_scan_items, self._tile_context):
            kpi.addWidget(t)
        root.addLayout(kpi)

        filters = QHBoxLayout()
        filters.setSpacing(theme.SP_2)
        self._source_combo = QComboBox()
        self._source_combo.addItems(["All (Scan Findings + Library)", "Active Scan Findings Only", "Security Topic Library"])
        self._source_combo.currentIndexChanged.connect(self._populate_list)
        self._search = QLineEdit()
        self._search.setPlaceholderText("Search security topics, rules, or finding titles...")
        self._search.textChanged.connect(self._populate_list)
        filters.addWidget(self._source_combo)
        filters.addWidget(self._search, 1)
        root.addLayout(filters)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        left_panel = BentoPanel("Lessons & Topics")
        self._list = QListWidget()
        self._list.currentItemChanged.connect(self._on_item_changed)
        left_panel.body.addWidget(self._list, 1)
        splitter.addWidget(left_panel)

        right_panel = BentoPanel("Lesson Breakdown (Simple + Technical)")
        self._lesson_view = QTextEdit()
        self._lesson_view.setReadOnly(True)
        right_panel.body.addWidget(self._lesson_view, 1)
        splitter.addWidget(right_panel)

        splitter.setSizes([380, 620])
        root.addWidget(splitter, 1)

    def set_findings(self, findings: List[Dict[str, Any]]) -> None:
        self._findings = [f for f in (findings or []) if isinstance(f, dict)]
        self._tile_scan_items.set_value(str(len(self._findings)))
        self._populate_list()

    def _populate_list(self) -> None:
        q = self._search.text().strip().lower()
        mode = self._source_combo.currentIndex()
        self._list.clear()

        if mode in (0, 1):
            for f in self._findings:
                title = str(f.get("title") or "Security Finding")
                sev = str(f.get("severity") or "Informational")
                loc = str(f.get("affected_file") or f.get("file_path") or "")
                label = f"[{sev}] {title}" + (f" — {loc}" if loc else "")
                if q and q not in label.lower() and q not in str(f.get("rule_id") or "").lower():
                    continue
                item = QListWidgetItem(label)
                item.setData(Qt.ItemDataRole.UserRole, {"kind": "finding", "finding": f})
                self._list.addItem(item)

        if mode in (0, 2):
            for kb_key in _KB:
                topic_title, sample_rule = _TOPIC_LABELS.get(kb_key, (kb_key.replace("_", " ").title(), kb_key))
                label = f"[Topic] {topic_title}"
                if q and q not in label.lower() and q not in kb_key.lower():
                    continue
                item = QListWidgetItem(label)
                item.setData(
                    Qt.ItemDataRole.UserRole,
                    {
                        "kind": "topic",
                        "finding": {"title": topic_title, "rule_id": sample_rule},
                    },
                )
                self._list.addItem(item)

        if self._list.count() > 0:
            self._list.setCurrentRow(0)
        else:
            self._selected_finding = None
            self._btn_open_rem.setEnabled(False)
            self._lesson_view.setPlainText("No matching findings or security topics.")

    def _on_item_changed(self, current: Optional[QListWidgetItem], _prev: Optional[QListWidgetItem]) -> None:
        if current is None:
            return
        payload = current.data(Qt.ItemDataRole.UserRole)
        if not isinstance(payload, dict):
            return
        finding = payload.get("finding") or {}
        kind = payload.get("kind", "topic")
        self._selected_finding = finding if kind == "finding" else None
        self._btn_open_rem.setEnabled(kind == "finding")

        learn = build_learning_module(finding)
        if kind == "finding":
            ctx_info = get_context_info(classify_finding_context(finding))
            self._tile_context.set_value(ctx_info["short_label"])
            ctx_line = f"Analysis Context: {ctx_info['label']} ({ctx_info['does_not_prove']})"
        else:
            self._tile_context.set_value("Library")
            ctx_line = "Analysis Context: Secure Coding Reference Topic"

        standards = ", ".join(learn.get("security_standards") or []) or "—"
        lines = [
            f"Topic: {learn.get('title', '')}",
            f"Standards: {standards}",
            ctx_line,
            "",
            "1. What Is This Security Issue?",
            f"  Simple: {(learn.get('what_is_it') or {}).get('simple', '')}",
            f"  Technical: {(learn.get('what_is_it') or {}).get('technical', '')}",
            "",
            "2. Why Does It Happen?",
            f"  Simple: {(learn.get('why_does_it_happen') or {}).get('simple', '')}",
            f"  Technical: {(learn.get('why_does_it_happen') or {}).get('technical', '')}",
            "",
            "3. How Could It Affect the Project?",
            f"  Simple: {(learn.get('project_impact') or {}).get('simple', '')}",
            f"  Technical: {(learn.get('project_impact') or {}).get('technical', '')}",
            "",
            "4. How Can a Developer Prevent It?",
            f"  Simple: {(learn.get('how_to_prevent') or {}).get('simple', '')}",
            f"  Technical: {(learn.get('how_to_prevent') or {}).get('technical', '')}",
            "",
            "5. What Should You Learn From It?",
            f"  {learn.get('key_takeaway', '')}",
        ]
        self._lesson_view.setPlainText("\n".join(lines))

    def _on_open_remediation(self) -> None:
        if isinstance(self._selected_finding, dict):
            self.open_remediation_requested.emit(self._selected_finding)
