"""Phase 2 findings model/proxy/view and details dialog for APK Hunter."""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import (
    QAbstractTableModel, QModelIndex, QSortFilterProxyModel, Qt, Signal,
)
from PySide6.QtGui import QColor, QFont, QKeyEvent, QPainter
from PySide6.QtWidgets import (
    QAbstractItemView, QDialog, QFrame, QGridLayout, QHBoxLayout,
    QHeaderView, QLabel, QPlainTextEdit, QScrollArea, QTableView,
    QVBoxLayout, QWidget,
)

from app.gui.motion import MotionTabs, RowMotion
from app.core import theme
from app.core.false_positive import is_finding_false_positive as check_fp_store
from app.core.security_assistant import (
    build_learning_module,
    build_smart_remediation,
    enrich_finding,
    redact_secrets,
)
from app.gui.components import Badge, Button
from app.gui.syntax import (
    CodeSyntaxHighlighter, detect_language_from_filename, language_display_name,
)


_SEVERITY_COLORS: dict[str, str] = {
    "Critical": theme.RED,
    "High": theme.ORANGE,
    "Medium": theme.AMBER,
    "Low": "#4DA6FF",
    "Informational": theme.GRAY_5,
}

_SEVERITY_BADGE_LEVELS: dict[str, str] = {
    "Critical": "critical",
    "High": "high",
    "Medium": "medium",
    "Low": "low",
    "Informational": "info",
}

_SEVERITY_RANK: dict[str, int] = {
    "Critical": 0,
    "High": 1,
    "Medium": 2,
    "Low": 3,
    "Informational": 4,
}

_CONFIDENCE_RANK: dict[str, int] = {
    "High": 0,
    "Medium": 1,
    "Low": 2,
}


def _clean_text(value: Any, fallback: str = "") -> str:
    """Return a trimmed string representation or `fallback` when empty/None."""
    if value is None:
        return fallback
    text = str(value).strip()
    return text if text else fallback


def is_finding_false_positive(finding: dict | None) -> bool:
    """Return True when a finding has been marked as a False Positive locally."""
    if not isinstance(finding, dict):
        return False
    # Check persistent store first (survives restarts)
    finding_id = finding.get("id")
    if finding_id and check_fp_store(finding_id):
        return True
    # Fallback to in-memory flag (for current session before save)
    if finding.get("false_positive"):
        return True
    return str(finding.get("status") or "").strip().lower() == "false positive"


class FindingsTableModel(QAbstractTableModel):
    """Read-only table model holding original scan finding dictionaries."""

    HEADERS = ("ID", "Severity", "Finding", "Affected File", "Confidence", "Status")
    _KEYS = ("id", "severity", "title", "affected_file", "confidence", "status")

    FINDING_ROLE = Qt.ItemDataRole.UserRole + 1
    SORT_ROLE = Qt.ItemDataRole.UserRole + 2

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._findings: list[dict] = []
        self._db_scan_id: str | None = None
        self._db_total: int = 0
        self._db_unfiltered_total: int = 0
        self._db_fp_count: int = 0
        self._db_page_size: int = 250
        self._db_search: str = ""
        self._db_severity: str = ""
        self._db_sort_col: int = 1
        self._db_sort_desc: bool = False

    def rowCount(self, parent: QModelIndex = QModelIndex()) -> int:
        if parent.isValid():
            return 0
        return len(self._findings)

    def columnCount(self, parent: QModelIndex = QModelIndex()) -> int:
        if parent.isValid():
            return 0
        return len(self.HEADERS)

    def headerData(
        self,
        section: int,
        orientation: Qt.Orientation,
        role: int = Qt.ItemDataRole.DisplayRole,
    ) -> Any:
        if (
            orientation == Qt.Orientation.Horizontal
            and role == Qt.ItemDataRole.DisplayRole
            and 0 <= section < len(self.HEADERS)
        ):
            return self.HEADERS[section]
        return None

    def data(
        self,
        index: QModelIndex,
        role: int = Qt.ItemDataRole.DisplayRole,
    ) -> Any:
        if not index.isValid():
            return None

        row = index.row()
        col = index.column()
        if not (0 <= row < len(self._findings) and 0 <= col < len(self._KEYS)):
            return None

        finding = self._findings[row]
        key = self._KEYS[col]
        value = "" if finding.get(key) is None else str(finding.get(key, ""))
        is_fp = is_finding_false_positive(finding)

        if role in (Qt.ItemDataRole.DisplayRole, Qt.ItemDataRole.ToolTipRole):
            return value

        if role == Qt.ItemDataRole.FontRole and is_fp:
            f = QFont()
            f.setStrikeOut(True)
            return f

        if role == Qt.ItemDataRole.ForegroundRole:
            if is_fp:
                return QColor(theme.GRAY_5 if col in (0, 5) else "#6E7681")
            if col == 1:
                return QColor(_SEVERITY_COLORS.get(value, theme.GRAY_5))
            return None

        if role == Qt.ItemDataRole.BackgroundRole and is_fp:
            return QColor("#131618")

        if role in (self.FINDING_ROLE, Qt.ItemDataRole.UserRole):
            return finding

        if role == self.SORT_ROLE:
            if col == 1:
                return _SEVERITY_RANK.get(value, 99)
            if col == 4:
                return _CONFIDENCE_RANK.get(value, 99)
            return value.lower()

        return None

    def set_findings(self, findings: list[dict] | None) -> None:
        """Replace displayed findings while preserving dicts and their IDs untouched."""
        self.beginResetModel()
        self._db_scan_id = None
        self._db_total = 0
        self._db_unfiltered_total = 0
        self._db_fp_count = 0
        self._db_search = ""
        self._db_severity = ""
        self._db_sort_col = 1
        self._db_sort_desc = False
        self._findings = list(findings or [])
        self.endResetModel()

    def _reload_db_page_zero(self) -> int:
        from app.core.findings_db import count_findings, query_findings_page

        if not self._db_scan_id:
            return 0
        rows, total = query_findings_page(
            self._db_scan_id,
            offset=0,
            limit=self._db_page_size,
            search=self._db_search,
            severity=self._db_severity,
            sort_col=self._db_sort_col,
            sort_desc=self._db_sort_desc,
        )
        unfiltered = count_findings(self._db_scan_id)
        fp_cnt = count_findings(self._db_scan_id, false_positive_only=True)
        self.beginResetModel()
        self._findings = rows
        self._db_total = total
        self._db_unfiltered_total = unfiltered
        self._db_fp_count = fp_cnt
        self.endResetModel()
        return total

    def load_from_db(
        self,
        db_scan_id: str,
        *,
        page_size: int = 250,
        search: str = "",
        severity: str = "",
        sort_col: int = 1,
        sort_desc: bool = False,
    ) -> int:
        """Load the initial paginated window from SQLite WAL storage; rest loads via fetchMore()."""
        self._db_scan_id = str(db_scan_id)
        self._db_page_size = max(50, int(page_size))
        self._db_search = (search or "").strip()
        self._db_severity = (severity or "").strip()
        self._db_sort_col = int(sort_col)
        self._db_sort_desc = bool(sort_desc)
        return self._reload_db_page_zero()

    def set_db_filter(
        self,
        *,
        search: str | None = None,
        severity: str | None = None,
    ) -> int:
        """Re-query SQLite across ALL rows when search or severity filter changes."""
        if self._db_scan_id is None:
            return len(self._findings)
        new_search = self._db_search if search is None else (search or "").strip()
        new_sev = self._db_severity if severity is None else (severity or "").strip()
        if new_search == self._db_search and new_sev == self._db_severity:
            return self._db_total
        self._db_search = new_search
        self._db_severity = new_sev
        return self._reload_db_page_zero()

    def set_db_sort(self, sort_col: int, sort_desc: bool = False) -> int:
        """Re-query SQLite across ALL rows with updated global sort order."""
        if self._db_scan_id is None:
            return len(self._findings)
        sc = int(sort_col)
        sd = bool(sort_desc)
        if sc == self._db_sort_col and sd == self._db_sort_desc:
            return self._db_total
        self._db_sort_col = sc
        self._db_sort_desc = sd
        return self._reload_db_page_zero()

    def is_virtual_db_mode(self) -> bool:
        return self._db_scan_id is not None

    def total_db_count(self) -> int:
        return self._db_total if self._db_scan_id is not None else len(self._findings)

    def total_unfiltered_db_count(self) -> int:
        return self._db_unfiltered_total if self._db_scan_id is not None else len(self._findings)

    def false_positive_count(self) -> int:
        if self._db_scan_id is not None:
            return self._db_fp_count
        return sum(1 for f in self._findings if is_finding_false_positive(f))

    def canFetchMore(self, parent: QModelIndex = QModelIndex()) -> bool:
        if parent.isValid() or self._db_scan_id is None:
            return False
        return len(self._findings) < self._db_total

    def fetchMore(self, parent: QModelIndex = QModelIndex()) -> None:
        if parent.isValid() or self._db_scan_id is None:
            return
        from app.core.findings_db import query_findings_page

        offset = len(self._findings)
        if offset >= self._db_total:
            return
        more, total = query_findings_page(
            self._db_scan_id,
            offset=offset,
            limit=self._db_page_size,
            search=self._db_search,
            severity=self._db_severity,
            sort_col=self._db_sort_col,
            sort_desc=self._db_sort_desc,
        )
        self._db_total = total
        if not more:
            return
        self.beginInsertRows(QModelIndex(), offset, offset + len(more) - 1)
        self._findings.extend(more)
        self.endInsertRows()

    def clear(self) -> None:
        """Clear all findings from the model."""
        self.set_findings([])

    def finding_at(self, row: int) -> dict | None:
        """Return the finding dict at source `row`, or None if out of bounds."""
        if 0 <= row < len(self._findings):
            return self._findings[row]
        return None

    def all_findings(self) -> list[dict]:
        """Return a shallow list of underlying finding dicts."""
        return list(self._findings)

    def set_false_positive(self, finding: dict, is_fp: bool) -> bool:
        """Update local false-positive state without altering ID or evidence.

        Returns True if the target finding was found in the model and updated.
        """
        target_row = -1
        finding_id = finding.get("id")
        for idx, item in enumerate(self._findings):
            if item is finding or (
                finding_id and item.get("id") == finding_id
            ):
                target_row = idx
                break
        if target_row < 0:
            return False

        row_dict = self._findings[target_row]
        if is_fp:
            current_status = str(row_dict.get("status") or "Potential").strip() or "Potential"
            if current_status.lower() != "false positive":
                row_dict["_original_status"] = current_status
            row_dict["false_positive"] = True
            row_dict["status"] = "False Positive"
        else:
            row_dict["false_positive"] = False
            restored = str(row_dict.pop("_original_status", "Potential")).strip()
            if not restored or restored.lower() == "false positive":
                restored = "Potential"
            row_dict["status"] = restored

        # Persist to store (survives app restarts)
        if finding_id:
            from app.core.false_positive_store import mark_finding_false_positive
            mark_finding_false_positive(finding_id, is_fp)
            if self._db_scan_id:
                from app.core.findings_db import count_findings, update_finding_fp_in_db
                update_finding_fp_in_db(self._db_scan_id, str(finding_id), is_fp)
                self._db_fp_count = count_findings(self._db_scan_id, false_positive_only=True)

        top_left = self.index(target_row, 0)
        bottom_right = self.index(target_row, len(self.HEADERS) - 1)
        self.dataChanged.emit(top_left, bottom_right)
        return True


class FindingsFilterProxyModel(QSortFilterProxyModel):
    """Filters findings across key security fields without altering source data."""

    moving = Signal()
    moved = Signal()

    _SEARCHABLE_KEYS = (
        "title",
        "description",
        "severity",
        "rule_id",
        "id",
        "affected_file",
        "evidence",
        "status",
    )

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._search_text: str = ""
        self.setSortRole(FindingsTableModel.SORT_ROLE)
        self.setDynamicSortFilter(False)

    @property
    def search_text(self) -> str:
        return self._search_text

    def set_search_text(self, text: str | None) -> None:
        """Update case-insensitive substring query across in-memory or full SQLite DB."""
        normalized = (text or "").strip().lower()
        model = self.sourceModel()
        if isinstance(model, FindingsTableModel) and model.is_virtual_db_mode():
            self._search_text = normalized
            model.set_db_filter(search=normalized)
            self.invalidate()
            return
        if normalized == self._search_text:
            return
        self.moving.emit()
        self.beginFilterChange()
        self._search_text = normalized
        self.endFilterChange(QSortFilterProxyModel.Direction.Rows)
        self.moved.emit()

    def set_severity_filter(self, severity: str | None) -> None:
        """Optionally filter by exact severity when backed by SQLite."""
        model = self.sourceModel()
        if isinstance(model, FindingsTableModel) and model.is_virtual_db_mode():
            model.set_db_filter(severity=(severity or "").strip())
            self.invalidate()

    def sort(self, column: int, order: Qt.SortOrder = Qt.SortOrder.AscendingOrder) -> None:
        """Delegate sorting to SQLite when DB-backed so sorting covers all rows."""
        model = self.sourceModel()
        if isinstance(model, FindingsTableModel) and model.is_virtual_db_mode():
            if column >= 0:
                model.set_db_sort(column, order == Qt.SortOrder.DescendingOrder)
            return
        self.moving.emit()
        super().sort(column, order)
        self.moved.emit()

    def refresh(self) -> None:
        """Re-evaluate active search filter after in-place finding metadata updates."""
        model = self.sourceModel()
        if isinstance(model, FindingsTableModel) and model.is_virtual_db_mode():
            model.set_db_filter(search=self._search_text)
            self.invalidate()
            return
        if not self._search_text:
            return
        self.beginFilterChange()
        self.endFilterChange(QSortFilterProxyModel.Direction.Rows)

    def filterAcceptsRow(
        self,
        source_row: int,
        source_parent: QModelIndex,
    ) -> bool:
        model = self.sourceModel()
        if isinstance(model, FindingsTableModel) and model.is_virtual_db_mode():
            return True
        if not self._search_text:
            return True

        if model is None:
            return False

        finding = model.data(
            model.index(source_row, 0, source_parent),
            FindingsTableModel.FINDING_ROLE,
        )
        if not isinstance(finding, dict):
            return False

        query = self._search_text
        for key in self._SEARCHABLE_KEYS:
            val = finding.get(key)
            if val is not None and query in str(val).lower():
                return True
        return False


class FindingsTableView(QTableView):
    """Styled QTableView for findings with rowCount compatibility helper."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.verticalHeader().setVisible(False)
        self.verticalHeader().setDefaultSectionSize(28)
        self.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.setShowGrid(False)
        self.setAlternatingRowColors(True)
        self.setMinimumHeight(220)
        self.setWordWrap(False)
        self.setSortingEnabled(True)
        self.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)

    def paintEvent(self, event):
        super().paintEvent(event)
        model = self.model()
        if model is None or model.rowCount() or self.viewport().height() < 72:
            return
        message = "No matching findings" if getattr(model, "search_text", "") else "No findings to display"
        p = QPainter(self.viewport())
        p.setPen(QColor(theme.GRAY_5))
        p.drawText(self.viewport().rect(), Qt.AlignCenter, message)
        p.end()

    def setModel(self, model):
        if hasattr(self, "_rows"):
            self._rows.cancel()
            self._rows.deleteLater()
            del self._rows
        super().setModel(model)
        if isinstance(model, FindingsFilterProxyModel):
            self._rows = RowMotion(self)
            model.moving.connect(self._rows.before)
            model.moved.connect(self._rows.after)
            model.modelAboutToBeReset.connect(self._rows.cancel)

    def configure_columns(self) -> None:
        """Apply standard column sizing once a model with 6 columns is attached."""
        hdr = self.horizontalHeader()
        if hdr.count() < 6:
            return
        hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        hdr.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(5, QHeaderView.ResizeMode.ResizeToContents)
        # Preserve FindingManager severity order by default until user clicks a header.
        hdr.setSortIndicator(-1, Qt.SortOrder.AscendingOrder)
        if isinstance(self.model(), QSortFilterProxyModel):
            self.model().sort(-1)

    def rowCount(self) -> int:
        """Convenience count of currently visible rows."""
        model = self.model()
        return model.rowCount() if model is not None else 0

    def finding_for_proxy_index(self, proxy_index: QModelIndex) -> dict | None:
        """Resolve a proxy-model index to the underlying finding dictionary."""
        if not proxy_index.isValid():
            return None
        data = proxy_index.data(FindingsTableModel.FINDING_ROLE)
        if isinstance(data, dict):
            return data
        return None


def _make_plain_label(
    text: str = "",
    *,
    object_name: str | None = None,
    word_wrap: bool = False,
    selectable: bool = False,
) -> QLabel:
    lbl = QLabel()
    lbl.setTextFormat(Qt.TextFormat.PlainText)
    lbl.setText(text)
    lbl.setWordWrap(word_wrap)
    if object_name:
        lbl.setObjectName(object_name)
    if selectable:
        lbl.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
            | Qt.TextInteractionFlag.TextSelectableByKeyboard
        )
    return lbl


class FindingDetailsDialog(QDialog):
    """Structured dark-themed dialog displaying full metadata, beginner explanations,
    remediation guidance, and learning mode for a finding."""

    remediation_requested = Signal(dict)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Finding Details")
        self.setMinimumSize(720, 560)
        self.resize(840, 700)
        self._finding: dict | None = None
        self._scan_id: str | None = None
        self._scan_positions: dict[str, tuple[int, list[int]]] = {}
        self._restoring_position: bool = False
        self._scroll_areas: list[QScrollArea] = []
        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(theme.SP_4, theme.SP_4, theme.SP_4, theme.SP_4)
        root.setSpacing(theme.SP_3)

        # Header card: severity badge + finding/rule badges + title
        header = QFrame()
        header.setObjectName("Panel")
        hl = QVBoxLayout(header)
        hl.setContentsMargins(theme.SP_4, theme.SP_3, theme.SP_4, theme.SP_3)
        hl.setSpacing(theme.SP_2)

        badge_row = QHBoxLayout()
        badge_row.setSpacing(theme.SP_2)
        self._sev_badge = Badge("Informational", "info")
        self._id_badge = Badge("—", "neutral")
        self._rule_badge = Badge("Rule: N/A", "neutral")
        self._status_badge = Badge("Potential", "neutral")
        self._context_badge = Badge("Static Analysis", "neutral")
        badge_row.addWidget(self._sev_badge)
        badge_row.addWidget(self._id_badge)
        badge_row.addWidget(self._rule_badge)
        badge_row.addWidget(self._status_badge)
        badge_row.addWidget(self._context_badge)
        badge_row.addStretch(1)
        hl.addLayout(badge_row)

        self._title_label = _make_plain_label(
            "Finding Details", object_name="PageTitle", word_wrap=True, selectable=True,
        )
        hl.addWidget(self._title_label)
        root.addWidget(header)

        # Main tabbed workspace (Overview & Impact | Remediation Guide | Learning Mode)
        self._tabs = MotionTabs()
        self._tabs.currentChanged.connect(self._on_reader_position_changed)
        root.addWidget(self._tabs, 1)

        # --- Tab 1: Overview & Impact ---
        overview_scroll = QScrollArea()
        overview_scroll.setWidgetResizable(True)
        overview_scroll.setFrameShape(QFrame.Shape.NoFrame)
        overview_scroll.verticalScrollBar().valueChanged.connect(self._on_reader_position_changed)
        self._scroll_areas.append(overview_scroll)
        self._tabs.addTab(overview_scroll, "Overview & Impact")

        body_widget = QWidget()
        body_widget.setObjectName("Canvas")
        overview_scroll.setWidget(body_widget)

        body = QVBoxLayout(body_widget)
        body.setContentsMargins(0, theme.SP_2, theme.SP_1, 0)
        body.setSpacing(theme.SP_3)

        # Metadata card
        meta_panel = QFrame()
        meta_panel.setObjectName("Panel")
        grid = QGridLayout(meta_panel)
        grid.setContentsMargins(theme.SP_4, theme.SP_3, theme.SP_4, theme.SP_3)
        grid.setHorizontalSpacing(theme.SP_4)
        grid.setVerticalSpacing(theme.SP_2)

        self._meta_labels: dict[str, QLabel] = {}
        meta_fields = [
            ("Rule ID", "rule_id", False),
            ("Finding ID", "id", True),
            ("Affected File", "affected_file", True),
            ("Line Number", "line_number", True),
            ("Confidence", "confidence", False),
            ("Proof Level", "proof_level", False),
            ("Status", "status", False),
            ("Analyzer", "analyzer", False),
            ("Analysis Context", "analysis_context", False),
            ("Standards", "standards", False),
        ]
        for row_idx, (caption, key, is_mono) in enumerate(meta_fields):
            cap = _make_plain_label(caption, object_name="Muted")
            val = _make_plain_label(
                "—",
                object_name="Mono" if is_mono else None,
                word_wrap=True,
                selectable=True,
            )
            self._meta_labels[key] = val
            grid.addWidget(cap, row_idx, 0, Qt.AlignmentFlag.AlignTop)
            grid.addWidget(val, row_idx, 1)
        grid.setColumnStretch(1, 1)
        body.addWidget(meta_panel)

        # Beginner-friendly + Technical cards
        self._simple_label = self._add_text_card(body, "Simple Explanation (Beginner-Friendly)")
        self._why_label = self._add_text_card(body, "Why This Issue Matters")
        self._confidence_note_label = self._add_text_card(body, "Confidence & Verification Note")
        self._desc_label = self._add_text_card(body, "Description")
        self._snippet_hdr, self._snippet_edit = self._add_code_card(
            body, "Code Snippet", wrap_mode=QPlainTextEdit.LineWrapMode.NoWrap,
        )
        self._snippet_highlighter = CodeSyntaxHighlighter(self._snippet_edit.document())
        self._evidence_hdr, self._evidence_edit = self._add_code_card(
            body, "Evidence", wrap_mode=QPlainTextEdit.LineWrapMode.WidgetWidth,
        )
        self._impact_label = self._add_text_card(body, "Impact")
        self._remediation_label = self._add_text_card(body, "Remediation")
        self._context_limitation_label = self._add_text_card(body, "Analysis Scope & Limitations")
        body.addStretch(1)

        # --- Tab 2: Remediation Guide ---
        rem_scroll = QScrollArea()
        rem_scroll.setWidgetResizable(True)
        rem_scroll.setFrameShape(QFrame.Shape.NoFrame)
        rem_scroll.verticalScrollBar().valueChanged.connect(self._on_reader_position_changed)
        self._scroll_areas.append(rem_scroll)
        self._tabs.addTab(rem_scroll, "Remediation Guide")

        rem_widget = QWidget()
        rem_widget.setObjectName("Canvas")
        rem_scroll.setWidget(rem_widget)
        rem_body = QVBoxLayout(rem_widget)
        rem_body.setContentsMargins(0, theme.SP_2, theme.SP_1, 0)
        rem_body.setSpacing(theme.SP_3)

        self._rem_root_cause_label = self._add_text_card(rem_body, "Root Cause")
        self._rem_why_unsafe_label = self._add_text_card(rem_body, "Why Current Implementation Is Unsafe")
        self._rem_steps_label = self._add_text_card(rem_body, "Step-by-Step Fix Instructions")
        self._rem_where_label = self._add_text_card(rem_body, "Where to Apply the Fix")
        self._rem_example_hdr, self._rem_example_edit = self._add_code_card(
            rem_body, "Safe Corrected Code Example", wrap_mode=QPlainTextEdit.LineWrapMode.NoWrap,
        )
        self._rem_example_highlighter = CodeSyntaxHighlighter(self._rem_example_edit.document())
        self._rem_validate_label = self._add_text_card(rem_body, "How to Validate the Fix")
        self._rem_note_label = self._add_text_card(rem_body, "Safety Notice")
        rem_body.addStretch(1)

        # --- Tab 3: Security Learning Mode ---
        learn_scroll = QScrollArea()
        learn_scroll.setWidgetResizable(True)
        learn_scroll.setFrameShape(QFrame.Shape.NoFrame)
        learn_scroll.verticalScrollBar().valueChanged.connect(self._on_reader_position_changed)
        self._scroll_areas.append(learn_scroll)
        self._tabs.addTab(learn_scroll, "Learning Mode")

        learn_widget = QWidget()
        learn_widget.setObjectName("Canvas")
        learn_scroll.setWidget(learn_widget)
        learn_body = QVBoxLayout(learn_widget)
        learn_body.setContentsMargins(0, theme.SP_2, theme.SP_1, 0)
        learn_body.setSpacing(theme.SP_3)

        self._learn_what_label = self._add_text_card(learn_body, "1. What Is This Security Issue?")
        self._learn_why_label = self._add_text_card(learn_body, "2. Why Does It Happen?")
        self._learn_impact_label = self._add_text_card(learn_body, "3. How Could It Affect the Project?")
        self._learn_prevent_label = self._add_text_card(learn_body, "4. How Can a Developer Prevent It?")
        self._learn_takeaway_label = self._add_text_card(learn_body, "5. Key Takeaway")
        learn_body.addStretch(1)

        # Footer buttons
        footer = QHBoxLayout()
        self._btn_open_remediation = Button("Open in Remediation Center", "default", "report")
        self._btn_open_remediation.setToolTip("Track remediation status and verification for this finding")
        self._btn_open_remediation.clicked.connect(self._on_open_remediation_clicked)
        footer.addWidget(self._btn_open_remediation)
        footer.addStretch(1)
        self._btn_close = Button("Close", "primary")
        self._btn_close.setToolTip("Close details (Esc)")
        self._btn_close.clicked.connect(self.close)
        footer.addWidget(self._btn_close)
        root.addLayout(footer)

    def _on_open_remediation_clicked(self) -> None:
        if isinstance(self._finding, dict):
            self.remediation_requested.emit(self._finding)
            self.close()

    def _add_text_card(self, parent_layout: QVBoxLayout, title: str) -> QLabel:
        card = QFrame()
        card.setObjectName("Panel")
        layout = QVBoxLayout(card)
        layout.setContentsMargins(theme.SP_4, theme.SP_3, theme.SP_4, theme.SP_3)
        layout.setSpacing(theme.SP_1)

        hdr = _make_plain_label(title, object_name="PanelTitle")
        content = _make_plain_label("", word_wrap=True, selectable=True)
        layout.addWidget(hdr)
        layout.addWidget(content)
        parent_layout.addWidget(card)
        return content

    def _add_code_card(
        self,
        parent_layout: QVBoxLayout,
        title: str,
        wrap_mode: QPlainTextEdit.LineWrapMode,
    ) -> tuple[QLabel, QPlainTextEdit]:
        card = QFrame()
        card.setObjectName("Panel")
        layout = QVBoxLayout(card)
        layout.setContentsMargins(theme.SP_4, theme.SP_3, theme.SP_4, theme.SP_3)
        layout.setSpacing(theme.SP_2)

        hdr = _make_plain_label(title, object_name="PanelTitle")
        editor = QPlainTextEdit()
        editor.setReadOnly(True)
        editor.setLineWrapMode(wrap_mode)
        editor.setMinimumHeight(84)
        editor.setMaximumHeight(160)
        layout.addWidget(hdr)
        layout.addWidget(editor)
        parent_layout.addWidget(card)
        return hdr, editor

    def current_page_index(self) -> int:
        """Return the active reader tab/page index (0-based)."""
        return self._tabs.currentIndex()

    def _on_reader_position_changed(self, *_args) -> None:
        if self._restoring_position or not self._scan_id:
            return
        scrolls = [sa.verticalScrollBar().value() for sa in self._scroll_areas]
        self._scan_positions[self._scan_id] = (self._tabs.currentIndex(), scrolls)

    def reset_reader_position(self) -> None:
        """Reset reader page index and scrollbars to the first page."""
        self._restoring_position = True
        try:
            self._tabs.setCurrentIndex(0)
            for sa in self._scroll_areas:
                sa.verticalScrollBar().setValue(0)
                sa.horizontalScrollBar().setValue(0)
        finally:
            self._restoring_position = False

    def set_scan_context(self, scan_id: str | None, *, preserve_existing: bool = True) -> None:
        """Associate reader navigation state with a specific scan/report ID."""
        if self._scan_id and not self._restoring_position:
            self._on_reader_position_changed()

        self._scan_id = str(scan_id) if scan_id else None
        if not self._scan_id or not preserve_existing or self._scan_id not in self._scan_positions:
            self.reset_reader_position()
            if self._scan_id:
                self._scan_positions[self._scan_id] = (0, [0] * len(self._scroll_areas))
            return

        tab_idx, scrolls = self._scan_positions[self._scan_id]
        self._restoring_position = True
        try:
            if 0 <= tab_idx < self._tabs.count():
                self._tabs.setCurrentIndex(tab_idx)
            else:
                self._tabs.setCurrentIndex(0)
            for idx, sa in enumerate(self._scroll_areas):
                val = scrolls[idx] if idx < len(scrolls) else 0
                sa.verticalScrollBar().setValue(val)
        finally:
            self._restoring_position = False

    def set_finding(self, finding: dict | None, *, scan_id: str | None = None) -> None:
        """Populate every detail field from `finding`, gracefully handling omissions."""
        if scan_id is not None and str(scan_id) != (self._scan_id or ""):
            self.set_scan_context(str(scan_id), preserve_existing=True)
        data = finding if isinstance(finding, dict) else {}
        self._finding = data

        finding_id = _clean_text(data.get("id"), "N/A")
        rule_id = _clean_text(data.get("rule_id"), "Not specified")
        title = _clean_text(data.get("title"), "Untitled Finding")
        severity = _clean_text(data.get("severity"), "Informational")
        confidence = _clean_text(data.get("confidence"), "Not specified")
        status = _clean_text(data.get("status"), "Not specified")
        analyzer = _clean_text(data.get("analyzer"), "Not specified")
        affected_file = _clean_text(data.get("affected_file"), "Not specified")
        proof_level = _clean_text(data.get("proof_level"), "Not specified")

        raw_line = data.get("line_number")
        if isinstance(raw_line, int) and not isinstance(raw_line, bool) and raw_line > 0:
            line_number = str(raw_line)
        else:
            line_text = _clean_text(raw_line, "")
            line_number = line_text if line_text and line_text != "0" else "N/A"

        description = _clean_text(data.get("description"), "No description provided.")
        raw_snippet = _clean_text(data.get("code_snippet"), "")
        snippet = redact_secrets(raw_snippet) if raw_snippet else "No code snippet available."
        raw_evidence = _clean_text(data.get("evidence"), "")
        evidence = redact_secrets(raw_evidence) if raw_evidence else "No evidence captured."
        impact = _clean_text(data.get("impact"), "Not specified.")
        remediation = _clean_text(data.get("remediation"), "Not specified.")

        enriched = enrich_finding(data)
        smart_rem = build_smart_remediation(data)
        learn = build_learning_module(data)

        self.setWindowTitle(
            f"Finding Details — {finding_id}" if finding_id != "N/A" else "Finding Details"
        )

        sev_level = _SEVERITY_BADGE_LEVELS.get(severity, "info")
        self._sev_badge.setText(severity)
        self._sev_badge.set_level(sev_level)

        self._id_badge.setText(f"ID: {finding_id}")
        self._rule_badge.setText(
            f"Rule: {rule_id}" if rule_id != "Not specified" else "Rule: N/A"
        )
        self._status_badge.setText(status)
        self._status_badge.set_level(
            "warn" if is_finding_false_positive(data) else "neutral"
        )
        self._context_badge.setText(str(enriched.get("analysis_context_label") or "Static Analysis"))

        self._title_label.setText(title)

        self._meta_labels["rule_id"].setText(rule_id)
        self._meta_labels["id"].setText(finding_id)
        self._meta_labels["affected_file"].setText(affected_file)
        self._meta_labels["line_number"].setText(line_number)
        self._meta_labels["confidence"].setText(confidence)
        self._meta_labels["proof_level"].setText(proof_level)
        self._meta_labels["status"].setText(status)
        self._meta_labels["analyzer"].setText(analyzer)
        self._meta_labels["analysis_context"].setText(str(enriched.get("analysis_context_label") or "Static Analysis"))
        standards = enriched.get("security_standards") or []
        self._meta_labels["standards"].setText(", ".join(str(s) for s in standards) if standards else "N/A")

        lang = detect_language_from_filename(affected_file) if raw_snippet else "plain"
        if raw_snippet and lang != "plain":
            self._snippet_hdr.setText(f"Code Snippet ({language_display_name(lang)})")
        else:
            self._snippet_hdr.setText("Code Snippet")
        self._snippet_edit.setPlainText(snippet)
        self._snippet_highlighter.set_language(lang)

        self._simple_label.setText(str(enriched.get("simple_explanation") or "—"))
        self._why_label.setText(str(enriched.get("why_it_matters") or "—"))
        self._confidence_note_label.setText(str(enriched.get("confidence_note") or "—"))
        self._desc_label.setText(description)
        self._evidence_edit.setPlainText(evidence)
        self._impact_label.setText(impact)
        self._remediation_label.setText(remediation)
        self._context_limitation_label.setText(str(enriched.get("context_limitation") or ""))

        # Populate Remediation Guide tab
        self._rem_root_cause_label.setText(str(smart_rem.get("root_cause") or "—"))
        self._rem_why_unsafe_label.setText(str(smart_rem.get("why_unsafe") or "—"))
        steps = smart_rem.get("steps") or []
        self._rem_steps_label.setText("\n".join(f"{i + 1}. {s}" for i, s in enumerate(steps)) if steps else "—")
        self._rem_where_label.setText(str(smart_rem.get("where_to_apply") or "—"))
        ex_lang = str(smart_rem.get("example_language") or "python")
        self._rem_example_hdr.setText(f"Safe Corrected Code Example ({language_display_name(ex_lang)})")
        self._rem_example_edit.setPlainText(str(smart_rem.get("safe_code_example") or ""))
        self._rem_example_highlighter.set_language(ex_lang)
        val_steps = smart_rem.get("how_to_validate") or []
        self._rem_validate_label.setText("\n".join(f"• {v}" for v in val_steps) if val_steps else "—")
        self._rem_note_label.setText(str(smart_rem.get("secure_coding_notes") or ""))

        # Populate Learning Mode tab
        def _fmt_dual(d: dict) -> str:
            return f"Simple: {d.get('simple', '')}\n\nTechnical: {d.get('technical', '')}"

        self._learn_what_label.setText(_fmt_dual(learn.get("what_is_it") or {}))
        self._learn_why_label.setText(_fmt_dual(learn.get("why_does_it_happen") or {}))
        self._learn_impact_label.setText(_fmt_dual(learn.get("project_impact") or {}))
        self._learn_prevent_label.setText(_fmt_dual(learn.get("how_to_prevent") or {}))
        self._learn_takeaway_label.setText(str(learn.get("key_takeaway") or "—"))

    @property
    def current_finding(self) -> dict | None:
        return self._finding

    def keyPressEvent(self, event: QKeyEvent) -> None:
        if event.key() == Qt.Key.Key_Escape:
            self.close()
            event.accept()
            return
        super().keyPressEvent(event)

