"""Central design tokens and global Qt stylesheet for APK Hunter."""
from pathlib import Path
from string import Template

from PySide6.QtGui import QFontDatabase, QGuiApplication

from app.core.app_paths import get_resource_root

BASE_DIR = get_resource_root()
FONT_DIR = BASE_DIR / "assets" / "fonts"

# ---- Deep-space navy & obsidian cyber command surface hierarchy ----
GRAY_0 = "#050912"  # deep-space navy canvas
GRAY_1 = "#0A111F"  # obsidian/navy holographic panels, sidebar
GRAY_2 = "#111B2E"  # raised interactive surfaces, inputs
GRAY_3 = "#1B2A42"  # fine technical grid borders
GRAY_4 = "#284066"  # strong structural borders
GRAY_5 = "#A0B5D0"  # muted slate-blue secondary text
GRAY_6 = "#E8F1FF"  # crisp primary text

# ---- Primary & Secondary Cyber Accents ----
ACCENT = "#00D4FF"        # Electric Cyan
ACCENT_HOVER = "#47ECFF"
ACCENT_ON = "#04121D"     # dark text on cyan background
NEON_BLUE = "#3B82F6"     # Secondary Neon Blue
NEON_BLUE_HOVER = "#60A5FA"
CYAN_TINT = "#0D2438"     # Restrained cyan holographic tint

# ---- Reduced motion preference (runtime + settings) ----
_REDUCED_MOTION: bool = False


def is_reduced_motion() -> bool:
    if _REDUCED_MOTION:
        return True
    if QGuiApplication.instance() is None:
        return False
    hints = QGuiApplication.styleHints()
    return hints.accessibility().motionPreference().name == "ReducedMotion"


def set_reduced_motion(enabled: bool) -> None:
    global _REDUCED_MOTION
    _REDUCED_MOTION = bool(enabled)

# ---- Semantic ----
RED = "#FF4D4F"       # Critical threats
RED_DIM = "#B83236"
ORANGE = "#FF8C2B"    # High severity
AMBER = "#F5A623"     # Secondary accent / Medium severity
GREEN = "#2ED573"     # Safe / Verified / Success
CYAN = ACCENT

# ---- Type scale (px) ----
FS_CAPTION = 12
FS_BODY = 14
FS_LEAD = 16
FS_TITLE = 20
FS_PAGE = 24

# ---- Spacing (px) ----
SP_1, SP_2, SP_3, SP_4, SP_6, SP_8 = 4, 8, 12, 16, 24, 32

# ---- Radius (px) ----
RADIUS_CONTROL = 8
RADIUS_PANEL = 12

# ---- Fonts (resolved at runtime by load_fonts) ----
FONT_SANS = "Segoe UI"
FONT_MONO = "Consolas"

STATUS_COLORS = {
    "ok": GREEN,
    "warn": AMBER,
    "error": RED,
    "busy": ACCENT,
    "idle": GRAY_5,
    "neutral": GRAY_5,
}

SEVERITY_COLORS = {
    "critical": RED,
    "high": ORANGE,
    "medium": AMBER,
    "low": "#4DA6FF",
    "info": GRAY_5,
}


def _pick(available, candidates):
    for name in candidates:
        if name in available:
            return name
    return candidates[-1]


def load_fonts():
    """Load bundled IBM Plex fonts (if present) and pick the best available."""
    global FONT_SANS, FONT_MONO

    if FONT_DIR.is_dir():
        for font_file in FONT_DIR.glob("*.ttf"):
            QFontDatabase.addApplicationFont(str(font_file))

    available = set(QFontDatabase.families())
    FONT_SANS = _pick(available, ["IBM Plex Sans", "Segoe UI", "Arial"])
    FONT_MONO = _pick(
        available,
        ["IBM Plex Mono", "Cascadia Mono", "Consolas", "Courier New"],
    )


_BASE_CSS = """
QWidget {
    background: transparent;
    color: $GRAY_6;
    font-family: "$FONT_SANS";
    font-size: ${FS_BODY}px;
}
QMainWindow, QDialog, QMessageBox { background: $GRAY_0; }
QWidget#Canvas { background: $GRAY_0; }
QScrollArea { background: $GRAY_0; border: none; }
QToolTip {
    background: $GRAY_2; color: $GRAY_6;
    border: 1px solid $GRAY_4; padding: 4px 8px;
}

QFrame#Sidebar {
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #0C192C, stop:1 #070E1A);
    border-right: 1px solid $GRAY_3;
}
QFrame#TopBar {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #070E1C, stop:1 #0A1324);
    border-bottom: 1px solid $GRAY_3;
}
QFrame#Panel {
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #0E1A2D, stop:1 #0A1322);
    border: 1px solid $GRAY_3;
    border-top: 1px solid $GRAY_4;
    border-radius: ${RADIUS_PANEL}px;
}
QFrame#Panel[dragActive="true"] {
    border: 1px solid $ACCENT;
    background: $CYAN_TINT;
}
QFrame#HolographicCard, QFrame#RadarPanel {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:1, stop:0 #0B253B, stop:1 #0B162A);
    border: 1px solid $GRAY_4;
    border-radius: ${RADIUS_PANEL}px;
}
QLabel#SectionHeader {
    color: $GRAY_5;
    font-size: 10px;
    font-weight: 700;
    letter-spacing: 1px;
    padding: 6px 8px 2px 8px;
}
QFrame#Toast {
    background: $GRAY_2;
    border: 1px solid $GRAY_4;
    border-radius: ${RADIUS_CONTROL}px;
}
QFrame#Toast[level="success"], QFrame#Toast[level="ok"] { border-left: 3px solid $GREEN; }
QFrame#Toast[level="warning"], QFrame#Toast[level="warn"] { border-left: 3px solid $AMBER; }
QFrame#Toast[level="error"] { border-left: 3px solid $RED; }
QFrame#Toast[level="info"] { border-left: 3px solid $ACCENT; }
QLabel#ToastLabel { color: $GRAY_6; font-size: ${FS_CAPTION}px; }
QPushButton#ToastAction {
    color: $ACCENT; font-size: ${FS_CAPTION}px;
    padding: 2px 6px; border: none; background: transparent;
    min-height: 0px;
}
QPushButton#ToastAction:hover { color: $ACCENT_HOVER; background: transparent; }
QPushButton#ToastClose {
    color: $GRAY_5; font-size: 11px;
    border: none; background: transparent;
    padding: 0px; min-height: 0px;
}
QPushButton#ToastClose:hover { color: $GRAY_6; background: $GRAY_3; }
QFrame#Divider { background: $GRAY_3; min-height: 1px; max-height: 1px; border: none; }
QFrame#EmptyState {
    background: qlineargradient(x1:0,y1:0,x2:1,y2:1,stop:0 #0B1B2D,stop:1 #091321);
    border: 1px dashed $GRAY_4;
    border-radius: ${RADIUS_PANEL}px;
}
QFrame#EmptyState[dropTarget="true"] {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #0A2034, stop:1 #0A192E);
    border: 1px dashed #33748D;
}
QFrame#EmptyState[dropTarget="active"] { border: 2px solid $ACCENT; background: $CYAN_TINT; }
QFrame#MetricTile { background: transparent; border: none; }
QFrame#MetricTile[divider="true"] { border-left: 1px solid $GRAY_3; }
QFrame#MetricTile[clickable="true"] {
    background: $GRAY_2;
    border: 1px solid $GRAY_3;
    border-radius: ${RADIUS_CONTROL}px;
}
QFrame#MetricTile[clickable="true"]:hover { border-color: $ACCENT; }

QLabel#PageIcon {
    background: $CYAN_TINT; border: 1px solid #1C4F68; border-radius: 9px;
}
QLabel#PageTitle {
    font-size: ${FS_TITLE}px; font-weight: 700;
    background: qlineargradient(x1:0,y1:0,x2:1,y2:0,stop:0 #102940,stop:1 transparent);
    padding: 5px 12px;
    border-left: 3px solid $ACCENT;
    border-radius: 3px;
}
QFrame#TopBar QLabel#PageTitle { padding: 0; border: none; background: transparent; }
QFrame#MetricTile[summaryTile="true"] {
    background: qlineargradient(x1:0,y1:0,x2:1,y2:1,stop:0 #10283E,stop:1 #0B1627);
    border: 1px solid #213A54; border-radius: 9px;
}
QFrame#MetricTile[summaryTile="true"] QLabel#Metric { color: $ACCENT_HOVER; }
QPushButton[variant="section"] {
    color: $GRAY_5; background: $GRAY_1; border: 1px solid $GRAY_3;
    padding: 7px 8px; font-size: 13px; font-weight: 600;
}
QPushButton[variant="section"]:hover { background: $GRAY_2; color: $GRAY_6; }
QPushButton[variant="section"]:checked {
    color: $ACCENT_HOVER; background: #103047; border: 1px solid #256280;
    border-bottom: 2px solid $ACCENT;
}
QPushButton[variant="section"]:focus { border-color: $ACCENT; }
QLabel#PanelTitle { font-size: 15px; font-weight: 600; }
QLabel#Brand { font-size: 19px; font-weight: 700; }
QLabel#Muted { color: $GRAY_5; font-size: ${FS_CAPTION}px; }
QLabel#Metric { font-size: ${FS_PAGE}px; font-weight: 600; }
QLabel#Mono {
    font-family: "$FONT_MONO";
    font-size: ${FS_CAPTION}px;
    color: $GRAY_6;
}
QLabel[badge="true"] {
    padding: 1px 6px;
    border-radius: ${RADIUS_CONTROL}px;
    font-size: ${FS_CAPTION}px;
}

QPushButton {
    background: $GRAY_2; color: $GRAY_6;
    border: 1px solid $GRAY_4;
    border-radius: ${RADIUS_CONTROL}px;
    padding: 6px 12px;
    min-height: 18px;
}
QPushButton:hover { background: $GRAY_3; }
QPushButton:pressed { background: $GRAY_4; border-color: $GRAY_5; }
QPushButton:checked {
    background: $GRAY_3; color: $ACCENT; border-color: $ACCENT; font-weight: 600;
}
QPushButton[variant="primary"] {
    background: $ACCENT; color: $ACCENT_ON;
    border: 1px solid $ACCENT; font-weight: 600;
}
QPushButton[variant="primary"]:hover {
    background: $ACCENT_HOVER; border-color: $ACCENT_HOVER;
}
QPushButton[variant="primary"]:pressed {
    background: #00A8CC; border-color: #00A8CC;
}
QPushButton[variant="danger"], QPushButton[variant="destructive"] {
    background: transparent; color: $RED;
    border: 1px solid $RED_DIM; font-weight: 600;
}
QPushButton[variant="danger"]:hover, QPushButton[variant="destructive"]:hover {
    background: $RED_DIM; color: $GRAY_6; border-color: $RED;
}
QPushButton[variant="danger"]:pressed, QPushButton[variant="destructive"]:pressed {
    background: $RED; color: $GRAY_6; border-color: $RED;
}
QPushButton[variant="danger"]:disabled, QPushButton[variant="destructive"]:disabled {
    background: $GRAY_1; color: #7288A5; border-color: $GRAY_3;
}
QPushButton[variant="secondary"] {
    background: $GRAY_2; color: $ACCENT;
    border: 1px solid $GRAY_4; font-weight: 600;
}
QPushButton[variant="secondary"]:hover {
    background: $CYAN_TINT; border-color: $ACCENT;
}
QPushButton[variant="ghost"] {
    background: transparent; border-color: transparent; color: $GRAY_5;
}
QPushButton[variant="ghost"]:hover { background: $GRAY_2; color: $GRAY_6; }
QPushButton[variant="ghost"]:pressed { background: $GRAY_3; color: $GRAY_6; }
QPushButton[variant="nav"] {
    background: transparent; border: 1px solid transparent;
    color: $GRAY_5; text-align: left; padding: 7px 11px;
}
QPushButton[variant="nav"]:hover { background: $GRAY_2; color: $GRAY_6; }
QPushButton[variant="nav"]:pressed { background: $GRAY_3; color: $GRAY_6; }
QPushButton[variant="nav"]:checked {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #103751, stop:1 #0C2238);
    color: $ACCENT_HOVER;
    border-color: #225273;
    border-left: 3px solid $ACCENT;
    font-weight: 600;
}
QPushButton:disabled {
    background: $GRAY_1; color: #7288A5; border-color: $GRAY_3;
}
QPushButton[variant="nav"]:focus { border: 1px solid $ACCENT; }
QPushButton[variant="primary"]:disabled {
    background: $GRAY_2; color: $GRAY_5; border-color: $GRAY_3;
}
QPushButton[variant="ghost"]:disabled {
    background: transparent; border-color: transparent; color: #778CA9;
}
QPushButton:focus { border: 1px solid $ACCENT; }
QDialogButtonBox QPushButton { min-width: 76px; }

QProgressBar {
    background: $GRAY_3; border: none; border-radius: 3px;
    min-height: 6px; max-height: 6px;
}
QProgressBar::chunk { background: $ACCENT; border-radius: 3px; }

QTableWidget, QTableView, QTreeWidget, QTreeView {
    background: $GRAY_1;
    alternate-background-color: $GRAY_2;
    border: 1px solid $GRAY_3;
    border-radius: ${RADIUS_PANEL}px;
    selection-background-color: $GRAY_3;
    selection-color: $GRAY_6;
    outline: none;
}
QTableWidget:focus, QTableView:focus, QTreeWidget:focus, QTreeView:focus {
    border-color: $ACCENT;
}
QTableWidget::item, QTableView::item, QTreeWidget::item, QTreeView::item {
    padding: 2px 8px;
    border-bottom: 1px solid $GRAY_3;
}
QTableView::item:hover, QTreeView::item:hover, QListWidget::item:hover {
    background: #122C43;
}
QTableView::item:selected, QTreeView::item:selected {
    background: #13405A; color: $GRAY_6;
}
QHeaderView::section {
    background: #102438; color: #B4D8EA; font-weight: 600;
    padding: 8px; border: none; border-bottom: 1px solid $GRAY_3;
    font-size: ${FS_CAPTION}px;
}

QTabWidget::pane {
    border: 1px solid $GRAY_3;
    border-radius: ${RADIUS_CONTROL}px;
    background: $GRAY_1;
    padding: 6px;
}
QTabBar::tab {
    background: $GRAY_2;
    color: $GRAY_5;
    border: 1px solid $GRAY_3;
    border-bottom: none;
    border-top-left-radius: ${RADIUS_CONTROL}px;
    border-top-right-radius: ${RADIUS_CONTROL}px;
    padding: 6px 14px;
    margin-right: 4px;
}
QTabBar::tab:focus { border-color: $ACCENT; }
QTabBar::tab:hover { color: $GRAY_6; background: $GRAY_3; }
QTabBar::tab:selected {
    background: qlineargradient(x1:0,y1:0,x2:0,y2:1,stop:0 #103751,stop:1 $CYAN_TINT);
    border-color: #225273;
    color: $ACCENT;
    border-bottom: 2px solid transparent;
    font-weight: 600;
}

QMenu {
    background: $GRAY_2;
    color: $GRAY_6;
    border: 1px solid $GRAY_4;
    border-radius: ${RADIUS_CONTROL}px;
    padding: 4px;
}
QMenu::item {
    padding: 6px 14px;
    border-radius: 4px;
}
QMenu::item:selected {
    background: $GRAY_3;
    color: $ACCENT;
}
QMenu::item:disabled {
    color: #778CA9;
}
QMenu::separator {
    height: 1px;
    background: $GRAY_3;
    margin: 4px 6px;
}

QLineEdit {
    background: $GRAY_2;
    color: $GRAY_6;
    border: 1px solid $GRAY_4;
    border-radius: ${RADIUS_CONTROL}px;
    padding: 6px 10px;
    selection-background-color: $ACCENT;
    selection-color: $ACCENT_ON;
}
QLineEdit:focus { border-color: $ACCENT; }
QLineEdit:disabled {
    background: $GRAY_1;
    color: #778CA9;
    border-color: $GRAY_3;
}

QPlainTextEdit, QTextEdit {
    background: $GRAY_0;
    color: $GRAY_6;
    border: 1px solid $GRAY_3;
    border-radius: ${RADIUS_CONTROL}px;
    padding: 8px;
    font-family: "$FONT_MONO";
    font-size: ${FS_CAPTION}px;
    selection-background-color: #154663;
    selection-color: $GRAY_6;
}
QPlainTextEdit:focus, QTextEdit:focus { border-color: $ACCENT; }

QScrollBar:vertical { background: transparent; width: 10px; margin: 0; }
QScrollBar::handle:vertical {
    background: $GRAY_4; border-radius: 5px; min-height: 24px;
}
QScrollBar::handle:vertical:hover { background: $GRAY_5; }
QScrollBar:horizontal { background: transparent; height: 10px; margin: 0; }
QScrollBar::handle:horizontal {
    background: $GRAY_4; border-radius: 5px; min-width: 24px;
}
QScrollBar::handle:horizontal:hover { background: $GRAY_5; }
QScrollBar::add-line, QScrollBar::sub-line { width: 0; height: 0; }
QScrollBar::add-page, QScrollBar::sub-page { background: transparent; }

QGroupBox {
    background: $GRAY_1;
    border: 1px solid $GRAY_3;
    border-radius: ${RADIUS_PANEL}px;
    margin-top: 10px;
    padding: 14px 12px 12px 12px;
    font-weight: 600;
}
QGroupBox::title {
    font-weight: 600;
    subcontrol-origin: margin;
    subcontrol-position: top left;
    left: 10px;
    padding: 0 6px;
    color: $ACCENT_HOVER;
    font-size: ${FS_CAPTION}px;
    background: $GRAY_1;
}

QListWidget {
    background: $GRAY_2; border: 1px solid $GRAY_3;
    border-radius: ${RADIUS_CONTROL}px; outline: none; padding: 4px;
}
QListWidget::item {
    padding: 6px 10px; border-radius: 4px; color: $GRAY_6;
}
QListWidget::item:selected {
    background: #103751; color: $ACCENT_HOVER; border-left: 2px solid $ACCENT;
}
QDateTimeEdit, QComboBox, QSpinBox {
    background: $GRAY_2; border: 1px solid $GRAY_4;
    border-radius: ${RADIUS_CONTROL}px; padding: 5px 10px; color: $GRAY_6;
    min-height: 20px;
}
QComboBox:hover, QSpinBox:hover { border-color: $GRAY_5; }
QDateTimeEdit:focus, QComboBox:focus, QSpinBox:focus { border-color: $ACCENT; }
QComboBox:disabled, QSpinBox:disabled {
    background: $GRAY_1; color: #7288A5; border-color: $GRAY_3;
}
QComboBox::drop-down {
    border: none; width: 20px;
}
QComboBox QAbstractItemView {
    background: $GRAY_2; border: 1px solid $GRAY_4;
    selection-background-color: $GRAY_3; color: $GRAY_6;
    outline: none;
}
QCheckBox { color: $GRAY_6; spacing: 8px; }
QCheckBox::indicator {
    width: 16px; height: 16px;
    border: 1px solid $GRAY_4;
    border-radius: 4px;
    background: $GRAY_2;
}
QCheckBox::indicator:hover { border-color: $ACCENT; }
QCheckBox::indicator:checked {
    background: $ACCENT;
    border-color: $ACCENT;
}
QCheckBox::indicator:disabled {
    background: $GRAY_1;
    border-color: $GRAY_3;
}
QRadioButton { color: $GRAY_6; spacing: 8px; }
QRadioButton::indicator {
    width: 15px; height: 15px;
    border: 1px solid $GRAY_4;
    border-radius: 8px;
    background: $GRAY_2;
}
QRadioButton::indicator:hover { border-color: $ACCENT; }
QRadioButton::indicator:checked {
    background: $ACCENT;
    border: 3px solid $GRAY_2;
}
QSplitter::handle {
    background: $GRAY_3;
    width: 2px;
    height: 2px;
}
QSplitter::handle:hover {
    background: $ACCENT;
}
"""


def build_stylesheet():
    tokens = {k: v for k, v in globals().items() if k.isupper()}
    css = Template(_BASE_CSS).substitute(tokens)

    for level, color in STATUS_COLORS.items():
        css += (
            f'\nQLabel#Dot[level="{level}"] '
            f"{{ background: {color}; border-radius: 4px; }}"
            f'\nQLabel[badge="true"][level="{level}"] '
            f"{{ color: {color}; border: 1px solid {color}; }}"
            f'\nQLabel[notice="true"][level="{level}"] '
            f"{{ color: {color}; }}"
        )

    for level, color in SEVERITY_COLORS.items():
        badge_text = GRAY_5 if level == "info" else color
        css += (
            f'\nQProgressBar[level="{level}"]::chunk '
            f"{{ background: {color}; }}"
            f'\nQLabel[badge="true"][level="{level}"] '
            f"{{ color: {badge_text}; border: 1px solid {color}; }}"
        )

    return css