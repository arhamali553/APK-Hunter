"""Branded intro and slide transition inside the existing main window."""
from PySide6.QtCore import QEasingCurve, QPropertyAnimation, QRect, QTimer, Qt, Signal, QVariantAnimation
from PySide6.QtGui import QCursor, QKeySequence, QShortcut
from PySide6.QtWidgets import (
    QGraphicsOpacityEffect, QLabel, QProgressBar,
    QPushButton, QVBoxLayout, QWidget,
)

from app.core import theme
from app.gui.security_art import CircuitShield


INTRO_DURATION_MS = 2500


class WelcomePage(QWidget):
    """Play one intro animation, then wait for an explicit Continue action."""

    ready = Signal()
    continue_requested = Signal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("apkHunterWelcome")
        self.setAttribute(Qt.WA_StyledBackground, True)
        self._started = False
        self._ready = False
        self._continuing = False
        self.setStyleSheet(f"""
            QWidget#apkHunterWelcome {{
                background: {theme.GRAY_0};
                color: {theme.GRAY_6};
                font-family: "{theme.FONT_SANS}";
            }}
            QLabel {{ color: {theme.GRAY_6}; background: transparent; }}
            QLabel#introEyebrow {{ color: {theme.ACCENT}; font-size: 12px;
                                  font-weight: 600; letter-spacing: 2px; }}
            QLabel#introTitle {{ font-size: 42px; font-weight: 700; }}
            QLabel#introSubtitle {{ color: {theme.GRAY_5}; font-size: 15px; }}
            QLabel#introStatus {{ color: {theme.GRAY_5}; font-size: 12px; }}
            QProgressBar {{ background: {theme.GRAY_2}; border: 0;
                            border-radius: 2px; }}
            QProgressBar::chunk {{ background: {theme.ACCENT}; border-radius: 2px; }}
            QPushButton#introContinue {{
                background: {theme.ACCENT}; color: {theme.ACCENT_ON};
                border: 2px solid transparent; border-radius: {theme.RADIUS_CONTROL}px;
                font-size: 15px; font-weight: 600; padding: 10px 22px;
            }}
            QPushButton#introContinue:hover {{ background: {theme.ACCENT_HOVER}; }}
            QPushButton#introContinue:pressed {{ background: {theme.NEON_BLUE_HOVER}; }}
            QPushButton#introContinue:focus {{ border: 2px solid {theme.GRAY_6}; }}
        """)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(34, 26, 34, 26)
        layout.setSpacing(14)
        layout.addStretch(1)

        brand = QWidget(self)
        brand_layout = QVBoxLayout(brand)
        brand_layout.setContentsMargins(0, 0, 0, 0)
        brand_layout.setSpacing(10)
        eyebrow = QLabel("WELCOME TO", brand)
        eyebrow.setObjectName("introEyebrow")
        eyebrow.setAlignment(Qt.AlignCenter)
        brand_layout.addWidget(eyebrow)

        logo = CircuitShield(brand)
        logo.setFixedSize(330, 138)
        logo.setAccessibleName("APK Hunter shield logo")
        brand_layout.addWidget(logo, alignment=Qt.AlignHCenter)
        title = QLabel("APK HUNTER", brand)
        title.setObjectName("introTitle")
        title.setAlignment(Qt.AlignCenter)
        brand_layout.addWidget(title)
        subtitle = QLabel("Android Security Analyzer", brand)
        subtitle.setObjectName("introSubtitle")
        subtitle.setAlignment(Qt.AlignCenter)
        brand_layout.addWidget(subtitle)
        layout.addWidget(brand)

        self._opacity = QGraphicsOpacityEffect(brand)
        brand.setGraphicsEffect(self._opacity)
        self._opacity.setOpacity(0.0)
        self._fade = QPropertyAnimation(self._opacity, b"opacity", self)
        self._fade.setDuration(1000)
        self._fade.setStartValue(0.0)
        self._fade.setEndValue(1.0)
        self._fade.setEasingCurve(QEasingCurve.OutCubic)

        self.progress = QProgressBar(self)
        self.progress.setFixedSize(260, 4)
        self.progress.setRange(0, 1000)
        self.progress.setTextVisible(False)
        self.progress.setAccessibleName("Intro animation")
        layout.addWidget(self.progress, alignment=Qt.AlignHCenter)
        self._progress_animation = QPropertyAnimation(self.progress, b"value", self)
        self._progress_animation.setStartValue(0)
        self._progress_animation.setEndValue(1000)
        self._progress_animation.setDuration(INTRO_DURATION_MS)
        self._progress_animation.setEasingCurve(QEasingCurve.InOutCubic)

        self.status = QLabel("Welcome animation", self)
        self.status.setObjectName("introStatus")
        self.status.setAlignment(Qt.AlignCenter)
        layout.addWidget(self.status)

        self.continue_button = QPushButton("Continue", self)
        self.continue_button.setObjectName("introContinue")
        self.continue_button.setAccessibleName("Continue to APK Hunter")
        self.continue_button.setMinimumSize(220, 48)
        self.continue_button.setCursor(QCursor(Qt.PointingHandCursor))
        self.continue_button.setDefault(False)
        self.continue_button.setAutoDefault(False)
        policy = self.continue_button.sizePolicy()
        policy.setRetainSizeWhenHidden(True)
        self.continue_button.setSizePolicy(policy)
        self.continue_button.setEnabled(False)
        self.continue_button.hide()
        self.continue_button.clicked.connect(self._continue)
        layout.addWidget(self.continue_button, alignment=Qt.AlignHCenter)
        layout.addStretch(1)

        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.timeout.connect(self._finish_intro)
        for key in (Qt.Key_Return, Qt.Key_Enter):
            shortcut = QShortcut(QKeySequence(key), self)
            shortcut.setContext(Qt.WidgetWithChildrenShortcut)
            shortcut.activated.connect(self._continue)

    def showEvent(self, event):
        super().showEvent(event)
        if self._started:
            return
        self._started = True
        if theme.is_reduced_motion():
            self._finish_intro()
            return
        self._fade.start()
        self._progress_animation.start()
        self._timer.start(INTRO_DURATION_MS)

    def _finish_intro(self):
        if self._ready:
            return
        self._ready = True
        self._fade.stop()
        self._progress_animation.stop()
        self._opacity.setOpacity(1.0)
        self.progress.setValue(1000)
        self.status.setText("Ready to continue")
        self.continue_button.show()
        self.continue_button.setEnabled(True)
        self.continue_button.setFocus(Qt.OtherFocusReason)
        self.ready.emit()

    def _continue(self):
        if not self._ready or self._continuing:
            return
        self._continuing = True
        self.continue_button.setEnabled(False)
        self.continue_requested.emit()

    def stop_intro(self):
        self._timer.stop()
        self._fade.stop()
        self._progress_animation.stop()


SLIDE_DURATION_MS = 460


class StartupStack(QWidget):
    """The central widget of MainWindow throughout the entire startup flow.

    Both pages are children of the same window. During the transition, the
    welcome page moves left and the actual dashboard enters from the right.
    """

    completed = Signal()

    def __init__(self, window, dashboard, shortcuts):
        super().__init__(window)
        self.setObjectName("apkHunterStartupStack")
        self.setAttribute(Qt.WA_StyledBackground, True)
        self.setStyleSheet(f"QWidget#apkHunterStartupStack {{ background: {theme.GRAY_0}; }}")
        self._window = window
        self.dashboard = dashboard
        self.dashboard.setParent(self)
        self._dashboard_enabled = dashboard.isEnabled()
        self.dashboard.setEnabled(False)
        self.dashboard.hide()
        self.welcome = WelcomePage(self)
        self.welcome.continue_requested.connect(self._start_slide)
        self._shortcuts = [(shortcut, shortcut.isEnabled()) for shortcut in shortcuts]
        for shortcut, _ in self._shortcuts:
            shortcut.setEnabled(False)
        self._accept_drops = window.acceptDrops()
        window.setAcceptDrops(False)
        self._fraction = 0.0
        self.finished = False
        self._sliding = False
        self._slide = QVariantAnimation(self)
        self._slide.setDuration(SLIDE_DURATION_MS)
        self._slide.setStartValue(0.0)
        self._slide.setEndValue(1.0)
        self._slide.setEasingCurve(QEasingCurve.InOutCubic)
        self._slide.valueChanged.connect(self._position_pages)
        self._slide.finished.connect(self._finish_slide)
        self._position_pages(0.0)

    def resizeEvent(self, event):
        super().resizeEvent(event)
        self._position_pages(self._fraction)

    def _position_pages(self, fraction):
        self._fraction = float(fraction)
        width, height = self.width(), self.height()
        offset = round(width * self._fraction)
        if self.finished:
            self.dashboard.setGeometry(self.rect())
            return
        self.welcome.setGeometry(QRect(-offset, 0, width, height))
        self.dashboard.setGeometry(QRect(width - offset, 0, width, height))

    def _start_slide(self):
        if self.finished or self._sliding:
            return
        self._sliding = True
        self.welcome.stop_intro()
        if theme.is_reduced_motion():
            self._finish_slide()
            return
        self.dashboard.show()
        self.dashboard.raise_()
        self.welcome.raise_()
        self._slide.start()

    def _finish_slide(self):
        if self.finished:
            return
        self.finished = True
        self._sliding = False
        self._fraction = 1.0
        self.welcome.hide()
        self.dashboard.setGeometry(self.rect())
        self.dashboard.setEnabled(self._dashboard_enabled)
        self.dashboard.show()
        self.dashboard.raise_()
        for shortcut, enabled in self._shortcuts:
            shortcut.setEnabled(enabled)
        self._window.setAcceptDrops(self._accept_drops)
        self.dashboard.setFocus(Qt.OtherFocusReason)
        self.completed.emit()


def install_welcome(window):
    """Wrap the existing dashboard without creating a second top-level window."""
    shortcuts = window.findChildren(QShortcut)
    dashboard = window.takeCentralWidget()
    stack = StartupStack(window, dashboard, shortcuts)
    window.setCentralWidget(stack)
    return stack
