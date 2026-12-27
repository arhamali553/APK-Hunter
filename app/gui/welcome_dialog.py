"""Branded, non-blocking welcome screen shown before the main window."""
from PySide6.QtCore import QEasingCurve, QPropertyAnimation, QTimer, Qt, Signal
from PySide6.QtGui import QCursor
from PySide6.QtWidgets import (
    QDialog, QGraphicsOpacityEffect, QLabel, QProgressBar,
    QPushButton, QVBoxLayout, QWidget,
)

from app.core import theme
from app.gui.security_art import CircuitShield


INTRO_DURATION_MS = 2500


class WelcomeDialog(QDialog):
    """Play one intro animation, then wait for an explicit Continue action."""

    ready = Signal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("apkHunterWelcome")
        self.setWindowTitle("Welcome to APK Hunter")
        self.setWindowFlag(Qt.WindowContextHelpButtonHint, False)
        self.resize(620, 440)
        self.setMinimumSize(480, 380)
        self._started = False
        self._ready = False
        self.setStyleSheet(f"""
            QDialog#apkHunterWelcome {{
                background: {theme.GRAY_0};
                color: {theme.GRAY_6};
                font-family: "{theme.FONT_SANS}";
            }}
            QLabel {{ color: {theme.GRAY_6}; background: transparent; }}
            QLabel#introEyebrow {{ color: {theme.ACCENT}; font-size: 12px;
                                  font-weight: 600; letter-spacing: 2px; }}
            QLabel#introTitle {{ font-size: 32px; font-weight: 700; }}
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
        logo.setFixedSize(250, 108)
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
        self.progress.setFixedSize(220, 4)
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
        self.continue_button.setMinimumSize(200, 48)
        self.continue_button.setCursor(QCursor(Qt.PointingHandCursor))
        self.continue_button.setDefault(False)
        self.continue_button.setAutoDefault(False)
        policy = self.continue_button.sizePolicy()
        policy.setRetainSizeWhenHidden(True)
        self.continue_button.setSizePolicy(policy)
        self.continue_button.setEnabled(False)
        self.continue_button.hide()
        self.continue_button.clicked.connect(self.accept)
        layout.addWidget(self.continue_button, alignment=Qt.AlignHCenter)
        layout.addStretch(1)

        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.timeout.connect(self._finish_intro)
        self.finished.connect(self._stop_intro)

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
        self.continue_button.setAutoDefault(True)
        self.continue_button.setDefault(True)
        self.continue_button.setFocus(Qt.OtherFocusReason)
        self.ready.emit()

    def accept(self):
        if self._ready:
            super().accept()

    def _stop_intro(self, _result):
        self._timer.stop()
        self._fade.stop()
        self._progress_animation.stop()


def show_welcome(app, *, auto_continue=False):
    """Keep the application alive while the dialog is the only window."""
    previous = app.quitOnLastWindowClosed()
    app.setQuitOnLastWindowClosed(False)
    try:
        theme.load_fonts()
        dialog = WelcomeDialog()
        if auto_continue:
            # Only used by an isolated packaged smoke test.
            dialog.ready.connect(lambda: QTimer.singleShot(0, dialog.continue_button.click))
        return dialog.exec() == QDialog.Accepted
    finally:
        app.setQuitOnLastWindowClosed(previous)
