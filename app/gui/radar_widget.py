"""Futuristic Cyber Scanning Radar widget for APK Hunter.

Renders a lightweight, QPainter-based circular radar sweep bound strictly to
real scan-worker state and metrics (progress, stage, elapsed seconds, findings
count). Never invents threats or simulates progress, stops immediately on
completion/failure/cancellation, and respects `theme.is_reduced_motion()`.
"""

from __future__ import annotations

import math
from typing import Optional

from PySide6.QtCore import QPointF, QRectF, Qt, QTimer, Signal
from PySide6.QtGui import QColor, QConicalGradient, QFont, QPainter, QPen
from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel, QVBoxLayout, QWidget

from app.core import theme
from app.gui.components import Button


class _RadarDial(QWidget):
    """Lightweight 2D circular radar dial with optional sweep animation."""

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self._angle: float = 0.0
        self._state: str = "idle"  # idle | scanning | complete | error | cancelled
        self._progress: int = 0
        self._findings_count: int = 0
        self._timer = QTimer(self)
        self._timer.setInterval(45)
        self._timer.timeout.connect(self._tick)
        self.setFixedSize(118, 118)

    def _tick(self) -> None:
        self._angle = (self._angle + 6.0) % 360.0
        self.update()

    def set_telemetry(self, *, state: str, progress: int, findings_count: int = 0) -> None:
        self._state = state
        self._progress = max(0, min(100, int(progress)))
        self._findings_count = max(0, int(findings_count))
        if state == "scanning" and self.isVisible() and not theme.is_reduced_motion():
            if not self._timer.isActive():
                self._timer.start()
        else:
            self._timer.stop()
        self.update()

    def showEvent(self, event) -> None:
        super().showEvent(event)
        if self._state == "scanning" and not theme.is_reduced_motion() and not self._timer.isActive():
            self._timer.start()

    def hideEvent(self, event) -> None:
        self._timer.stop()
        super().hideEvent(event)

    def stop_animation(self) -> None:
        self._timer.stop()

    def paintEvent(self, event) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)

        w, h = self.width(), self.height()
        cx, cy = w / 2.0, h / 2.0
        r = min(w, h) / 2.0 - 8.0

        accent = QColor(theme.ACCENT)
        if self._state == "error":
            accent = QColor(theme.RED)
        elif self._state == "cancelled":
            accent = QColor(theme.AMBER)
        elif self._state == "complete":
            accent = QColor(theme.GREEN)

        # Concentric rings + crosshairs
        ring_pen = QPen(QColor(theme.GRAY_3), 1)
        p.setPen(ring_pen)
        for frac in (0.35, 0.68, 1.0):
            rr = r * frac
            p.drawEllipse(QPointF(cx, cy), rr, rr)
        p.drawLine(QPointF(cx - r, cy), QPointF(cx + r, cy))
        p.drawLine(QPointF(cx, cy - r), QPointF(cx, cy + r))

        # Active sweep cone only while scanning
        if self._state == "scanning" and not theme.is_reduced_motion():
            grad = QConicalGradient(cx, cy, self._angle)
            c_head = QColor(accent)
            c_head.setAlpha(110)
            c_tail = QColor(accent)
            c_tail.setAlpha(0)
            grad.setColorAt(0.0, c_head)
            grad.setColorAt(0.22, c_tail)
            grad.setColorAt(1.0, c_tail)
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(grad)
            p.drawEllipse(QPointF(cx, cy), r, r)

            rad = math.radians(self._angle)
            p.setPen(QPen(accent, 1.5))
            p.drawLine(QPointF(cx, cy), QPointF(cx + r * math.cos(rad), cy - r * math.sin(rad)))

        # Progress arc
        if self._progress > 0:
            arc_rect = QRectF(cx - r, cy - r, r * 2.0, r * 2.0)
            arc_pen = QPen(accent, 2.5)
            p.setPen(arc_pen)
            p.drawArc(arc_rect, 90 * 16, int(-3.6 * self._progress * 16))

        # Center percentage readout
        p.setPen(QColor(theme.GRAY_6))
        p.setFont(QFont(theme.FONT_MONO, 11, QFont.Weight.Bold))
        p.drawText(QRectF(0, 0, w, h), Qt.AlignmentFlag.AlignCenter, f"{self._progress}%")


class ScanningRadarWidget(QFrame):
    """Complete cyber scanning radar instrument bound to real worker signals."""

    cancel_requested = Signal()

    def __init__(self, title: str = "CYBER SCANNING RADAR", parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.setObjectName("RadarPanel")
        self._state: str = "idle"

        row = QHBoxLayout(self)
        row.setContentsMargins(theme.SP_3, theme.SP_3, theme.SP_3, theme.SP_3)
        row.setSpacing(theme.SP_4)

        self.dial = _RadarDial(self)
        row.addWidget(self.dial)

        info = QVBoxLayout()
        info.setSpacing(theme.SP_1)

        self._title_lbl = QLabel(title)
        self._title_lbl.setStyleSheet(f"color: {theme.ACCENT}; font-size: 11px; font-weight: 700; letter-spacing: 1px;")
        info.addWidget(self._title_lbl)

        self._stage_lbl = QLabel("Idle — awaiting target.")
        self._stage_lbl.setWordWrap(True)
        info.addWidget(self._stage_lbl)

        self._meta_lbl = QLabel("Elapsed: 0.0s  |  Findings: 0")
        self._meta_lbl.setObjectName("Mono")
        info.addWidget(self._meta_lbl)

        btn_row = QHBoxLayout()
        self._cancel_btn = Button("Abort Scan", "danger")
        self._cancel_btn.setEnabled(False)
        self._cancel_btn.clicked.connect(self.cancel_requested)
        btn_row.addWidget(self._cancel_btn)
        btn_row.addStretch(1)
        info.addLayout(btn_row)

        row.addLayout(info, 1)

    @property
    def state(self) -> str:
        return self._state

    def set_scan_state(
        self,
        *,
        state: str,
        progress: int = 0,
        stage: str = "",
        elapsed_seconds: float = 0.0,
        findings_count: int = 0,
    ) -> None:
        self._state = state
        self.dial.set_telemetry(state=state, progress=progress, findings_count=findings_count)
        if stage:
            self._stage_lbl.setText(stage)
        self._meta_lbl.setText(f"Elapsed: {elapsed_seconds:.1f}s  |  Findings: {findings_count}")
        self._cancel_btn.setEnabled(state == "scanning")

    def stop_animation(self) -> None:
        self.dial.stop_animation()

