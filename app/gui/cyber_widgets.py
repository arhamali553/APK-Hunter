"""Lightweight PySide6 QPainter visualizations & animations for the SOC UI."""

from __future__ import annotations

import math
from typing import Dict, List, Optional, Sequence, Tuple

from PySide6.QtCore import (
    Property, QEasingCurve, QPointF, QPropertyAnimation, QRectF, Qt, QTimer,
)
from PySide6.QtGui import (
    QColor, QFont, QLinearGradient, QPainter, QPainterPath, QPen, QRadialGradient,
)
from PySide6.QtWidgets import QGraphicsOpacityEffect, QStackedWidget, QWidget

from app.core import theme


class AnimatedDonutChart(QWidget):
    """Animated severity-distribution donut chart backed by real finding counts."""

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self._progress: float = 1.0
        self._slices: List[Tuple[str, int, str]] = []
        self._center_label: str = "FINDINGS"
        self._total: int = 0
        self._anim = QPropertyAnimation(self, b"animProgress", self)
        self._anim.setDuration(550)
        self._anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        self.setMinimumSize(260, 210)

    def _get_anim_progress(self) -> float:
        return self._progress

    def _set_anim_progress(self, value: float) -> None:
        self._progress = max(0.0, min(1.0, float(value)))
        self.update()

    animProgress = Property(float, _get_anim_progress, _set_anim_progress)

    def set_data(
        self,
        counts: Dict[str, int],
        center_label: str = "FINDINGS",
        animate: bool = True,
    ) -> None:
        order = [
            ("Critical", theme.RED),
            ("High", theme.ORANGE),
            ("Medium", theme.AMBER),
            ("Low", "#4DA6FF"),
            ("Informational", theme.GRAY_5),
        ]
        self._slices = [(k, max(0, int(counts.get(k, 0))), c) for k, c in order]
        self._total = sum(v for _, v, _ in self._slices)
        self._center_label = center_label.upper()

        self._anim.stop()
        if animate and self.isVisible() and not theme.is_reduced_motion():
            self._progress = 0.0
            self._anim.setStartValue(0.0)
            self._anim.setEndValue(1.0)
            self._anim.start()
        else:
            self._progress = 1.0
            self.update()

    def paintEvent(self, event) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)

        w, h = self.width(), self.height()
        ring_size = min(max(110, h - 24), max(110, int(w * 0.46)))
        ring_rect = QRectF(14, (h - ring_size) / 2.0, ring_size, ring_size)
        thickness = max(14.0, ring_size * 0.17)
        arc_rect = ring_rect.adjusted(thickness / 2, thickness / 2, -thickness / 2, -thickness / 2)

        # Base ring track
        track_pen = QPen(QColor(theme.GRAY_3), thickness)
        track_pen.setCapStyle(Qt.PenCapStyle.FlatCap)
        p.setPen(track_pen)
        p.drawEllipse(arc_rect)

        if self._total > 0:
            start_angle = 90.0 * 16.0
            total_span = 360.0 * 16.0 * self._progress
            used_span = 0.0
            for _name, val, color_hex in self._slices:
                if val <= 0:
                    continue
                span = (val / self._total) * total_span
                pen = QPen(QColor(color_hex), thickness)
                pen.setCapStyle(Qt.PenCapStyle.FlatCap)
                p.setPen(pen)
                p.drawArc(arc_rect, int(start_angle - used_span), int(-span))
                used_span += span

        # Center telemetry text
        p.setPen(QColor(theme.GRAY_6))
        p.setFont(QFont(theme.FONT_SANS, 18, QFont.Weight.Bold))
        p.drawText(
            ring_rect.adjusted(0, -10, 0, -10),
            Qt.AlignmentFlag.AlignCenter,
            str(self._total),
        )
        p.setPen(QColor(theme.GRAY_5))
        p.setFont(QFont(theme.FONT_SANS, 8, QFont.Weight.DemiBold))
        p.drawText(
            ring_rect.adjusted(0, 16, 0, 16),
            Qt.AlignmentFlag.AlignCenter,
            self._center_label,
        )

        # Right-hand legend
        lx = ring_rect.right() + 20
        ly = max(16.0, (h - len(self._slices) * 26) / 2.0)
        for name, val, color_hex in self._slices:
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QColor(color_hex))
            p.drawRoundedRect(QRectF(lx, ly + 5, 10, 10), 2, 2)

            p.setPen(QColor(theme.GRAY_6 if val > 0 else theme.GRAY_5))
            p.setFont(QFont(theme.FONT_SANS, 9))
            p.drawText(QRectF(lx + 16, ly, max(80, w - lx - 64), 20), Qt.AlignmentFlag.AlignVCenter, name)

            pct = f"{(val / self._total * 100):.0f}%" if self._total > 0 else "0%"
            p.setPen(QColor(theme.ACCENT if val > 0 else theme.GRAY_5))
            p.setFont(QFont(theme.FONT_MONO, 9, QFont.Weight.Bold))
            p.drawText(
                QRectF(w - 72, ly, 62, 20),
                Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter,
                f"{val} ({pct})",
            )
            ly += 26


class AnimatedBarChart(QWidget):
    """Animated horizontal bar chart for vulnerability or comparison counts."""

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self._progress: float = 1.0
        self._bars: List[Tuple[str, int, str]] = []
        self._anim = QPropertyAnimation(self, b"animProgress", self)
        self._anim.setDuration(500)
        self._anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        self.setMinimumSize(240, 180)

    def _get_anim_progress(self) -> float:
        return self._progress

    def _set_anim_progress(self, value: float) -> None:
        self._progress = max(0.0, min(1.0, float(value)))
        self.update()

    animProgress = Property(float, _get_anim_progress, _set_anim_progress)

    def set_bars(self, bars: Sequence[Tuple[str, int, str]], animate: bool = True) -> None:
        self._bars = [(str(lbl), max(0, int(val)), str(col)) for lbl, val, col in bars]
        self._anim.stop()
        if animate and self.isVisible() and not theme.is_reduced_motion():
            self._progress = 0.0
            self._anim.setStartValue(0.0)
            self._anim.setEndValue(1.0)
            self._anim.start()
        else:
            self._progress = 1.0
            self.update()

    def paintEvent(self, event) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)

        w, h = self.width(), self.height()
        if not self._bars:
            p.setPen(QColor(theme.GRAY_5))
            p.setFont(QFont(theme.FONT_SANS, 10))
            p.drawText(QRectF(0, 0, w, h), Qt.AlignmentFlag.AlignCenter, "No telemetry available")
            return

        max_val = max((v for _, v, _ in self._bars), default=1) or 1
        row_h = min(32.0, max(22.0, (h - 16) / max(1, len(self._bars))))
        y = max(8.0, (h - row_h * len(self._bars)) / 2.0)
        label_w = 98.0
        val_w = 42.0
        bar_area_w = max(40.0, w - label_w - val_w - 20.0)

        for label, val, col in self._bars:
            p.setPen(QColor(theme.GRAY_5))
            p.setFont(QFont(theme.FONT_SANS, 9))
            p.drawText(
                QRectF(8, y, label_w - 6, row_h),
                Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft,
                label,
            )

            track = QRectF(label_w, y + (row_h - 10) / 2.0, bar_area_w, 10)
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QColor(theme.GRAY_3))
            p.drawRoundedRect(track, 4, 4)

            fill_w = (val / max_val) * bar_area_w * self._progress
            if fill_w > 0:
                fill = QRectF(label_w, track.y(), max(4.0, fill_w), 10)
                p.setBrush(QColor(col))
                p.drawRoundedRect(fill, 4, 4)

            p.setPen(QColor(theme.GRAY_6 if val > 0 else theme.GRAY_5))
            p.setFont(QFont(theme.FONT_MONO, 9, QFont.Weight.Bold))
            p.drawText(
                QRectF(w - val_w - 6, y, val_w, row_h),
                Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignRight,
                str(val),
            )
            y += row_h


class AnimatedTrendLineChart(QWidget):
    """Animated historical scan findings & high-risk trend chart."""

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self._progress: float = 1.0
        self._points: List[Tuple[str, int, int]] = []  # (label, total, crit_high)
        self._anim = QPropertyAnimation(self, b"animProgress", self)
        self._anim.setDuration(600)
        self._anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        self.setMinimumSize(280, 180)

    def _get_anim_progress(self) -> float:
        return self._progress

    def _set_anim_progress(self, value: float) -> None:
        self._progress = max(0.0, min(1.0, float(value)))
        self.update()

    animProgress = Property(float, _get_anim_progress, _set_anim_progress)

    def set_series(self, points: Sequence[Tuple[str, int, int]], animate: bool = True) -> None:
        self._points = [(str(lbl), max(0, int(tot)), max(0, int(ch))) for lbl, tot, ch in points]
        self._anim.stop()
        if animate and self.isVisible() and not theme.is_reduced_motion():
            self._progress = 0.0
            self._anim.setStartValue(0.0)
            self._anim.setEndValue(1.0)
            self._anim.start()
        else:
            self._progress = 1.0
            self.update()

    def paintEvent(self, event) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h = self.width(), self.height()

        pad_l, pad_r, pad_t, pad_b = 36.0, 16.0, 22.0, 26.0
        plot = QRectF(pad_l, pad_t, max(40.0, w - pad_l - pad_r), max(40.0, h - pad_t - pad_b))

        # Grid lines
        grid_pen = QPen(QColor(theme.GRAY_3), 1, Qt.PenStyle.DashLine)
        for step in range(4):
            gy = plot.top() + (plot.height() / 3.0) * step
            p.setPen(grid_pen)
            p.drawLine(QPointF(plot.left(), gy), QPointF(plot.right(), gy))

        if len(self._points) < 1:
            p.setPen(QColor(theme.GRAY_5))
            p.setFont(QFont(theme.FONT_SANS, 10))
            p.drawText(plot, Qt.AlignmentFlag.AlignCenter, "Run scans to populate activity trend")
            return

        max_y = max((max(t, c) for _, t, c in self._points), default=1) or 1
        p.setPen(QColor(theme.GRAY_5))
        p.setFont(QFont(theme.FONT_MONO, 8))
        p.drawText(QRectF(2, plot.top() - 6, 30, 14), Qt.AlignmentFlag.AlignRight, str(max_y))
        p.drawText(QRectF(2, plot.bottom() - 8, 30, 14), Qt.AlignmentFlag.AlignRight, "0")

        n = len(self._points)
        xs = [
            plot.left() + (plot.width() * i / max(1, n - 1)) if n > 1 else plot.center().x()
            for i in range(n)
        ]
        tot_pts = [
            QPointF(xs[i], plot.bottom() - (self._points[i][1] / max_y) * plot.height() * self._progress)
            for i in range(n)
        ]
        ch_pts = [
            QPointF(xs[i], plot.bottom() - (self._points[i][2] / max_y) * plot.height() * self._progress)
            for i in range(n)
        ]

        # Area under total findings
        if n > 1:
            area = QPainterPath(QPointF(tot_pts[0].x(), plot.bottom()))
            for pt in tot_pts:
                area.lineTo(pt)
            area.lineTo(QPointF(tot_pts[-1].x(), plot.bottom()))
            area.closeSubpath()
            grad = QLinearGradient(0, plot.top(), 0, plot.bottom())
            c_top = QColor(theme.ACCENT)
            c_top.setAlpha(65)
            c_bot = QColor(theme.ACCENT)
            c_bot.setAlpha(4)
            grad.setColorAt(0.0, c_top)
            grad.setColorAt(1.0, c_bot)
            p.fillPath(area, grad)

            # Total findings line (cyan)
            line_path = QPainterPath(tot_pts[0])
            for pt in tot_pts[1:]:
                line_path.lineTo(pt)
            p.setPen(QPen(QColor(theme.ACCENT), 2.0))
            p.drawPath(line_path)

            # Critical + High overlay (red)
            ch_path = QPainterPath(ch_pts[0])
            for pt in ch_pts[1:]:
                ch_path.lineTo(pt)
            p.setPen(QPen(QColor(theme.RED), 1.8))
            p.drawPath(ch_path)

        # Nodes & X-axis labels
        for i, pt in enumerate(tot_pts):
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QColor(theme.ACCENT))
            p.drawEllipse(pt, 3.2, 3.2)
            p.setBrush(QColor(theme.RED))
            p.drawEllipse(ch_pts[i], 2.8, 2.8)
            if i == 0 or i == n - 1 or n <= 6:
                p.setPen(QColor(theme.GRAY_5))
                p.setFont(QFont(theme.FONT_MONO, 7))
                p.drawText(
                    QRectF(pt.x() - 26, plot.bottom() + 4, 52, 16),
                    Qt.AlignmentFlag.AlignCenter,
                    self._points[i][0][:8],
                )

        # Legend top-right
        p.setFont(QFont(theme.FONT_SANS, 8))
        p.setPen(QColor(theme.ACCENT))
        p.drawText(QRectF(plot.right() - 140, 2, 65, 16), Qt.AlignmentFlag.AlignRight, "● Total")
        p.setPen(QColor(theme.RED))
        p.drawText(QRectF(plot.right() - 70, 2, 70, 16), Qt.AlignmentFlag.AlignRight, "● Crit/High")


class CyberNodeCanvas(QWidget):
    """Lightweight 2.5D rotating security topology globe reflecting real scan counts."""

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self._angle: float = 0.0
        self._total: int = 0
        self._critical: int = 0
        self._high: int = 0
        self._confirmed: int = 0
        self._potential: int = 0

        # Precompute 14 deterministic spherical node coordinates (Fibonacci lattice)
        self._nodes: List[Tuple[float, float, float]] = []
        n_nodes = 14
        golden = math.pi * (3.0 - math.sqrt(5.0))
        for i in range(n_nodes):
            y = 1.0 - (i / float(n_nodes - 1)) * 2.0
            r = math.sqrt(max(0.0, 1.0 - y * y))
            theta = golden * i
            self._nodes.append((math.cos(theta) * r, y, math.sin(theta) * r))

        self._timer = QTimer(self)
        self._timer.setInterval(45)
        self._timer.timeout.connect(self._step)
        self.setMinimumSize(240, 210)

    def _step(self) -> None:
        self._angle = (self._angle + 0.025) % (math.pi * 2.0)
        self.update()

    def showEvent(self, event) -> None:
        super().showEvent(event)
        if not theme.is_reduced_motion() and not self._timer.isActive():
            self._timer.start()

    def hideEvent(self, event) -> None:
        self._timer.stop()
        super().hideEvent(event)

    def stop_animation(self) -> None:
        self._timer.stop()

    def set_threat_summary(
        self,
        total_findings: int,
        critical: int,
        high: int,
        confirmed: int,
        potential: int,
    ) -> None:
        self._total = max(0, int(total_findings))
        self._critical = max(0, int(critical))
        self._high = max(0, int(high))
        self._confirmed = max(0, int(confirmed))
        self._potential = max(0, int(potential))
        self.update()

    def paintEvent(self, event) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)

        w, h = self.width(), self.height()
        cx, cy = w * 0.5, h * 0.46
        radius = min(w, h) * 0.32

        # Subtle radial backdrop
        rad_grad = QRadialGradient(cx, cy, radius * 1.35)
        glow_c = QColor(theme.RED if self._critical > 0 else theme.ACCENT)
        glow_c.setAlpha(36)
        edge_c = QColor(theme.GRAY_0)
        edge_c.setAlpha(0)
        rad_grad.setColorAt(0.0, glow_c)
        rad_grad.setColorAt(1.0, edge_c)
        p.setBrush(rad_grad)
        p.setPen(Qt.PenStyle.NoPen)
        p.drawEllipse(QPointF(cx, cy), radius * 1.35, radius * 1.35)

        # Meridian / equator wireframes
        wire_pen = QPen(QColor(theme.GRAY_3), 1.0)
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.setPen(wire_pen)
        p.drawEllipse(QPointF(cx, cy), radius, radius)
        p.drawEllipse(QPointF(cx, cy), radius, radius * 0.35)
        p.drawEllipse(QPointF(cx, cy), radius * 0.42, radius)

        # Project 3D nodes onto 2.5D plane
        cos_a = math.cos(self._angle)
        sin_a = math.sin(self._angle)
        tilt = 0.32
        cos_t, sin_t = math.cos(tilt), math.sin(tilt)

        projected: List[Tuple[float, float, float]] = []
        for nx, ny, nz in self._nodes:
            rx = nx * cos_a - nz * sin_a
            rz = nx * sin_a + nz * cos_a
            ry = ny * cos_t - rz * sin_t
            rz2 = ny * sin_t + rz * cos_t
            scale = 0.85 + 0.25 * rz2
            px = cx + rx * radius * scale
            py = cy + ry * radius * scale
            projected.append((px, py, rz2))

        # Connection lines between nearby nodes
        for i in range(len(projected)):
            x1, y1, z1 = projected[i]
            for j in range(i + 1, len(projected)):
                x2, y2, z2 = projected[j]
                dist = math.hypot(x2 - x1, y2 - y1)
                if dist < radius * 0.95:
                    alpha = int(45 + 75 * max(0.0, (z1 + z2 + 2.0) / 4.0))
                    c = QColor(theme.ACCENT)
                    c.setAlpha(min(130, alpha))
                    p.setPen(QPen(c, 1.0))
                    p.drawLine(QPointF(x1, y1), QPointF(x2, y2))

        # Node colors reflect real critical / high findings proportion (never fictional traffic)
        crit_nodes = min(len(projected), self._critical) if self._critical > 0 else 0
        high_nodes = min(len(projected) - crit_nodes, self._high) if self._high > 0 else 0

        for idx, (px, py, z) in sorted(enumerate(projected), key=lambda item: item[1][2]):
            if idx < crit_nodes:
                col = QColor(theme.RED)
            elif idx < crit_nodes + high_nodes:
                col = QColor(theme.ORANGE)
            else:
                col = QColor(theme.ACCENT if self._total > 0 else theme.GREEN)

            alpha = 110 if z < 0 else 245
            col.setAlpha(alpha)
            size = 3.0 + (z + 1.0) * 1.4
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(col)
            p.drawEllipse(QPointF(px, py), size, size)

        # Real-data telemetry footer
        p.setPen(QColor(theme.GRAY_5))
        p.setFont(QFont(theme.FONT_MONO, 8))
        status_txt = (
            f"CONFIRMED: {self._confirmed}  |  POTENTIAL: {self._potential}"
            if self._total > 0
            else "POSTURE: IDLE / NO ACTIVE FINDINGS"
        )
        p.drawText(
            QRectF(8, h - 22, w - 16, 18),
            Qt.AlignmentFlag.AlignCenter,
            status_txt,
        )


class AnimatedStackedWidget(QStackedWidget):
    """QStackedWidget with subtle non-blocking fade-in transitions when visible."""

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self._fade_anim: Optional[QPropertyAnimation] = None
        self._fade_effect: Optional[QGraphicsOpacityEffect] = None

    def setCurrentIndex(self, index: int) -> None:
        prev = self.currentIndex()
        super().setCurrentIndex(index)
        if prev != index and self.isVisible():
            self._animate_current()

    def setCurrentWidget(self, widget: QWidget) -> None:
        prev = self.currentWidget()
        super().setCurrentWidget(widget)
        if prev is not widget and self.isVisible():
            self._animate_current()

    def _animate_current(self) -> None:
        w = self.currentWidget()
        if w is None or theme.is_reduced_motion():
            return
        if self._fade_anim is not None:
            self._fade_anim.stop()
        eff = QGraphicsOpacityEffect(w)
        eff.setOpacity(0.88)
        w.setGraphicsEffect(eff)
        anim = QPropertyAnimation(eff, b"opacity", self)
        anim.setDuration(150)
        anim.setStartValue(0.88)
        anim.setEndValue(1.0)
        anim.setEasingCurve(QEasingCurve.Type.OutCubic)

        def _cleanup() -> None:
            try:
                if w.graphicsEffect() is eff:
                    w.setGraphicsEffect(None)
            except RuntimeError:
                pass

        anim.finished.connect(_cleanup)
        self._fade_effect = eff
        self._fade_anim = anim
        anim.start()


class ComplianceGauge(QWidget):
    """Circular compliance score gauge with color-coded segments."""

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self._score: float = 0.0  # 0-100
        self._anim = QPropertyAnimation(self, b"animProgress", self)
        self._anim.setDuration(800)
        self._anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        self._progress: float = 0.0
        self.setMinimumSize(160, 160)

    def _get_anim_progress(self) -> float:
        return self._progress

    def _set_anim_progress(self, value: float) -> None:
        self._progress = max(0.0, min(1.0, float(value)))
        self.update()

    animProgress = Property(float, _get_anim_progress, _set_anim_progress)

    def set_score(self, score: float, animate: bool = True) -> None:
        """Set compliance score (0-100)."""
        self._score = max(0.0, min(100.0, float(score)))
        self._anim.stop()
        if animate and self.isVisible() and not theme.is_reduced_motion():
            self._progress = 0.0
            self._anim.setStartValue(0.0)
            self._anim.setEndValue(1.0)
            self._anim.start()
        else:
            self._progress = 1.0
            self.update()

    def paintEvent(self, event) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)

        w, h = self.width(), self.height()
        size = min(w, h) - 20
        cx, cy = w / 2.0, h / 2.0
        radius = size / 2.0
        thickness = max(12.0, radius * 0.18)

        # Background track
        track_pen = QPen(QColor(theme.GRAY_3), thickness)
        track_pen.setCapStyle(Qt.PenCapStyle.FlatCap)
        p.setPen(track_pen)
        p.drawEllipse(QPointF(cx, cy), radius - thickness / 2, radius - thickness / 2)

        # Color based on score
        if self._score >= 90:
            fill_color = theme.GREEN
        elif self._score >= 70:
            fill_color = theme.AMBER
        else:
            fill_color = theme.RED

        # Progress arc
        if self._score > 0:
            span_angle = int(360 * 16 * (self._score / 100.0) * self._progress)
            pen = QPen(QColor(fill_color), thickness)
            pen.setCapStyle(Qt.PenCapStyle.FlatCap)
            p.setPen(pen)
            p.drawArc(
                QRectF(cx - radius + thickness / 2, cy - radius + thickness / 2,
                       radius * 2 - thickness, radius * 2 - thickness),
                90 * 16, -span_angle
            )

        # Center score text
        p.setPen(QColor(theme.GRAY_6))
        p.setFont(QFont(theme.FONT_SANS, 28, QFont.Weight.Bold))
        p.drawText(
            QRectF(cx - radius, cy - 20, radius * 2, 40),
            Qt.AlignmentFlag.AlignCenter,
            f"{int(self._score * self._progress)}%"
        )

        p.setPen(QColor(theme.GRAY_5))
        p.setFont(QFont(theme.FONT_SANS, 9, QFont.Weight.DemiBold))
        p.drawText(
            QRectF(cx - radius, cy + 20, radius * 2, 20),
            Qt.AlignmentFlag.AlignCenter,
            "COMPLIANCE"
        )


class ScanComparisonWidget(QWidget):
    """Side-by-side scan comparison visualization."""

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self._base_data: Dict[str, int] = {}
        self._target_data: Dict[str, int] = {}
        self.setMinimumSize(300, 160)

    def set_comparison(self, base: Dict[str, int], target: Dict[str, int]) -> None:
        self._base_data = {k: max(0, int(v)) for k, v in base.items()}
        self._target_data = {k: max(0, int(v)) for k, v in target.items()}
        self.update()

    def paintEvent(self, event) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)

        w, h = self.width(), self.height()
        categories = ["Critical", "High", "Medium", "Low", "Informational"]
        colors = [theme.RED, theme.ORANGE, theme.AMBER, "#4DA6FF", theme.GRAY_5]

        n = len(categories)
        bar_h = (h - 40) / n
        label_w = 70
        val_w = 35
        bar_area_w = w - label_w - val_w * 2 - 30

        max_val = 1
        for cat in categories:
            max_val = max(max_val, self._base_data.get(cat, 0), self._target_data.get(cat, 0))

        y = 20
        for i, cat in enumerate(categories):
            base_val = self._base_data.get(cat, 0)
            target_val = self._target_data.get(cat, 0)
            color = colors[i]

            # Label
            p.setPen(QColor(theme.GRAY_5))
            p.setFont(QFont(theme.FONT_SANS, 9))
            p.drawText(
                QRectF(8, y, label_w - 6, bar_h),
                Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft,
                cat,
            )

            # Base bar
            track = QRectF(label_w, y + (bar_h - 8) / 2.0, bar_area_w, 8)
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QColor(theme.GRAY_3))
            p.drawRoundedRect(track, 3, 3)

            base_w = (base_val / max_val) * bar_area_w if max_val > 0 else 0
            if base_w > 0:
                fill = QRectF(label_w, track.y(), max(3.0, base_w), 8)
                c = QColor(color)
                c.setAlpha(180)
                p.setBrush(c)
                p.drawRoundedRect(fill, 3, 3)

            # Target bar
            track2 = QRectF(label_w + bar_area_w + 10, y + (bar_h - 8) / 2.0, bar_area_w, 8)
            p.setBrush(QColor(theme.GRAY_3))
            p.drawRoundedRect(track2, 3, 3)

            target_w = (target_val / max_val) * bar_area_w if max_val > 0 else 0
            if target_w > 0:
                fill = QRectF(track2.x(), track2.y(), max(3.0, target_w), 8)
                p.setBrush(QColor(color))
                p.drawRoundedRect(fill, 3, 3)

            # Values
            p.setPen(QColor(theme.GRAY_6 if base_val > 0 else theme.GRAY_5))
            p.setFont(QFont(theme.FONT_MONO, 8, QFont.Weight.Bold))
            p.drawText(
                QRectF(label_w + bar_area_w + 10 - val_w - 2, y, val_w, bar_h),
                Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignRight,
                str(base_val),
            )

            p.setPen(QColor(theme.GRAY_6 if target_val > 0 else theme.GRAY_5))
            p.drawText(
                QRectF(w - val_w - 2, y, val_w, bar_h),
                Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignRight,
                str(target_val),
            )

            y += bar_h

        # Legend
        p.setFont(QFont(theme.FONT_SANS, 7))
        p.setPen(QColor(theme.GRAY_5))
        p.drawText(QRectF(label_w, 2, bar_area_w, 14), Qt.AlignmentFlag.AlignLeft, "Previous Scan")
        p.drawText(QRectF(label_w + bar_area_w + 10, 2, bar_area_w, 14), Qt.AlignmentFlag.AlignLeft, "Current Scan")

