"""Resolution-independent artwork for the dashboard and the file drop target."""
from PySide6.QtCore import QPointF, Qt
from PySide6.QtGui import QColor, QLinearGradient, QPainter, QPen, QPolygonF
from PySide6.QtWidgets import QWidget

from app.core import theme


class CircuitShield(QWidget):
    def __init__(self, parent=None, *, compact=False):
        super().__init__(parent)
        self.compact = compact
        self.setAttribute(Qt.WA_TransparentForMouseEvents)
        if compact:
            self.setFixedSize(38, 42)
        else:
            self.setMinimumSize(112, 92)
            self.setMaximumWidth(250)

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        p.translate(self.width() / 2, self.height() / 2)
        scale = min(self.width() / 66, self.height() / (76 if self.compact else 104))
        p.scale(scale, scale)
        cyan = QColor(theme.ACCENT)
        if not self.compact:
            p.setPen(QPen(QColor("#204862"), 1))
            for radius in (41, 48):
                p.drawEllipse(QPointF(), radius, radius)
            for side in (-1, 1):
                p.save()
                p.scale(side, 1)
                for y, end in ((-24, 82), (-10, 110), (7, 95), (22, 120)):
                    p.setPen(QPen(QColor("#22607A"), 1))
                    p.drawPolyline(QPolygonF([QPointF(37, y), QPointF(56, y),
                                              QPointF(66, y-10), QPointF(end, y-10)]))
                    p.setBrush(cyan)
                    p.drawEllipse(QPointF(end, y-10), 2, 2)
                    p.setBrush(Qt.NoBrush)
                p.setPen(QPen(cyan, 2))
                p.drawArc(-48, -48, 96, 96, 29*16, 35*16)
                p.restore()
        fill = QLinearGradient(-20, -32, 22, 32)
        fill.setColorAt(0, QColor("#126783"))
        fill.setColorAt(1, QColor("#09203D"))
        p.setBrush(fill)
        p.setPen(QPen(cyan, 2.5))
        p.drawPolygon(QPolygonF([QPointF(x, y) for x, y in (
            (0, -32), (27, -22), (25, 6), (17, 20), (0, 33), (-17, 20), (-25, 6), (-27, -22)
        )]))
        p.setBrush(QColor("#A1F4FF"))
        p.setPen(Qt.NoPen)
        p.drawEllipse(QPointF(0, -5), 7, 7)
        p.drawRoundedRect(-3, -3, 6, 15, 2, 2)
        p.end()
