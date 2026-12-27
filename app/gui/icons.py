"""Consistent line icons drawn with QPainter (no external assets)."""
from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import (
    QColor, QIcon, QPainter, QPainterPath, QPen, QPixmap, QPolygonF
)


def _line(p, x1, y1, x2, y2):
    p.drawLine(QPointF(x1, y1), QPointF(x2, y2))


def _poly(p, *points):
    p.drawPolyline(QPolygonF([QPointF(x, y) for x, y in points]))


def _closed(p, *points):
    path = QPainterPath()
    path.moveTo(*points[0])
    for point in points[1:]:
        path.lineTo(*point)
    path.closeSubpath()
    p.drawPath(path)


def _dashboard(p):
    for x, y in ((2, 2), (10, 2), (2, 10), (10, 10)):
        p.drawRoundedRect(QRectF(x, y, 6, 6), 1.2, 1.2)


def _scanner(p):
    p.drawEllipse(QPointF(8, 8), 5, 5)
    _line(p, 11.8, 11.8, 16, 16)


def _history(p):
    p.drawEllipse(QPointF(9, 9), 6.5, 6.5)
    _poly(p, (9, 5.5), (9, 9), (12, 10.5))


def _warning(p):
    _closed(p, (9, 2.5), (16, 15), (2, 15))
    _line(p, 9, 7.5, 9, 10.5)
    _line(p, 9, 12.6, 9, 12.7)


def _report(p):
    p.drawRoundedRect(QRectF(3.5, 2, 11, 14), 1.5, 1.5)
    _line(p, 6.5, 6.5, 11.5, 6.5)
    _line(p, 6.5, 9.5, 11.5, 9.5)
    _line(p, 6.5, 12.5, 9.5, 12.5)


def _settings(p):
    _line(p, 3, 5, 7, 5)
    _line(p, 11, 5, 15, 5)
    p.drawEllipse(QPointF(9, 5), 2, 2)
    _line(p, 3, 13, 5, 13)
    _line(p, 9, 13, 15, 13)
    p.drawEllipse(QPointF(7, 13), 2, 2)


def _upload(p):
    _line(p, 9, 12, 9, 3)
    _poly(p, (5.5, 6.5), (9, 3), (12.5, 6.5))
    _poly(p, (3, 12), (3, 15), (15, 15), (15, 12))


def _close(p):
    _line(p, 4, 4, 14, 14)
    _line(p, 14, 4, 4, 14)


def _play(p):
    _closed(p, (6, 4), (14, 9), (6, 14))


def _copy(p):
    p.drawRoundedRect(QRectF(6.5, 6.5, 8.5, 8.5), 1.5, 1.5)
    _poly(p, (11.5, 3), (3, 3), (3, 11.5))


def _chevron_left(p):
    _poly(p, (11, 4), (6, 9), (11, 14))


def _chevron_right(p):
    _poly(p, (7, 4), (12, 9), (7, 14))


def _add(p):
    _line(p, 9, 4, 9, 14)
    _line(p, 4, 9, 14, 9)


def _folder(p):
    _line(p, 3, 6, 3, 15)
    _line(p, 3, 15, 15, 15)
    _line(p, 15, 15, 15, 6)
    _line(p, 15, 6, 12, 6)
    _line(p, 12, 6, 12, 3)
    _line(p, 12, 3, 6, 3)
    _line(p, 6, 3, 6, 6)
    _line(p, 6, 6, 3, 6)


def _refresh(p):
    # Circular arrow (refresh)
    p.drawEllipse(QPointF(9, 9), 6, 6)
    _poly(p, (14.5, 6.5), (15, 9.5), (11, 9.5))
    _line(p, 9, 15, 15, 3)


def _book(p):
    p.drawRoundedRect(QRectF(3, 3, 12, 12), 1.2, 1.2)
    _line(p, 9, 3, 9, 15)
    _line(p, 5, 6.5, 7.5, 6.5)
    _line(p, 5, 9.5, 7.5, 9.5)
    _line(p, 10.5, 6.5, 13, 6.5)
    _line(p, 10.5, 9.5, 13, 9.5)


def _shield(p):
    _closed(p, (9, 2.5), (15, 5), (15, 9.5), (9, 15.5), (3, 9.5), (3, 5))
    _poly(p, (6.5, 9), (8.2, 10.8), (11.8, 7))


def _network(p):
    for x, y in ((9, 3), (3, 14), (15, 14)):
        p.drawEllipse(QPointF(x, y), 2.1, 2.1)
    _poly(p, (4, 12), (9, 8), (14, 12))
    _line(p, 9, 5, 9, 8)


def _code(p):
    _poly(p, (5, 5), (1.5, 9), (5, 13))
    _poly(p, (13, 5), (16.5, 9), (13, 13))
    _line(p, 10.5, 3, 7.5, 15)


def _pulse(p):
    _poly(p, (1, 9), (5, 9), (7, 3), (10, 15), (13, 7), (15, 9), (17, 9))


def _vault(p):
    p.drawRoundedRect(QRectF(3, 7, 12, 9), 2, 2)
    p.drawArc(QRectF(5, 1, 8, 11), 0, 180*16)
    _line(p, 9, 10, 9, 13)


def _layers(p):
    _closed(p, (9, 2), (17, 6), (9, 10), (1, 6))
    for y in (9, 12):
        _poly(p, (1, y), (9, y+4), (17, y))


_DRAWERS = {
    "network": _network, "code": _code, "pulse": _pulse, "vault": _vault, "layers": _layers,
    "dashboard": _dashboard, "scanner": _scanner, "history": _history,
    "warning": _warning, "report": _report, "settings": _settings,
    "upload": _upload, "close": _close, "play": _play, "copy": _copy,
    "add": _add, "folder": _folder, "chevron_left": _chevron_left, "chevron_right": _chevron_right,
    "refresh": _refresh, "book": _book, "shield": _shield,
}


def _pixmap(name, color, size):
    ratio = 2
    pixmap = QPixmap(size * ratio, size * ratio)
    pixmap.setDevicePixelRatio(ratio)
    pixmap.fill(Qt.GlobalColor.transparent)

    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    pen = QPen(QColor(color))
    pen.setWidthF(1.5)
    pen.setCapStyle(Qt.PenCapStyle.RoundCap)
    pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
    painter.setPen(pen)
    painter.setBrush(Qt.BrushStyle.NoBrush)
    painter.scale(size / 18.0, size / 18.0)
    _DRAWERS[name](painter)
    painter.end()
    return pixmap


def make_icon(name, color, color_on=None, size=16):
    icon = QIcon()
    icon.addPixmap(_pixmap(name, color, size), QIcon.Mode.Normal, QIcon.State.Off)
    icon.addPixmap(
        _pixmap(name, color_on or color, size),
        QIcon.Mode.Normal, QIcon.State.On,
    )
    return icon