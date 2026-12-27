"""Short, retargetable Qt transitions. Widget state always owns the final value."""
import re

from PySide6.QtCore import QEasingCurve, QEvent, QPointF, QRectF, Qt, QVariantAnimation
from PySide6.QtGui import QColor, QIcon, QInputDevice, QPainter, QRadialGradient, QTransform
from PySide6.QtWidgets import (
    QFrame, QGraphicsEffect, QLabel, QPushButton, QStyle, QStyleOptionButton,
    QStylePainter, QTabBar, QTabWidget, QWidget,
)

from app.core import theme
from app.gui.icons import make_icon

PRESS, RELEASE, HOVER, ICON = 85, 145, 145, 180
TAB, PAGE, ROW, PANEL, COUNT = 210, 210, 205, 260, 400


class Tween(QVariantAnimation):
    def __init__(self, owner, initial, apply, finish=None):
        super().__init__(owner)
        self.owner, self.value, self.apply, self.finish = owner, initial, apply, finish
        self.valueChanged.connect(self._step)
        self.finished.connect(self._done)

    def to(self, target, ms, *, spring=False):
        self.stop()
        if not self.owner.isVisible() or theme.is_reduced_motion() or self.value == target:
            self.value = target
            self.apply(target)
            self._done()
            return
        self.blockSignals(True)
        curve = QEasingCurve(QEasingCurve.OutBack if spring else QEasingCurve.OutCubic)
        if spring:
            curve.setOvershoot(0.65)
        self.setEasingCurve(curve)
        self.setDuration(ms)
        # Configure both endpoints before allowing Qt to deliver intermediate values.
        self.setStartValue(self.value)
        self.setEndValue(target)
        self.setCurrentTime(0)
        self.blockSignals(False)
        self.start()

    def _step(self, value):
        if not self.owner.isVisible() or theme.is_reduced_motion():
            self.stop()
            value = self.endValue()
        self.value = value
        self.apply(value)
        if self.state() == self.State.Stopped:
            self._done()

    def _done(self):
        if self.finish:
            self.finish()


class MotionButton(QPushButton):
    def __init__(self, text, parent=None):
        super().__init__(text, parent)
        self.press = Tween(self, 1., lambda _: self.update())
        self.pull = Tween(self, QPointF(), lambda _: self.update())
        self.turn = Tween(self, 0., lambda _: self.update())
        self.pressed.connect(lambda: self.press.to(.97, PRESS))
        self.released.connect(lambda: self.press.to(1., RELEASE, spring=True))

    def mouseMoveEvent(self, event):
        if (self.property("variant") == "primary" and not theme.is_reduced_motion()
                and event.pointingDevice().type() == QInputDevice.DeviceType.Mouse):
            delta = event.position() - QRectF(self.rect()).center()
            self.pull.to(QPointF(3 * delta.x() / max(1, self.width()),
                                 4 * delta.y() / max(1, self.height())), HOVER)
        super().mouseMoveEvent(event)

    def leaveEvent(self, event):
        if not self.pull.value.isNull() or self.pull.state() == Tween.Running:
            self.pull.to(QPointF(), HOVER)
        super().leaveEvent(event)

    def flip_icon(self, icon):
        self.setIcon(icon)
        self.turn.value = 180. - self.turn.value
        self.turn.to(0., ICON)

    def paintEvent(self, event):
        if (self.press.value == 1 and self.pull.value.isNull() and not self.turn.value
                or theme.is_reduced_motion()):
            return super().paintEvent(event)
        opt = QStyleOptionButton()
        self.initStyleOption(opt)
        if self.turn.value:
            pix = opt.icon.pixmap(opt.iconSize)
            opt.icon = QIcon(pix.transformed(QTransform().scale(
                1 - self.turn.value / 90, 1), Qt.SmoothTransformation))
        painter = QStylePainter(self)
        center = QRectF(self.rect()).center()
        painter.translate(center + self.pull.value)
        painter.scale(self.press.value, self.press.value)
        painter.translate(-center)
        painter.drawControl(QStyle.CE_PushButton, opt)
        painter.end()


_number = re.compile(r"-?\d[\d,]*(?:\.\d+)?")


class Counter(QLabel):
    """Keep text(), layout and accessibility at the real target during interpolation."""
    def __init__(self, value, parent=None):
        super().__init__(value, parent)
        self.display = value
        self.progress = Tween(self, 1., self._render)

    def setText(self, text):
        if text == self.text():
            return
        super().setText(text)
        self.progress.stop()
        if (not _number.search(text) or _number.sub("#", text) != _number.sub("#", self.display)
                or self.visibleRegion().isEmpty()):
            self.display = text
            return
        self.origins = [float(s.replace(",", "")) for s in _number.findall(self.display)]
        self.progress.value = 0.
        self.progress.to(1., COUNT)

    def _render(self, progress):
        origins = iter(self.origins)

        def interpolate(match):
            source = next(origins)
            token = match.group()
            value = source + (float(token.replace(",", "")) - source) * progress
            precision = len(token.partition(".")[2])
            return format(value, ("," if "," in token else "") + f".{precision}f")

        self.display = self.text() if progress == 1 else _number.sub(interpolate, self.text())
        self.update()

    def paintEvent(self, event):
        if self.display == self.text():
            return super().paintEvent(event)
        painter = QPainter(self)
        painter.setPen(self.palette().windowText().color())
        painter.drawText(self.contentsRect(), self.alignment(), self.display)
        painter.end()


class SpotlightCard(QFrame):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setMouseTracking(True)
        self.glow = Tween(self, 0., lambda _: self.update())
        self.point = QPointF()

    def mouseMoveEvent(self, event):
        if event.pointingDevice().type() == QInputDevice.DeviceType.Mouse and not theme.is_reduced_motion():
            self.point = event.position()
            if self.glow.endValue() != 1.:
                self.glow.to(1., HOVER)
            self.update()
        super().mouseMoveEvent(event)

    def leaveEvent(self, event):
        self.glow.to(0., HOVER)
        super().leaveEvent(event)

    def paintEvent(self, event):
        super().paintEvent(event)
        if self.glow.value and not theme.is_reduced_motion():
            gradient = QRadialGradient(self.point, 110)
            color = QColor(theme.ACCENT)
            color.setAlpha(round(17 * self.glow.value))
            gradient.setColorAt(0, color)
            color.setAlpha(0)
            gradient.setColorAt(1, color)
            painter = QPainter(self)
            painter.fillRect(self.rect().adjusted(2, 2, -2, -2), gradient)
            painter.end()


class SlidingBar(QTabBar):
    def __init__(self, parent):
        super().__init__(parent)
        self.line = QWidget(self)
        self.line.setGeometry(0, 0, 0, 0)
        self.line.setAttribute(Qt.WA_TransparentForMouseEvents)
        self.line.setStyleSheet(f"background:{theme.ACCENT}; border:none;")
        self.slide = Tween(self, QRectF(), lambda r: self.line.setGeometry(r.toRect()))
        self.currentChanged.connect(self._select)

    def _target(self):
        rect = self.tabRect(self.currentIndex())
        return QRectF(rect.x()+1, rect.bottom()-1, max(0, rect.width()-6), 2)

    def _select(self, index):
        self.slide.to(self._target(), TAB)

    def paintEvent(self, event):
        super().paintEvent(event)
        target = self._target()
        if (self.slide.value != target and
                (self.slide.state() == Tween.Stopped or self.slide.endValue() != target)):
            self.slide.stop()
            self.slide.value = target
            self.line.setGeometry(target.toRect())


class MotionTabs(QTabWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setTabBar(SlidingBar(self))
        self.setUsesScrollButtons(True)

    def tabInserted(self, index):
        super().tabInserted(index)
        symbols = {
            "Manifest Viewer": "code", "Permission Analysis": "shield",
            "Active Scan Findings": "scanner", "Risk Prioritization": "warning",
            "Audit Trail": "history", "Governance Dashboard": "dashboard",
            "Overview & Impact": "pulse", "Remediation Guide": "report", "Learning Mode": "book",
        }
        icon = symbols.get(self.tabText(index))
        if icon and self.tabIcon(index).isNull():
            self.setTabIcon(index, make_icon(icon, theme.ACCENT))


class PageEffect(QGraphicsEffect):
    def __init__(self, page, direction):
        super().__init__(page)
        self.direction = direction
        self.progress = Tween(page, 0., lambda _: self.update())
        self.progress.setParent(self)
        self.progress.finish = self._clear
        self.page = page

    def _clear(self):
        if self.page.graphicsEffect() is self:
            self.page.setGraphicsEffect(None)

    def draw(self, painter):
        remaining = 1 - self.progress.value
        painter.save()
        painter.translate(self.direction * 12 * remaining, 0)
        painter.setOpacity(1 - .12 * remaining)
        self.drawSource(painter)
        painter.restore()


class RevealLabel(QLabel):
    """A clipped label outside the layout keeps the settings hit area fixed."""
    def __init__(self, button, text):
        super().__init__(text, button.parentWidget())
        self.button = button
        button.setAccessibleName(text)
        self.setAttribute(Qt.WA_TransparentForMouseEvents)
        self.setStyleSheet(f"background:{theme.GRAY_2};color:{theme.GRAY_6};padding:4px;")
        self.hide()
        self.reveal = Tween(button, 0., self._place)
        button.installEventFilter(self)

    def eventFilter(self, obj, event):
        if event.type() in (QEvent.Move, QEvent.Resize) and self.isVisible():
            self._place(self.reveal.value)
        elif event.type() in (QEvent.Enter, QEvent.FocusIn, QEvent.Leave, QEvent.FocusOut):
            active = obj.hasFocus() or obj.underMouse() or event.type() == QEvent.Enter
            self.reveal.to(float(active), HOVER)
        elif event.type() == QEvent.Hide:
            self.reveal.stop()
            self.reveal.value = 0.
            self.hide()
        return False

    def _place(self, progress):
        box = self.button.geometry()
        size = self.sizeHint()
        width = round(size.width() * progress)
        x = box.right()+4 if box.right()+4+size.width() < self.parentWidget().width() else box.x()-width-4
        self.setGeometry(x, box.center().y()-size.height()//2, width, size.height())
        self.setVisible(width > 0)
        self.raise_()

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setOpacity(self.reveal.value)
        painter.fillRect(self.rect(), QColor(theme.GRAY_2))
        painter.setPen(QColor(theme.GRAY_6))
        painter.drawText(self.rect(), Qt.AlignCenter | Qt.TextSingleLine, self.text())
        painter.end()


class RowMotion(QWidget):
    """Paint viewport-sized slices. Never copy, move or recreate model items."""
    def __init__(self, table):
        super().__init__(table.viewport())
        self.table = table
        self.setAttribute(Qt.WA_TransparentForMouseEvents)
        self.hide()
        self.progress = Tween(table, 1., lambda _: self.update(), self.cancel)
        table.verticalScrollBar().valueChanged.connect(self.cancel)
        table.horizontalScrollBar().valueChanged.connect(self.cancel)
        table.viewport().installEventFilter(self)
        self.starts = {}

    def eventFilter(self, obj, event):
        if event.type() in (QEvent.MouseButtonPress, QEvent.Resize, QEvent.Hide):
            self.cancel()
        return False

    def cancel(self):
        self.progress.stop()
        self.hide()
        self.image = None

    def visible_rows(self):
        table = self.table
        row = table.rowAt(0)
        while 0 <= row < table.model().rowCount():
            y = table.rowViewportPosition(row)
            if y >= table.viewport().height():
                break
            yield row, y, table.rowHeight(row)
            row += 1

    def before(self):
        model = self.table.model()
        self.starts = {}
        if (not self.table.isVisible() or theme.is_reduced_motion()
                or getattr(model.sourceModel(), "is_virtual_db_mode", lambda: False)()):
            return
        for row, y, _ in self.visible_rows():
            key = model.mapToSource(model.index(row, 0)).row()
            self.starts[key] = y
        if self.isVisible():
            for key, start, end, _ in self.moves:
                self.starts[key] = start + (end-start) * self.progress.value
        self.cancel()

    def after(self):
        if not self.starts:
            return
        model = self.table.model()
        self.moves = []
        for row, y, height in self.visible_rows():
            key = model.mapToSource(model.index(row, 0)).row()
            self.moves.append((key, self.starts.get(key, y+6), y, height))
        self.starts.clear()
        if any(start != end for _, start, end, _ in self.moves):
            viewport = self.table.viewport()
            self.setGeometry(viewport.rect())
            self.image = viewport.grab()
            self.deleting = False
            self.play()

    def deleted(self, scan_id):
        if theme.is_reduced_motion() or not self.table.isVisible():
            return
        self.cancel()
        for row, y, height in self.visible_rows():
            item = self.table.item(row, 0)
            if item and item.data(Qt.UserRole) == scan_id:
                self.setGeometry(0, y, self.parentWidget().width(), height)
                self.image = self.parentWidget().grab(self.geometry())
                self.deleting = True
                self.play()
                break

    def play(self):
        self.show()
        self.raise_()
        self.progress.value = 0.
        self.progress.to(1., ROW)

    def paintEvent(self, event):
        if self.image is None:
            return
        painter = QPainter(self)
        t = self.progress.value
        if self.deleting:
            painter.setOpacity(1-t)
            painter.drawPixmap(round(-10*t), 0, self.image)
        else:
            painter.fillRect(self.rect(), self.table.palette().base())
            for _, start, end, height in self.moves:
                y = round(start + (end-start)*t)
                painter.setClipRect(0, y, self.width(), height)
                painter.drawPixmap(0, y-end, self.image)
        painter.end()


class DropOutline(QWidget):
    def __init__(self, panel):
        super().__init__(panel)
        self.setAttribute(Qt.WA_TransparentForMouseEvents)
        self.fade = Tween(panel, 0., lambda _: self.update(), self._settled)
        self.hide()

    def active(self, active):
        self.setGeometry(self.parentWidget().rect())
        self.show()
        self.raise_()
        self.fade.to(float(active), HOVER)

    def _settled(self):
        if not self.fade.value:
            self.hide()

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setOpacity(.65 * self.fade.value)
        painter.setPen(QColor(theme.ACCENT))
        painter.drawRoundedRect(self.rect().adjusted(3, 3, -3, -3), 6, 6)
        painter.end()
