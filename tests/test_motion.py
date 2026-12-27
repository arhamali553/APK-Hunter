"""Desktop motion contracts, exercised without a display server."""
from time import perf_counter

import pytest
from PySide6.QtCore import QEvent, Qt, QPoint, QPointF
from PySide6.QtGui import QInputDevice, QMouseEvent, QPointingDevice
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QWidget, QApplication, QTableWidget, QTableWidgetItem

from app.core import theme
from app.gui.components import Button, TopBar
from app.gui.cyber_widgets import AnimatedStackedWidget
from app.gui.dashboard_view import ClickableSeverityCard
from app.gui.findings_view import FindingsFilterProxyModel, FindingsTableModel, FindingsTableView
from app.gui.motion import Counter, DropOutline, MotionTabs, RowMotion
from app.gui.workspace_panels import CollapsibleScanLogPanel


@pytest.fixture(autouse=True)
def motion(monkeypatch):
    monkeypatch.setattr(theme, "is_reduced_motion", lambda: False)


def show(widget):
    widget.show()
    QApplication.processEvents()
    return widget


def test_keyboard_press_and_mouse():
    button = show(Button("Run", "primary"))
    before = button.geometry()
    QTest.keyPress(button, Qt.Key_Space)
    QTest.qWait(110)
    assert button.press.value == .97
    QTest.keyRelease(button, Qt.Key_Space)
    QTest.mouseMove(button, QPoint(5, 5))
    QTest.qWait(190)
    assert button.press.value == 1 and button.geometry() == before
    assert 0 < button.pull.value.manhattanLength() <= 5
    button.close()
    card = show(ClickableSeverityCard("High"))
    QTest.mouseMove(card, QPoint(10, 10))
    QTest.qWait(180)
    assert card.glow.value == 1


def test_counter_retarget_and_reduced(monkeypatch):
    label = show(Counter("0 / 0"))
    label.setText("1,000 / 20")
    QTest.qWait(95)
    assert label.text() == "1,000 / 20" and label.display != label.text()
    old = label.display
    label.setText("3 / 2")
    assert old == label.display
    QTest.qWait(460)
    assert label.display == "3 / 2"
    monkeypatch.setattr(theme, "is_reduced_motion", lambda: True)
    label.setText("0 / 1")
    assert label.display == "0 / 1"


def test_tabs_navigation_and_log():
    tabs = MotionTabs()
    stack = AnimatedStackedWidget()
    for title in ("A", "Different width", "B"):
        tabs.addTab(QWidget(), title)
        stack.addWidget(QWidget())
    show(tabs)
    show(stack)
    tabs.setCurrentIndex(1)
    stack.setCurrentIndex(1)
    assert stack.currentWidget().graphicsEffect().direction == 1
    QTest.qWait(50)
    tabs.setCurrentIndex(2)
    stack.setLayoutDirection(Qt.RightToLeft)
    stack.setCurrentIndex(0)
    assert stack.widget(1).graphicsEffect() is None
    assert stack.currentWidget().graphicsEffect().direction == 1
    panel = show(CollapsibleScanLogPanel(expanded=False))
    panel.toggle()
    QTest.qWait(90)
    panel.toggle()
    QTest.qWait(310)
    assert panel._body_container.isHidden()
    assert stack.currentWidget().graphicsEffect() is None
    assert tabs.tabBar().line.geometry() == tabs.tabBar()._target().toRect()


def test_sort_filter_and_drop():
    model = FindingsTableModel()
    model.set_findings([{"title": f"Row {i}", "id": str(i)} for i in range(10000)])
    proxy = FindingsFilterProxyModel()
    proxy.setSourceModel(model)
    table = FindingsTableView()
    table.setModel(proxy)
    table.resize(1024, 500)
    show(table)
    proxy.set_search_text("Row 2")
    assert 0 < len(table._rows.moves) < 25
    proxy.sort(1, Qt.DescendingOrder)
    assert proxy.rowCount() == 1111
    deadline = perf_counter() + 1
    while table._rows.isVisible() and perf_counter() < deadline:
        QTest.qWait(20)
    assert table._rows.isHidden()
    drop = DropOutline(table)
    drop.active(True)
    QTest.qWait(50)
    drop.active(False)
    QTest.qWait(180)
    assert drop.isHidden()


def test_history_exit_and_settings():
    table = QTableWidget(2, 1)
    item = QTableWidgetItem("Sample")
    item.setData(Qt.UserRole, "sample")
    table.setItem(0, 0, item)
    show(table)
    overlay = RowMotion(table)
    overlay.deleted("sample")
    assert overlay.isVisible()
    table.removeRow(0)
    QTest.qWait(250)
    assert overlay.isHidden()
    bar = show(TopBar())
    bar._btn_settings.setFocus(Qt.TabFocusReason)
    QTest.qWait(180)
    assert bar.settings_hint.isVisible()


def test_paint_timing():
    tabs = MotionTabs()
    for text in ("One", "A longer title"):
        tabs.addTab(QWidget(), text)
    tabs.resize(1024, 600)
    show(tabs)
    tabs.setCurrentIndex(1)
    times = []
    for i in range(60):
        tabs.tabBar().slide.setCurrentTime(i*3)
        start = perf_counter()
        tabs.grab()
        times.append((perf_counter()-start)*1000)
    print(f"Offscreen tab grab mean {sum(times)/60:.2f}ms p95 {sorted(times)[56]:.2f}ms")

def test_touch_suppresses_pointer_effects():
    touch = QPointingDevice("test touch", 42, QInputDevice.DeviceType.TouchScreen,
                            QPointingDevice.PointerType.Finger, QInputDevice.Capability.Position,
                            1, 0)
    button = show(Button("Start", "primary"))
    card = show(ClickableSeverityCard("High"))
    for widget in (button, card):
        event = QMouseEvent(QEvent.MouseMove, QPointF(3, 3), QPointF(3, 3),
                            Qt.NoButton, Qt.NoButton, Qt.NoModifier, touch)
        QApplication.sendEvent(widget, event)
    QTest.qWait(175)
    assert button.pull.value.isNull() and card.glow.value == 0


def test_compact_layout_and_interruption():
    tabs = MotionTabs()
    for title in ("One", "Very long tab title", "Another tab", "End"):
        tabs.addTab(QWidget(), title)
    tabs.resize(320, 480)
    show(tabs)
    for index in (3, 0, 2, 1):
        tabs.setCurrentIndex(index)
        QTest.qWait(30)
    QTest.qWait(250)
    assert tabs.tabBar().line.geometry() == tabs.tabBar()._target().toRect()
    assert tabs.width() == 320
