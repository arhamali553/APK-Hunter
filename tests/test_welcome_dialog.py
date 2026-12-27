"""Startup remains one full-size window with an explicit, animated gate."""
from PySide6.QtCore import Qt
from PySide6.QtGui import QKeySequence, QShortcut
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QMainWindow, QWidget

from app.core import theme
from app.gui.welcome_dialog import INTRO_DURATION_MS, SLIDE_DURATION_MS, install_welcome


def _window():
    window = QMainWindow()
    window.resize(1180, 740)
    dashboard = QWidget()
    window.setCentralWidget(dashboard)
    window.setAcceptDrops(True)
    shortcut = QShortcut(QKeySequence("Ctrl+O"), window)
    stack = install_welcome(window)
    window.show()
    QApplication.processEvents()
    return window, dashboard, shortcut, stack


def test_continue_waits_then_slides_in_same_window(monkeypatch):
    monkeypatch.setattr(theme, "is_reduced_motion", lambda: False)
    window, dashboard, shortcut, stack = _window()
    welcome = stack.welcome
    geometry = window.geometry()
    assert welcome.isVisible() and welcome.geometry() == stack.rect()
    assert not welcome.isWindow() and not dashboard.isWindow()
    assert not dashboard.isVisible()
    assert not shortcut.isEnabled() and not window.acceptDrops()
    assert welcome.continue_button.isHidden() and not welcome.continue_button.isEnabled()
    welcome._continue()
    assert not stack.finished
    QTest.qWait(INTRO_DURATION_MS + 300)
    assert welcome.continue_button.isVisible() and welcome.continue_button.isEnabled()
    assert not dashboard.isVisible()
    QTest.keyClick(welcome.continue_button, Qt.Key_Return)
    QTest.qWait(120)
    assert stack._sliding and not stack.finished
    assert welcome.x() < 0 and dashboard.x() > 0
    assert dashboard.isVisible() and not dashboard.isEnabled()
    assert window.geometry() == geometry
    QTest.qWait(SLIDE_DURATION_MS + 160)
    assert stack.finished and dashboard.isVisible() and dashboard.isEnabled()
    assert not welcome.isVisible() and dashboard.geometry() == stack.rect()
    assert shortcut.isEnabled() and window.acceptDrops()
    assert window.geometry() == geometry
    assert [w for w in QApplication.topLevelWidgets() if w.isVisible()] == [window]
    window.close()


def test_reduced_motion_still_requires_explicit_continue(monkeypatch):
    monkeypatch.setattr(theme, "is_reduced_motion", lambda: True)
    window, dashboard, shortcut, stack = _window()
    assert stack.welcome.continue_button.isVisible()
    assert not stack.welcome._timer.isActive()
    assert not dashboard.isVisible()
    stack.welcome.continue_button.click()
    assert stack.finished and dashboard.isVisible()
    assert shortcut.isEnabled()
    window.close()


def test_resize_during_slide_and_repeated_continue(monkeypatch):
    monkeypatch.setattr(theme, "is_reduced_motion", lambda: False)
    window, dashboard, _, stack = _window()
    stack.welcome._finish_intro()
    stack.welcome.continue_button.click()
    stack.welcome._continue()
    QTest.qWait(100)
    window.resize(1300, 800)
    QTest.qWait(SLIDE_DURATION_MS + 160)
    assert stack.finished
    assert dashboard.geometry() == stack.rect()
    assert not stack.welcome.isVisible()
    window.close()


def test_close_before_continue_never_opens_dashboard(monkeypatch):
    monkeypatch.setattr(theme, "is_reduced_motion", lambda: False)
    window, dashboard, _, stack = _window()
    window.close()
    QApplication.processEvents()
    assert not window.isVisible() and not dashboard.isVisible()
    assert not stack.finished
