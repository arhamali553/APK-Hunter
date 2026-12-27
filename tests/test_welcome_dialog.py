"""Welcome flow: animation gating, keyboard activation, and reduced motion."""
from PySide6.QtCore import Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QDialog

from app.core import theme
from app.gui.welcome_dialog import INTRO_DURATION_MS, WelcomeDialog, show_welcome


def test_continue_waits_for_animation(monkeypatch):
    monkeypatch.setattr(theme, "is_reduced_motion", lambda: False)
    dialog = WelcomeDialog()
    dialog.show()
    QApplication.processEvents()
    assert dialog.continue_button.isHidden()
    assert not dialog.continue_button.isEnabled()
    dialog.accept()
    assert dialog.isVisible()
    QTest.qWait(INTRO_DURATION_MS + 300)
    assert dialog.progress.value() == 1000
    assert dialog.continue_button.isVisible() and dialog.continue_button.isEnabled()
    assert dialog.isVisible()  # no auto-navigation
    QTest.keyClick(dialog.continue_button, Qt.Key_Return)
    assert dialog.result() == QDialog.Accepted


def test_reduced_motion_and_close(monkeypatch):
    monkeypatch.setattr(theme, "is_reduced_motion", lambda: True)
    dialog = WelcomeDialog()
    dialog.show()
    QApplication.processEvents()
    assert dialog.continue_button.isVisible()
    assert not dialog._timer.isActive()
    QTest.keyClick(dialog, Qt.Key_Escape)
    assert dialog.result() == QDialog.Rejected


def test_close_before_intro_finishes(monkeypatch):
    monkeypatch.setattr(theme, "is_reduced_motion", lambda: False)
    dialog = WelcomeDialog()
    dialog.show()
    dialog.reject()
    assert not dialog._timer.isActive()
    assert dialog.result() == QDialog.Rejected


def test_show_welcome_restores_application_setting(monkeypatch):
    monkeypatch.setattr(theme, "is_reduced_motion", lambda: True)
    app = QApplication.instance()
    previous = app.quitOnLastWindowClosed()
    assert show_welcome(app, auto_continue=True)
    assert app.quitOnLastWindowClosed() == previous
