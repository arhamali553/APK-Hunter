"""Navigation controls shared by the cyber-themed desktop views."""
from PySide6.QtCore import QSettings
from PySide6.QtWidgets import QApplication
from app.gui.main_window import MainWindow
from app.gui.findings_view import FindingDetailsDialog
from app.gui.motion import MotionTabs


def test_section_selection_and_tab_icons(tmp_path):
    window = MainWindow(settings=QSettings(str(tmp_path / "tabs.ini"), QSettings.IniFormat))
    try:
        protection = window._protection_center_view
        for i, button in enumerate(protection._tab_buttons):
            button.click()
            QApplication.processEvents()
            assert protection._stack.currentIndex() == i
            assert button.isEnabled() and button.isChecked()
            assert sum(b.isChecked() for b in protection._tab_buttons) == 1
        dialog = FindingDetailsDialog(window)
        groups = [window._inspector_tabs, window._findings_hub_tabs,
                  window._audit_governance_tabs, window._remediation_view._detail_tabs,
                  dialog._tabs]
        for tabs in groups:
            assert isinstance(tabs, MotionTabs)
            for index in range(tabs.count()):
                assert not tabs.tabIcon(index).isNull(), tabs.tabText(index)
                tabs.setCurrentIndex(index)
                assert tabs.currentIndex() == index
    finally:
        window.close()
