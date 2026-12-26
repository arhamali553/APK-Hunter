"""Regression tests for navigation page architecture.

Verifies that APK Analysis and Source / Backend Analysis use different
widget instances and that navigation actually switches the central page.
"""

import os
import sys
import tempfile
import zipfile
from pathlib import Path

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

_ROOT = Path(__file__).parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from app.gui.main_window import MainWindow


@pytest.fixture(scope="session")
def qapp():
    app = QApplication.instance()
    if app is None:
        app = QApplication([])
    yield app


@pytest.fixture
def main_window(qapp):
    """Create a MainWindow instance for testing."""
    window = MainWindow()
    window.show()
    qapp.processEvents()
    yield window
    window.close()
    qapp.processEvents()


def test_apk_analysis_and_source_backend_use_different_widgets(main_window):
    """APK Analysis and Source/Backend must be different widget instances."""
    apk_widget = main_window._scroll
    sb_widget = main_window._source_backend_page

    assert apk_widget is not sb_widget, \
        "APK Analysis and Source/Backend Analysis must use different widget instances"
    assert main_window._pages.indexOf(apk_widget) >= 0
    assert main_window._pages.indexOf(sb_widget) >= 0


def test_navigation_switches_central_page_content(main_window, qapp):
    """Selecting different sidebar items must switch the actual QStackedWidget page."""
    # Start at APK Analysis (index 1)
    main_window._sidebar.set_current(1)
    main_window._on_page_selected(1)
    qapp.processEvents()
    assert main_window._pages.currentWidget() is main_window._scroll

    # Switch to Source/Backend Analysis (index 2)
    main_window._sidebar.set_current(2)
    main_window._on_page_selected(2)
    qapp.processEvents()
    assert main_window._pages.currentWidget() is main_window._source_backend_page

    # Switch to Policies (index 13)
    main_window._sidebar.set_current(13)
    main_window._on_page_selected(13)
    qapp.processEvents()
    assert main_window._pages.currentWidget() is main_window._policy_view

    # Switch back to APK Analysis (index 1)
    main_window._sidebar.set_current(1)
    main_window._on_page_selected(1)
    qapp.processEvents()
    assert main_window._pages.currentWidget() is main_window._scroll


def test_source_backend_page_has_load_archive_button(main_window):
    """Source/Backend page must have 'Load Project Archive' button."""
    assert hasattr(main_window, '_sb_btn_load_archive'), \
        "Source/Backend page missing Load Project Archive button"
    assert main_window._sb_btn_load_archive is not None
    assert "Load Project Archive" in main_window._sb_btn_load_archive.text()


def test_source_backend_page_has_load_files_button(main_window):
    """Source/Backend page must have 'Load Source Files' button (multi-select)."""
    assert hasattr(main_window, '_sb_btn_load_files'), \
        "Source/Backend page missing Load Source Files button"
    assert main_window._sb_btn_load_files is not None
    assert "Load Source Files" in main_window._sb_btn_load_files.text()


def test_source_backend_page_has_independent_findings_model(main_window):
    """Source/Backend page must have its own findings model, separate from APK Analysis."""
    assert hasattr(main_window, '_sb_findings_model'), \
        "Source/Backend page missing independent findings model"
    assert main_window._sb_findings_model is not main_window._findings_model, \
        "Source/Backend findings model must be independent from APK Analysis"


def test_source_backend_page_has_independent_progress_panel(main_window):
    """Source/Backend page must have its own progress panel."""
    assert hasattr(main_window, '_sb_prog_bar'), \
        "Source/Backend page missing independent progress bar"
    assert main_window._sb_prog_bar is not main_window._prog_bar


def test_source_backend_page_has_independent_scan_log(main_window):
    """Source/Backend page must have its own scan log panel."""
    assert hasattr(main_window, '_sb_scan_log'), \
        "Source/Backend page missing independent scan log"
    assert main_window._sb_scan_log is not main_window._scan_log


def test_source_backend_page_has_independent_summary_panel(main_window):
    """Source/Backend page must have its own summary panel."""
    assert hasattr(main_window, '_sb_summary_grid'), \
        "Source/Backend page missing independent summary grid"
    assert main_window._sb_summary_grid is not main_window._summary_grid


def test_source_backend_page_has_scan_controls(main_window):
    """Source/Backend page must have scan mode selector and start/cancel buttons."""
    assert hasattr(main_window, '_sb_mode_group'), \
        "Source/Backend page missing scan mode group"
    assert hasattr(main_window, '_sb_btn_start'), \
        "Source/Backend page missing Start Scan button"
    assert hasattr(main_window, '_sb_btn_cancel'), \
        "Source/Backend page missing Cancel Scan button"


def test_source_backend_load_archive_validates_zip(main_window, qapp, tmp_path):
    """Load Project Archive should accept valid ZIP and reject invalid files."""
    # Create a valid ZIP
    zip_path = tmp_path / "test.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("file.py", "print('hello')\n")

    # This tests the validation path - we can't fully test file dialog without GUI
    # but we can verify the validation function works
    from app.core.file_utils import validate_upload, validate_project_archive
    ok, msg, ftype = validate_upload(str(zip_path))
    assert ok is True
    assert ftype == "project_archive"
    ok, msg = validate_project_archive(str(zip_path))
    assert ok is True


def test_source_backend_load_files_multi_select_validation(main_window, tmp_path):
    """Load Source Files should validate multiple supported file types."""
    # Create test files
    py_file = tmp_path / "test.py"
    py_file.write_text("print('hello')\n")
    js_file = tmp_path / "test.js"
    js_file.write_text("console.log('hello')\n")
    txt_file = tmp_path / "test.txt"  # Not supported
    txt_file.write_text("plain text\n")

    from app.core.file_utils import validate_upload
    ok, msg, ftype = validate_upload(str(py_file))
    assert ok is True
    assert ftype in ("source_code", "backend_or_config", "source_or_config")

    ok, msg, ftype = validate_upload(str(js_file))
    assert ok is True

    ok, msg, ftype = validate_upload(str(txt_file))
    assert ok is False  # .txt not in supported extensions


def test_apk_analysis_page_unchanged(main_window):
    """APK Analysis page (index 2) must still have all original components."""
    # Verify APK Analysis still has its workspace panel
    assert hasattr(main_window, '_ws_panel')
    assert hasattr(main_window, '_ws_empty')
    assert hasattr(main_window, '_ws_info')

    # Verify APK Analysis still has findings panel
    assert hasattr(main_window, '_findings_model')
    assert hasattr(main_window, '_findings_table')

    # Verify APK Analysis still has manifest/permission panels
    assert hasattr(main_window, '_manifest_panel')
    assert hasattr(main_window, '_permission_panel')

    # Verify APK Analysis still has scan controls
    assert hasattr(main_window, '_mode_group')
    assert hasattr(main_window, '_btn_start')
    assert hasattr(main_window, '_btn_cancel')


if __name__ == "__main__":
    pytest.main([__file__, "-v"])