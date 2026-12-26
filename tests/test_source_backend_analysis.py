"""Tests for Source / Backend Analysis page functionality."""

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
from app.core.file_utils import get_archive_symlinks, validate_project_archive
from app.gui.source_backend_worker import SourceBackendScanWorker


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


def _create_test_zip_with_symlinks(tmp_path, symlinks):
    """Create a ZIP archive with the given symbolic links."""
    zip_path = tmp_path / "test_with_symlinks.zip"

    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        # Add a regular file
        zf.writestr("normal_file.txt", "This is a normal file\n")

        # Add symbolic links
        for sl in symlinks:
            info = zipfile.ZipInfo(sl["name"])
            info.external_attr = (0o120000 << 16)  # S_IFLNK
            info.compress_type = zipfile.ZIP_STORED
            zf.writestr(info, sl["target"])

    return zip_path


def _create_normal_zip(tmp_path):
    """Create a normal ZIP archive without symlinks."""
    zip_path = tmp_path / "normal.zip"

    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("file1.py", "print('hello')\n")
        zf.writestr("config.yaml", "key: value\n")
        zf.writestr("subdir/file.txt", "content\n")

    return zip_path


def _create_source_files(tmp_path):
    """Create test source files with known vulnerabilities."""
    files = []
    py_file = tmp_path / "vuln.py"
    py_file.write_text("""
import os
password = "supersecret123"
api_key = "AKIA1234567890ABCDEF"
def query(user_input):
    return f"SELECT * FROM users WHERE name = '{user_input}'"
""")
    files.append(str(py_file))

    js_file = tmp_path / "vuln.js"
    js_file.write_text("""
const password = "secret123";
function execCmd(input) {
    eval(input);  // unsafe
}
""")
    files.append(str(js_file))

    return files


class TestSourceBackendSymlinkHandling:
    """Test symbolic link detection and handling for Source/Backend page."""

    def test_zip_with_symlinks_detected(self, tmp_path):
        """ZIP with symlinks should be detected during validation."""
        symlinks = [
            {"name": "link1.txt", "target": "/etc/passwd"},
            {"name": "link2.txt", "target": "../outside.txt"},
        ]
        zip_path = _create_test_zip_with_symlinks(tmp_path, symlinks)

        ok, msg = validate_project_archive(zip_path)
        assert ok is True
        assert "symbolic link" in msg.lower()
        assert "2" in msg

    def test_get_archive_symlinks_returns_details(self, tmp_path):
        """get_archive_symlinks should return name and target for each symlink."""
        symlinks = [
            {"name": "link1.txt", "target": "/etc/passwd"},
            {"name": "link2.txt", "target": "../outside.txt"},
        ]
        zip_path = _create_test_zip_with_symlinks(tmp_path, symlinks)

        found = get_archive_symlinks(zip_path)
        assert len(found) == 2
        assert found[0]["name"] == "link1.txt"
        assert found[0]["target"] == "/etc/passwd"
        assert found[1]["name"] == "link2.txt"
        assert found[1]["target"] == "../outside.txt"

    def test_normal_zip_no_symlinks(self, tmp_path):
        """Normal ZIP without symlinks should have empty symlink list."""
        zip_path = _create_normal_zip(tmp_path)
        found = get_archive_symlinks(zip_path)
        assert found == []


class TestSourceBackendWorker:
    """Test SourceBackendScanWorker for individual file scanning."""

    def test_worker_scans_python_file(self, qapp, tmp_path):
        """Worker should find hardcoded secrets in Python files."""
        files = _create_source_files(tmp_path)
        py_file = [f for f in files if f.endswith('.py')][0]

        worker = SourceBackendScanWorker([py_file], "Standard Scan")
        results = {}

        def on_completed(result):
            results['result'] = result

        worker.scan_completed.connect(on_completed)
        worker.run()
        qapp.processEvents()

        assert 'result' in results
        result = results['result']
        assert result['success'] is True
        assert len(result['findings']) > 0

        # Check for SECRET001 finding
        secret_findings = [f for f in result['findings'] if f.get('rule_id') == 'SECRET001']
        assert len(secret_findings) > 0

    def test_worker_scans_javascript_file(self, qapp, tmp_path):
        """Worker should find issues in JavaScript files."""
        files = _create_source_files(tmp_path)
        js_file = [f for f in files if f.endswith('.js')][0]

        worker = SourceBackendScanWorker([js_file], "Standard Scan")
        results = {}

        def on_completed(result):
            results['result'] = result

        worker.scan_completed.connect(on_completed)
        worker.run()
        qapp.processEvents()

        assert 'result' in results
        result = results['result']
        assert result['success'] is True
        assert len(result['findings']) > 0

    def test_worker_scans_multiple_files(self, qapp, tmp_path):
        """Worker should scan multiple files and combine findings."""
        files = _create_source_files(tmp_path)

        worker = SourceBackendScanWorker(files, "Standard Scan")
        results = {}

        def on_completed(result):
            results['result'] = result

        worker.scan_completed.connect(on_completed)
        worker.run()
        qapp.processEvents()

        assert 'result' in results
        result = results['result']
        assert result['success'] is True
        assert result['summary']['files_analyzed'] == 2
        assert len(result['findings']) > 0

    def test_worker_respects_cancellation(self, qapp, tmp_path):
        """Worker should respect cancellation request."""
        files = _create_source_files(tmp_path)

        worker = SourceBackendScanWorker(files, "Standard Scan")
        worker.request_cancel()

        results = {}
        def on_completed(result):
            results['result'] = result

        worker.scan_completed.connect(on_completed)
        worker.run()
        qapp.processEvents()

        # Should have been cancelled
        if 'result' in results:
            assert results['result'].get('canceled') is True


class TestSourceBackendPageIntegration:
    """Integration tests for Source/Backend page UI interactions."""

    def test_page_switching_preserves_apk_analysis_state(self, main_window, qapp):
        """Switching to Source/Backend and back should not lose APK Analysis state."""
        # Verify APK Analysis page exists and has content
        assert main_window._pages.indexOf(main_window._scroll) >= 0

        # Switch to Source/Backend (index 2)
        main_window._sidebar.set_current(2)
        main_window._on_page_selected(2)
        qapp.processEvents()
        assert main_window._pages.currentWidget() is main_window._source_backend_page

        # Switch back to APK Analysis (index 1)
        main_window._sidebar.set_current(1)
        main_window._on_page_selected(1)
        qapp.processEvents()
        assert main_window._pages.currentWidget() is main_window._scroll

        # APK Analysis components should still be accessible
        assert hasattr(main_window, '_ws_panel')
        assert hasattr(main_window, '_findings_model')

    def test_source_backend_page_independent_state(self, main_window, qapp):
        """Source/Backend page should maintain independent state from APK Analysis."""
        # Navigate to Source/Backend (index 2)
        main_window._sidebar.set_current(2)
        main_window._on_page_selected(2)
        qapp.processEvents()

        # Verify independent components exist
        assert main_window._sb_findings_model is not main_window._findings_model
        assert main_window._sb_prog_bar is not main_window._prog_bar
        assert main_window._sb_scan_log is not main_window._scan_log
        assert main_window._sb_summary_grid is not main_window._summary_grid

    def test_source_backend_clear_resets_state(self, main_window, qapp):
        """Clear button should reset Source/Backend page state."""
        # Navigate to Source/Backend (index 2)
        main_window._sidebar.set_current(2)
        main_window._on_page_selected(2)
        qapp.processEvents()

        # Click clear (should not error even with no input)
        main_window._on_sb_clear()
        qapp.processEvents()

        # Verify state is cleared
        assert main_window._sb_project_path is None
        assert main_window._sb_file_paths is None
        assert main_window._sb_scan_results is None
        assert main_window._sb_empty.isVisible()
        assert not main_window._sb_info.isVisible()


if __name__ == "__main__":
    pytest.main([__file__, "-v"])