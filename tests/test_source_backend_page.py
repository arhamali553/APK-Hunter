"""Real-workflow GUI tests for the dedicated Source / Backend Analysis page."""

import io
import os
import time
import zipfile
from pathlib import Path

from PySide6.QtCore import QSettings, Qt
from PySide6.QtWidgets import QApplication, QDialog, QFileDialog

from app.gui.main_window import MainWindow


def _app() -> QApplication:
    app = QApplication.instance()
    if app is None:
        app = QApplication([])
    return app


def _temp_settings(tmp_path: Path) -> QSettings:
    return QSettings(str(tmp_path / "settings.ini"), QSettings.Format.IniFormat)


def _process_events_until(predicate, timeout_s: float = 15.0) -> bool:
    app = _app()
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        app.processEvents()
        if predicate():
            return True
        time.sleep(0.02)
    app.processEvents()
    return bool(predicate())


def _create_vulnerable_zip(zip_path: Path) -> Path:
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr(
            "backend/app.py",
            (
                'import jwt\n'
                'import requests\n'
                'API_SECRET = "sk_live_51TestHardcodedSecretKey123456"\n'
                'def decode_tok(tok):\n'
                '    return jwt.decode(tok, options={"verify_signature": False})\n'
                'def fetch():\n'
                '    return requests.get("http://example.com/api", verify=False)\n'
            ),
        )
        zf.writestr(
            ".env",
            "DATABASE_URL=postgres://admin:SuperSecretPass123@db.internal:5432/prod\n",
        )
    return zip_path


def _create_zip_with_symlink(zip_path: Path) -> Path:
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("src/app.py", 'DEBUG = True\nSECRET = "hardcoded_token_abc123456"\n')
        zi = zipfile.ZipInfo("src/link.py")
        # POSIX symlink mode (0120777 << 16)
        zi.create_system = 3
        zi.external_attr = (0o120777 << 16)
        zf.writestr(zi, "/etc/passwd")
    return zip_path


def test_source_backend_page_has_independent_widgets_and_navigation(tmp_path: Path):
    _app()
    win = MainWindow(settings=_temp_settings(tmp_path))
    try:
        # Separate page widget in QStackedWidget
        assert win._source_backend_page is not win._scroll
        assert win._pages.indexOf(win._source_backend_page) >= 0
        assert win._pages.indexOf(win._scroll) >= 0

        # Independent panel/model instances
        assert win._sb_findings_table is not win._findings_table
        assert win._sb_findings_model is not win._findings_model
        assert win._sb_prog_bar is not win._prog_bar
        assert win._sb_scan_log is not win._scan_log
        assert win._sb_sum_labels is not win._sum_labels
        assert win._sb_overview_panel is not None

        # Navigation switching via QStackedWidget
        win._sidebar.set_current(2)
        win._on_page_selected(2)
        assert win._pages.currentWidget() is win._source_backend_page

        win._sidebar.set_current(1)
        win._on_page_selected(1)
        assert win._pages.currentWidget() is win._scroll

        win._sidebar.set_current(0)
        win._on_page_selected(0)
        assert win._pages.currentWidget() is win._dashboard_view

        win._sidebar.set_current(11)
        win._on_page_selected(11)
        assert win._pages.currentWidget() is win._workspace_view
    finally:
        win.close()


def test_source_backend_zip_upload_and_background_scan(tmp_path: Path, monkeypatch):
    _app()
    monkeypatch.setattr("app.core.scan_history._history_dir", lambda: tmp_path / "history")

    zip_path = _create_vulnerable_zip(tmp_path / "sample_project.zip")
    win = MainWindow(settings=_temp_settings(tmp_path))
    try:
        win._sidebar.set_current(2)
        win._on_page_selected(2)

        monkeypatch.setattr(
            QFileDialog,
            "getOpenFileName",
            lambda *args, **kwargs: (str(zip_path), "Project Archive (*.zip)"),
        )
        win._sb_btn_load_archive.click()

        assert win._sb_project_path == str(zip_path)
        assert win._sb_file_paths is None
        assert "Archive" in win._sb_lbl_input_type.text()

        # Start real background ProjectScanWorker scan
        win._sb_btn_start.click()

        done = _process_events_until(
            lambda: (not win._is_scanning_sb()) and win._sb_scan_results is not None,
            timeout_s=20.0,
        )
        assert done, "Source/Backend ZIP scan did not complete in time"
        assert win._sb_scan_results.get("success") is True
        assert win._sb_findings_model.rowCount() > 0
        # APK Analysis page must remain completely untouched
        assert win._findings_model.rowCount() == 0
        assert win._apk_path is None
    finally:
        win.close()


def test_source_backend_multifile_upload_and_background_scan(tmp_path: Path, monkeypatch):
    _app()
    monkeypatch.setattr("app.core.scan_history._history_dir", lambda: tmp_path / "history")

    py_file = tmp_path / "auth.py"
    py_file.write_text(
        'import jwt\n'
        'def verify(token):\n'
        '    return jwt.decode(token, options={"verify_signature": False})\n',
        encoding="utf-8",
    )
    cfg_file = tmp_path / "config.json"
    cfg_file.write_text(
        '{"jwt_secret": "super_hardcoded_secret_value_12345", "debug": true}\n',
        encoding="utf-8",
    )

    win = MainWindow(settings=_temp_settings(tmp_path))
    try:
        win._sidebar.set_current(2)
        win._on_page_selected(2)

        monkeypatch.setattr(
            QFileDialog,
            "getOpenFileNames",
            lambda *args, **kwargs: ([str(py_file), str(cfg_file)], "All Supported (*)"),
        )
        win._sb_btn_load_files.click()

        assert win._sb_project_path is None
        assert win._sb_file_paths == [str(py_file), str(cfg_file)]
        assert "2" in win._sb_lbl_file_count.text()

        # Select Deep Scan mode and start background SourceBackendScanWorker
        win._sb_mode_group.button(2).click()
        win._sb_btn_start.click()

        done = _process_events_until(
            lambda: (not win._is_scanning_sb()) and win._sb_scan_results is not None,
            timeout_s=20.0,
        )
        assert done, "Source/Backend multi-file scan did not complete in time"
        assert win._sb_scan_results.get("success") is True
        assert win._sb_findings_model.rowCount() > 0
        assert int(win._sb_sum_labels["total"].text()) == win._sb_findings_model.rowCount()
        assert win._findings_model.rowCount() == 0
    finally:
        win.close()


def test_source_backend_scan_cancellation(tmp_path: Path, monkeypatch):
    _app()
    monkeypatch.setattr("app.core.scan_history._history_dir", lambda: tmp_path / "history")

    # Create enough files so background scan is still running when Cancel is clicked
    files = []
    for i in range(40):
        f = tmp_path / f"mod_{i}.py"
        f.write_text(
            "\n".join([f'VAL_{j} = "dummy_value_{j}"' for j in range(150)]),
            encoding="utf-8",
        )
        files.append(str(f))

    win = MainWindow(settings=_temp_settings(tmp_path))
    try:
        win._sidebar.set_current(2)
        win._on_page_selected(2)

        monkeypatch.setattr(
            QFileDialog,
            "getOpenFileNames",
            lambda *args, **kwargs: (files, "All Supported (*)"),
        )
        win._sb_btn_load_files.click()
        win._sb_btn_start.click()
        win._sb_btn_cancel.click()

        done = _process_events_until(lambda: not win._is_scanning_sb(), timeout_s=15.0)
        assert done, "Cancelled Source/Backend scan thread did not stop in time"
    finally:
        win.close()


def test_source_backend_symlink_warning_and_safe_skipping(tmp_path: Path, monkeypatch):
    _app()
    monkeypatch.setattr("app.core.scan_history._history_dir", lambda: tmp_path / "history")

    zip_path = _create_zip_with_symlink(tmp_path / "with_symlink.zip")
    win = MainWindow(settings=_temp_settings(tmp_path))
    try:
        # 1) User declines symlink warning -> archive is NOT loaded
        prompts = []

        def _decline(dlg_self):
            prompts.append(dlg_self.windowTitle())
            return QDialog.DialogCode.Rejected

        monkeypatch.setattr(QDialog, "exec", _decline)
        assert win._validate_and_load_sb_archive(str(zip_path)) is False
        assert prompts == ["Symbolic Links Detected"]
        assert win._sb_project_path is None

        # 2) User accepts symlink warning -> archive loads and scans safely skipping symlinks
        monkeypatch.setattr(
            QDialog,
            "exec",
            lambda dlg_self: QDialog.DialogCode.Accepted,
        )
        assert win._validate_and_load_sb_archive(str(zip_path)) is True
        assert win._sb_project_path == str(zip_path)

        win._sb_btn_start.click()
        done = _process_events_until(
            lambda: (not win._is_scanning_sb()) and win._sb_scan_results is not None,
            timeout_s=20.0,
        )
        assert done
        assert win._sb_scan_results.get("success") is True
    finally:
        win.close()

