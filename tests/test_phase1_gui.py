"""PySide6 Phase 1 GUI tests (Drag & Drop, Shortcuts, Toasts, QSettings)."""

from __future__ import annotations

import gc
import os
import pathlib
import sys
import tempfile
import zipfile
from unittest.mock import MagicMock, patch

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

_ROOT = pathlib.Path(__file__).parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from PySide6.QtCore import QByteArray, QMimeData, QPointF, QSettings, Qt, QUrl
from PySide6.QtGui import QDragEnterEvent, QDragLeaveEvent, QDropEvent
from PySide6.QtWidgets import QApplication, QLineEdit, QMessageBox

from app.core.file_utils import ZIP_MAGIC
from app.gui.components import ToastManager, ToastNotification
from app.gui.main_window import MainWindow


def _app() -> QApplication:
    return QApplication.instance() or QApplication(sys.argv)


@pytest.fixture(autouse=True)
def _flush_qt_events():
    yield
    app = QApplication.instance()
    if app is not None:
        app.sendPostedEvents()
        app.processEvents()
    gc.collect()
    if app is not None:
        app.sendPostedEvents()
        app.processEvents()


def _temp_settings(tmp_path: pathlib.Path) -> QSettings:
    ini_path = str(tmp_path / "test_settings.ini")
    return QSettings(ini_path, QSettings.Format.IniFormat)


def _make_valid_project_zip(tmp_path: pathlib.Path, name: str = "sample_project.zip") -> pathlib.Path:
    zp = tmp_path / name
    with zipfile.ZipFile(zp, "w") as zf:
        zf.writestr("app.py", "DEBUG = True\n")
    return zp


def _make_fake_apk(tmp_path: pathlib.Path, name: str = "sample.apk") -> pathlib.Path:
    apk = tmp_path / name
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("AndroidManifest.xml", "<manifest/>")
    raw = apk.read_bytes()
    assert raw[:4] == ZIP_MAGIC
    return apk


# ---------------------------------------------------------------------------
# 1. Toast Notification & Manager Tests
# ---------------------------------------------------------------------------

def test_toast_levels_and_action_callback(tmp_path):
    app = _app()
    win = MainWindow(settings=_temp_settings(tmp_path))
    win.resize(1200, 800)

    clicked = []
    for lvl in ("success", "warning", "error", "info"):
        t = win._toast.show_toast(f"msg-{lvl}", level=lvl, duration=5000)
        assert isinstance(t, ToastNotification)
        assert t.message == f"msg-{lvl}"
        assert t.property("level") == lvl

    assert win._toast.active_count() == 4

    t_act = win._toast.show_toast(
        "Exported!",
        level="success",
        action_text="Open Folder",
        action_callback=lambda: clicked.append("opened"),
        duration=5000,
    )
    assert t_act._label.text() == "Exported!"
    # Trigger action button safely
    t_act._trigger_action(lambda: clicked.append("opened"))
    app.processEvents()
    assert clicked == ["opened"]

    win._toast.dismiss_all()
    app.processEvents()
    assert win._toast.active_count() == 0
    win.close()


def test_toast_auto_dismisses(tmp_path):
    app = _app()
    win = MainWindow(settings=_temp_settings(tmp_path))
    win.show()

    win._toast.show_toast("Auto close test", level="info", duration=100)
    assert win._toast.active_count() == 1

    # Pump events past auto-dismiss (100ms timer + 250ms fade animation)
    import time
    deadline = time.monotonic() + 1.5
    while win._toast.active_count() > 0 and time.monotonic() < deadline:
        app.processEvents()
        time.sleep(0.02)

    assert win._toast.active_count() == 0
    win.close()


# ---------------------------------------------------------------------------
# 2. Drag & Drop Tests
# ---------------------------------------------------------------------------

def _mime_for_paths(*paths: pathlib.Path) -> QMimeData:
    mime = QMimeData()
    mime.setUrls([QUrl.fromLocalFile(str(p)) for p in paths])
    return mime


def test_drag_enter_accepts_apk_and_zip_rejects_other(tmp_path):
    _app()
    win = MainWindow(settings=_temp_settings(tmp_path))
    assert win.acceptDrops()

    zp = _make_valid_project_zip(tmp_path)
    apk = _make_fake_apk(tmp_path)
    txt = tmp_path / "notes.txt"
    txt.write_text("hello", encoding="utf-8")

    pos = QPointF(100, 100)

    mime_zip = _mime_for_paths(zp)
    ev_zip = QDragEnterEvent(
        pos, Qt.DropAction.CopyAction, mime_zip,
        Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier,
    )
    win.dragEnterEvent(ev_zip)
    assert ev_zip.isAccepted()
    assert win._ws_panel.property("dragActive") == "true"

    win.dragLeaveEvent(QDragLeaveEvent())
    assert win._ws_panel.property("dragActive") == "false"

    mime_apk = _mime_for_paths(apk)
    ev_apk = QDragEnterEvent(
        pos, Qt.DropAction.CopyAction, mime_apk,
        Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier,
    )
    win.dragEnterEvent(ev_apk)
    assert ev_apk.isAccepted()

    mime_txt = _mime_for_paths(txt)
    ev_txt = QDragEnterEvent(
        pos, Qt.DropAction.CopyAction, mime_txt,
        Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier,
    )
    win.dragEnterEvent(ev_txt)
    assert not ev_txt.isAccepted()
    win.close()


def test_drop_valid_zip_and_apk_no_autoscan(tmp_path):
    _app()
    win = MainWindow(settings=_temp_settings(tmp_path))
    zp = _make_valid_project_zip(tmp_path)
    apk = _make_fake_apk(tmp_path)

    scan_started = []
    win._start_scan_worker = lambda: scan_started.append(True)
    hash_started = []
    win._start_hash_worker = lambda p: hash_started.append(p)

    # Drop ZIP
    mime_zip = _mime_for_paths(zp)
    ev_zip = QDropEvent(
        QPointF(100, 100), Qt.DropAction.CopyAction, mime_zip,
        Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier,
    )
    win.dropEvent(ev_zip)
    assert ev_zip.isAccepted()
    assert os.path.normcase(win._project_path) == os.path.normcase(str(zp))
    assert win._apk_path is None
    assert win._lbl_name.text() == zp.name
    assert "Project Archive" in win._lbl_input_type.text()
    assert os.path.normcase(win._last_dir) == os.path.normcase(str(tmp_path))
    assert scan_started == []
    assert win._toast.active_count() >= 1

    # Drop APK
    mime_apk = _mime_for_paths(apk)
    ev_apk = QDropEvent(
        QPointF(100, 100), Qt.DropAction.CopyAction, mime_apk,
        Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier,
    )
    win.dropEvent(ev_apk)
    assert ev_apk.isAccepted()
    assert os.path.normcase(win._apk_path) == os.path.normcase(str(apk))
    assert win._project_path is None
    assert win._lbl_name.text() == apk.name
    assert "APK" in win._lbl_input_type.text()
    assert [os.path.normcase(p) for p in hash_started] == [os.path.normcase(str(apk))]
    assert scan_started == []
    win.close()


def test_drop_invalid_or_corrupt_file_rejected_with_toast(tmp_path):
    _app()
    win = MainWindow(settings=_temp_settings(tmp_path))

    bad_apk = tmp_path / "corrupt.apk"
    bad_apk.write_bytes(b"NOT_A_ZIP")

    txt = tmp_path / "bad.txt"
    txt.write_text("plain text", encoding="utf-8")

    for bad_file in (bad_apk, txt):
        mime_bad = _mime_for_paths(bad_file)
        ev = QDropEvent(
            QPointF(100, 100), Qt.DropAction.CopyAction, mime_bad,
            Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier,
        )
        win.dropEvent(ev)
        assert not ev.isAccepted()
        assert win._apk_path is None
        assert win._project_path is None
        assert any(t.level == "error" for t in win._toast.toasts)

    win.close()


# ---------------------------------------------------------------------------
# 3. Keyboard Shortcuts Tests
# ---------------------------------------------------------------------------

def test_shortcuts_registered_tooltips_and_state_gating(tmp_path):
    _app()
    win = MainWindow(settings=_temp_settings(tmp_path))

    expected = {
        win._sc_browse: "Ctrl+O",
        win._sc_reset: "Ctrl+R",
        win._sc_quick_scan: "F5",
        win._sc_deep_scan: "Ctrl+Shift+F5",
        win._sc_focus_search: "Ctrl+F",
        win._sc_command_palette: "Ctrl+K",
        win._sc_dismiss: "Esc",
    }
    for sc, seq in expected.items():
        assert sc.key().toString() == seq

    assert "Ctrl+O" in win._btn_browse.toolTip()
    assert "Ctrl+R" in win._btn_reset.toolTip()
    assert "F5" in win._btn_start.toolTip()
    assert "Ctrl+Shift+F5" in win._btn_start.toolTip()

    # No input loaded: scan & reset shortcuts disabled
    assert win._sc_browse.isEnabled()
    assert not win._sc_reset.isEnabled()
    assert not win._sc_quick_scan.isEnabled()
    assert not win._sc_deep_scan.isEnabled()

    # Load project ZIP -> scan & reset shortcuts enabled
    zp = _make_valid_project_zip(tmp_path)
    assert win._validate_and_load_file(str(zp))
    assert win._sc_reset.isEnabled()
    assert win._sc_quick_scan.isEnabled()
    assert win._sc_deep_scan.isEnabled()

    # Running Deep Scan shortcut switches mode & starts scan
    started_modes = []
    win._start_scan_worker = lambda: started_modes.append(win._scan_mode)
    win._shortcut_deep_scan()
    assert started_modes == ["Deep Scan"]
    assert win._scan_mode == "Deep Scan"

    # Simulate scanning active -> browse/reset/scan shortcuts disabled
    win._scan_thread = MagicMock()
    win._scan_thread.isRunning.return_value = True
    win._update_ui_state()
    assert not win._sc_browse.isEnabled()
    assert not win._sc_reset.isEnabled()
    assert not win._sc_quick_scan.isEnabled()
    assert not win._sc_deep_scan.isEnabled()
    win._scan_thread = None

    # Esc dismisses toasts
    win._toast.show_toast("Toast to dismiss", "info")
    assert win._toast.active_count() >= 1
    win._shortcut_dismiss()
    assert win._toast.active_count() == 0

    # Text input conflict guard
    win.show()
    edit = QLineEdit(win)
    edit.show()
    edit.setFocus()
    QApplication.processEvents()
    assert win._is_text_input_focused()
    win.close()


# ---------------------------------------------------------------------------
# 4. QSettings Persistence Tests
# ---------------------------------------------------------------------------

def test_qsettings_persist_and_restore_and_handle_invalid_geometry(tmp_path):
    _app()
    s = _temp_settings(tmp_path)
    project_dir = tmp_path / "my_projects"
    project_dir.mkdir()

    w1 = MainWindow(settings=s)
    w1.resize(1260, 790)
    w1.move(50, 60)
    w1._sidebar.set_collapsed(True)
    w1._last_dir = str(project_dir)
    w1._mode_group.buttons()[1].setChecked(True)
    w1._on_mode_changed(1)  # Standard Scan
    w1._save_settings()
    w1.close()

    # Reload into fresh MainWindow
    w2 = MainWindow(settings=s)
    assert w2._sidebar.is_collapsed() is True
    assert w2._last_dir == str(project_dir)
    assert w2._scan_mode == "Standard Scan"
    assert w2.width() >= w2.minimumWidth()
    assert w2.height() >= w2.minimumHeight()
    # Ensure no sensitive scan keys exist in QSettings
    keys = set(s.allKeys())
    assert "findings" not in keys
    assert "credentials" not in keys
    w2.close()

    # Corrupt geometry + missing last_dir must be handled safely without crash
    s2 = QSettings(str(tmp_path / "corrupt.ini"), QSettings.Format.IniFormat)
    s2.setValue("geometry", QByteArray(b"not-valid-qt-geometry"))
    s2.setValue("last_dir", str(tmp_path / "does_not_exist"))
    s2.setValue("scan_mode", "InvalidMode")
    w3 = MainWindow(settings=s2)
    assert w3.width() >= w3.minimumWidth()
    assert w3.height() >= w3.minimumHeight()
    assert w3._last_dir == ""
    assert w3._scan_mode == "Quick Scan"
    w3.close()


# ---------------------------------------------------------------------------
# 5. Non-blocking Toast Replacements for Popups Tests
# ---------------------------------------------------------------------------

def test_toasts_replace_success_popups_and_report_scan_states(tmp_path):
    _app()
    win = MainWindow(settings=_temp_settings(tmp_path))

    # Hash copy notification
    win._sha256 = "a" * 64
    win._copy_hash()
    assert QApplication.clipboard().text() == "a" * 64
    assert any("copied" in t.message.lower() for t in win._toast.toasts)
    win._toast.dismiss_all()

    # Export with no results uses warning toast (no modal QMessageBox)
    with patch.object(QMessageBox, "warning") as mock_warn:
        win._export_csv()
        win._export_pdf()
        mock_warn.assert_not_called()
    assert any(t.level == "warning" for t in win._toast.toasts)
    win._toast.dismiss_all()

    # Populate synthetic scan results
    win._on_scan_completed({
        "findings": [{
            "id": "SRC-12345678",
            "severity": "High",
            "title": "Test Finding",
            "affected_file": "app.py",
            "confidence": "High",
            "status": "Confirmed",
            "evidence": "DEBUG = True",
            "impact": "Info leak",
            "remediation": "Disable debug",
            "analyzer": "SourceAnalyzer",
        }],
        "summary": {
            "total_findings": 1,
            "severity_counts": {"High": 1},
            "scan_duration": 0.12,
        },
        "metadata": {"package_name": "demo.zip", "file_name": "demo.zip"},
        "project_path": "demo.zip",
        "cache_hit": False,
    })
    assert any(t.level == "success" and "completed" in t.message.lower() for t in win._toast.toasts)
    win._toast.dismiss_all()

    # Export CSV uses non-blocking success toast (no QMessageBox.information)
    csv_out = tmp_path / "out.csv"
    with (
        patch("app.gui.main_window.QFileDialog.getSaveFileName", return_value=(str(csv_out), "")),
        patch.object(QMessageBox, "information") as mock_info,
    ):
        win._export_csv()
        mock_info.assert_not_called()
    assert csv_out.is_file()
    assert any(t.level == "success" and "csv" in t.message.lower() for t in win._toast.toasts)
    win._toast.dismiss_all()

    # Export PDF uses non-blocking success toast (no QMessageBox.information)
    pdf_out = tmp_path / "out.pdf"
    with (
        patch("app.gui.main_window.QFileDialog.getSaveFileName", return_value=(str(pdf_out), "")),
        patch.object(QMessageBox, "information") as mock_info,
    ):
        win._export_pdf()
        mock_info.assert_not_called()
    assert pdf_out.is_file() and pdf_out.stat().st_size > 0
    assert any(t.level == "success" and "pdf" in t.message.lower() for t in win._toast.toasts)
    win._toast.dismiss_all()

    # Scan cancelled vs scan failed toast state
    win._on_scan_failed("Project scan cancelled.")
    assert any(t.level == "warning" and "cancel" in t.message.lower() for t in win._toast.toasts)
    win._toast.dismiss_all()

    win._on_scan_failed("Unexpected IO error")
    assert any(t.level == "error" and "failed" in t.message.lower() for t in win._toast.toasts)
    win.close()


# ---------------------------------------------------------------------------
# 6. Signal/Slot Wiring, End-to-End Scans & Non-Blocking Threading Tests
# ---------------------------------------------------------------------------

def _wait_until(app: QApplication, predicate, timeout_s: float = 15.0) -> int:
    """Pump Qt events until `predicate()` returns True; return ticks observed."""
    import time

    ticks = 0
    deadline = time.monotonic() + timeout_s
    while not predicate() and time.monotonic() < deadline:
        app.processEvents()
        ticks += 1
        time.sleep(0.01)
    return ticks


def test_signal_slot_connections_no_duplicates_and_multifile_drop(tmp_path):
    app = _app()
    win = MainWindow(settings=_temp_settings(tmp_path))

    # Multi-file drop must be rejected gracefully with a warning toast
    zp = _make_valid_project_zip(tmp_path, "one.zip")
    apk = _make_fake_apk(tmp_path, "two.apk")
    mime_multi = _mime_for_paths(zp, apk)
    ev_multi = QDropEvent(
        QPointF(100, 100), Qt.DropAction.CopyAction, mime_multi,
        Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier,
    )
    win.dropEvent(ev_multi)
    assert not ev_multi.isAccepted()
    assert any(t.level == "warning" for t in win._toast.toasts)
    win._toast.dismiss_all()

    # Check no duplicate signal firing on copy hash and sidebar navigation
    win._sha256 = "b" * 64
    win._btn_copy_hash.setEnabled(True)
    win._btn_copy_hash.click()
    assert sum(1 for t in win._toast.toasts if "copied" in t.message.lower()) == 1
    win._toast.dismiss_all()

    seen_titles = []
    orig_set_title = win._topbar.set_title
    def _track_title(title: str) -> None:
        seen_titles.append(title)
        orig_set_title(title)

    win._topbar.set_title = _track_title
    win._sidebar.page_selected.emit(6)  # Analysis History is at index 6
    app.processEvents()
    assert seen_titles == ["Analysis History"]
    win.close()


def test_project_zip_scan_source_and_backend_nonblocking_and_stable_ids(tmp_path):
    app = _app()
    proj_zip = tmp_path / "mixed_project.zip"
    with zipfile.ZipFile(proj_zip, "w") as zf:
        zf.writestr(".env", "DB_PASSWORD=supersecretpassword123\n")
        zf.writestr("api/db.py", "def q(u): cursor.execute(f'SELECT * FROM users WHERE id={u}')\n")
        zf.writestr("src/MainActivity.java", 'webView.getSettings().setJavaScriptEnabled(true);\n')

    ids_per_run = []
    for idx in range(2):
        run_dir = tmp_path / f"run_{idx}"
        run_dir.mkdir(exist_ok=True)
        win = MainWindow(settings=_temp_settings(run_dir))
        assert win._validate_and_load_file(str(proj_zip), from_drop=True)
        assert win._project_path is not None

        # Verify MainWindow event loop stays responsive while worker QThread scans
        win._on_start_scan()
        ticks = _wait_until(
            app,
            lambda w=win: w._scan_results is not None and w._scan_thread is None,
            timeout_s=20.0,
        )
        assert ticks >= 1, "GUI event loop did not run while background worker executed"
        assert win._scan_results is not None
        findings = win._scan_results.get("findings", [])
        assert len(findings) >= 2
        analyzers = {f.get("analyzer", "") for f in findings}
        assert any("Backend" in a for a in analyzers)
        assert win._findings_table.rowCount() == len(findings)

        ids = [f["id"] for f in findings]
        assert all(isinstance(i, str) and i.strip() for i in ids)
        assert len(ids) == len(set(ids))
        ids_per_run.append(ids)
        win.close()

    assert ids_per_run[0] == ids_per_run[1]


def test_apk_quick_scan_end_to_end_and_exports(tmp_path):
    apk_sample = _ROOT / "test_apks" / "castle-clashers.apk"
    if not apk_sample.is_file():
        return

    app = _app()
    win = MainWindow(settings=_temp_settings(tmp_path))

    # Oversized >2 GB APK is cleanly rejected by validate_upload/validate_apk with toast
    oversized_apk = tmp_path / "oversized.apk"
    with open(oversized_apk, "wb") as f:
        f.write(b"PK\x03\x04")
    with patch("os.path.getsize", return_value=(2 * 1024 * 1024 * 1024) + 1024):
        assert not win._validate_and_load_file(str(oversized_apk), from_drop=True)
    assert any(t.level == "error" and "2 gb" in t.message.lower() for t in win._toast.toasts)
    win._toast.dismiss_all()

    # >100 MB APK (castle-clashers.apk) is now accepted under the 2 GB limit
    assert win._validate_and_load_file(str(apk_sample), from_drop=True)
    _wait_until(
        app,
        lambda: win._sha256 is not None and win._hash_thread is None,
        timeout_s=30.0,
    )
    win._on_reset()

    # Build a valid <100 MB test APK using the real compiled AndroidManifest.xml
    mini_apk = tmp_path / "mini_valid.apk"
    with zipfile.ZipFile(apk_sample, "r") as zsrc:
        manifest_bytes = zsrc.read("AndroidManifest.xml")
    with zipfile.ZipFile(mini_apk, "w") as zdst:
        zdst.writestr("AndroidManifest.xml", manifest_bytes)

    # Load APK -> asynchronous HashWorker computes SHA-256 without blocking
    assert win._validate_and_load_file(str(mini_apk), from_drop=True)
    hash_ticks = _wait_until(
        app,
        lambda: win._sha256 is not None and win._apk_metadata is not None and win._hash_thread is None,
        timeout_s=30.0,
    )
    assert hash_ticks >= 1
    assert len(win._sha256) == 64
    assert win._apk_metadata.get("package_name") == "com.epicoro.castleclashers"

    # Quick Scan asynchronously in QThread (isolated cache dir in tmp_path)
    cache_dir = tmp_path / "scan_cache"
    cache_dir.mkdir(exist_ok=True)
    with patch("app.core.scan_cache._cache_dir", return_value=cache_dir):
        win._on_start_scan()
        scan_ticks = _wait_until(
            app,
            lambda: win._scan_results is not None and win._scan_thread is None,
            timeout_s=30.0,
        )
    assert scan_ticks >= 1
    assert win._scan_results is not None
    findings = win._scan_results.get("findings", [])
    assert len(findings) > 0
    assert win._findings_table.rowCount() == len(findings)
    assert all(f.get("id") for f in findings)

    # Export CSV and PDF from real APK scan results
    csv_out = tmp_path / "apk_report.csv"
    pdf_out = tmp_path / "apk_report.pdf"
    with patch("app.gui.main_window.QFileDialog.getSaveFileName", return_value=(str(csv_out), "")):
        win._export_csv()
    with patch("app.gui.main_window.QFileDialog.getSaveFileName", return_value=(str(pdf_out), "")):
        win._export_pdf()
    assert csv_out.is_file() and csv_out.stat().st_size > 0
    assert pdf_out.is_file() and pdf_out.stat().st_size > 0
    win.close()

