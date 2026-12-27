"""Deterministic lifecycle, subprocess and date-range regression checks."""
from datetime import datetime, timezone
import sys
import threading
import time

import pytest
from PySide6.QtCore import QDateTime, QEvent, QSettings, QSignalBlocker
from PySide6.QtWidgets import QApplication
from shiboken6 import isValid

from app.core import clamav_integration as clam
from app.gui import audit_view, protection_center_view
from app.gui.main_window import MainWindow


def pump_until(predicate):
    deadline = time.monotonic() + 5
    while not predicate() and time.monotonic() < deadline:
        QApplication.processEvents()
        time.sleep(.005)
    assert predicate()


@pytest.mark.parametrize("offset", ["+05:30", "-07:00"])
def test_audit_preserves_instant(offset):
    instant = datetime.fromisoformat("2026-02-02T09:30:00" + offset)
    qdt = QDateTime.fromString(instant.isoformat(), "yyyy-MM-ddTHH:mm:ssttt")
    assert qdt.isValid()
    assert audit_view._qdatetime_to_utc_aware(qdt) == instant.astimezone(timezone.utc)


def test_live_refresh_and_explicit_end_minute(monkeypatch):
    view = audit_view.AuditView()
    now = QDateTime.currentDateTime()
    end = now.addSecs(-3600)
    end.setTime(end.time().fromString("10:30:00", "HH:mm:ss"))
    end = end.addDays(-1)
    with QSignalBlocker(view._date_to):
        view._date_to.setDateTime(end)
    events = [{"event": "scan_completed", "ts": audit_view._qdatetime_to_utc_aware(
        end.addMSecs(ms)).isoformat()} for ms in (59999, 60000)]
    monkeypatch.setattr(audit_view, "get_recent_events", lambda limit: events)
    view.refresh()
    assert view._table.rowCount() == 2
    view._date_to.setDateTime(end)
    view.refresh()
    assert view._table.rowCount() == 1
    assert view._date_to.dateTime() == end


def test_cancel_reaps_child(monkeypatch):
    children = []
    spawn = clam.subprocess.Popen

    def observe(*args, **kwargs):
        children.append(spawn(*args, **kwargs))
        return children[-1]

    monkeypatch.setattr(clam.subprocess, "Popen", observe)
    start = time.monotonic()
    result = clam._run_scan([sys.executable, "-c", "import time; time.sleep(20)"],
                            10, lambda: time.monotonic() - start >= .25)
    assert result is None and children[0].poll() is not None
    assert time.monotonic() - start < 5


def test_real_canary_database(tmp_path, gui_clamav_database):
    if not clam.find_clamav_binary():
        pytest.skip("Optional local ClamAV executable unavailable")
    sample = tmp_path / "benign.bin"
    sample.write_bytes(gui_clamav_database)
    result = clam.scan_file_with_clamav(sample, cancel_check=lambda: False)
    assert result["executed"] and result["infected"]
    assert "APK.Hunter.Test.Canary" in result["signature"]


def test_close_defers_disposal_until_worker_exits(tmp_path, monkeypatch):
    started = threading.Event()
    release = threading.Event()
    cancelled = threading.Event()

    def blocked(_target, *, cancel_check, **kwargs):
        started.set()
        release.wait(5)
        if cancel_check():
            cancelled.set()
        raise RuntimeError("Controlled worker failure during shutdown")

    monkeypatch.setattr(protection_center_view, "run_protection_scan", blocked)
    window = MainWindow(settings=QSettings(str(tmp_path / "close.ini"), QSettings.IniFormat))
    view = window._protection_center_view
    window.show()
    try:
        assert view.start_scan(target_path=tmp_path, scan_mode="Folder Scan")
        assert started.wait(3)
        worker = view._worker
        assert not window.close()
        assert window.isVisible() and view._thread.isRunning()
    finally:
        release.set()
    pump_until(lambda: view._thread is None and not window.isVisible())
    assert cancelled.is_set() and not isValid(worker)
    window.deleteLater()
    QApplication.sendPostedEvents(None, QEvent.DeferredDelete)
    assert not isValid(window)


def test_direct_disposal_cancels_busy_worker(tmp_path, monkeypatch):
    started = threading.Event()
    cancelled = threading.Event()

    def busy(_target, *, cancel_check, **kwargs):
        started.set()
        deadline = time.monotonic() + 4
        while time.monotonic() < deadline:
            if cancel_check():
                cancelled.set()
                break
            time.sleep(.01)
        raise RuntimeError("Controlled worker exit")

    monkeypatch.setattr(protection_center_view, "run_protection_scan", busy)
    view = protection_center_view.ProtectionCenterView()
    assert view.start_scan(target_path=tmp_path, scan_mode="Folder Scan")
    assert started.wait(3)
    view.deleteLater()
    QApplication.sendPostedEvents(None, QEvent.DeferredDelete)
    assert cancelled.is_set() and not isValid(view)

