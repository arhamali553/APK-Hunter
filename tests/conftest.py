"""Shared pytest fixtures for APK Hunter tests."""

import gc
import os
from pathlib import Path
import pytest


_SESSION_QAPP = None


@pytest.fixture(scope="session", autouse=True)
def _qt_app_session():
    """Keep a single QApplication alive for the session and flush widgets before exit."""
    global _SESSION_QAPP
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtCore import QEvent
    from PySide6.QtWidgets import QApplication

    app = QApplication.instance() or QApplication([])
    _SESSION_QAPP = app
    yield app

    for w in list(app.topLevelWidgets()):
        try:
            w.close()
            w.deleteLater()
        except RuntimeError:
            pass
    app.sendPostedEvents(None, QEvent.Type.DeferredDelete)
    app.processEvents()
    gc.collect()
    app.sendPostedEvents(None, QEvent.Type.DeferredDelete)
    app.processEvents()


@pytest.fixture(autouse=True)
def _qt_cleanup_after_test(_isolate_workspace_store):
    """Close and delete top-level widgets created during each test."""
    yield
    from PySide6.QtCore import QEvent
    from PySide6.QtWidgets import QApplication

    app = QApplication.instance()
    if app is not None:
        for w in list(app.topLevelWidgets()):
            try:
                w.close()
                w.deleteLater()
            except RuntimeError:
                pass
        app.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        app.processEvents()


@pytest.fixture(autouse=True)
def _isolate_workspace_store(monkeypatch, tmp_path: Path):
    """Isolate workspace, history, remediation, FP, DB, cache, and QSettings stores."""
    from PySide6.QtCore import QSettings
    import app.core.workspace as ws_mod
    import app.core.policy as pol_mod
    import app.core.audit as audit_mod
    import app.core.project_metadata as pm_mod
    import app.core.remediation as rem_mod
    import app.core.scan_history as sh_mod
    import app.core.false_positive_store as fp_mod
    import app.core.malware_signatures as msig_mod
    import app.core.malware_protection as mprot_mod
    import app.core.dependency_intelligence as dep_mod
    import app.core.findings_db as fdb_mod
    import app.core.resource_manager as rm_mod
    import app.core.scan_cache as sc_mod
    import app.core.incremental_cache as ic_mod

    ws_dir = tmp_path / "_default_workspaces"
    pol_dir = tmp_path / "_default_policies"
    aud_dir = tmp_path / "_default_audit"
    pm_dir = tmp_path / "_default_project_metadata"
    rem_dir = tmp_path / "_default_remediation"
    hist_dir = tmp_path / "_default_history"
    fp_dir = tmp_path / "_default_false_positives"
    msig_dir = tmp_path / "_default_malware_sigs"
    mprot_dir = tmp_path / "_default_malware_protection"
    adv_dir = tmp_path / "_default_advisories"
    fdb_dir = tmp_path / "_default_findings_db"
    rm_dir = tmp_path / "_default_resource_budget"
    cache_dir = tmp_path / "_default_cache"
    qs_dir = tmp_path / "_default_qsettings"
    for d in (
        ws_dir, pol_dir, aud_dir, pm_dir, rem_dir, hist_dir, fp_dir,
        msig_dir, mprot_dir, adv_dir, fdb_dir, rm_dir, cache_dir, qs_dir,
    ):
        d.mkdir(parents=True, exist_ok=True)

    monkeypatch.setattr(ws_mod, "_workspace_dir", lambda: ws_dir)
    monkeypatch.setattr(pol_mod, "_policy_dir", lambda: pol_dir)
    monkeypatch.setattr(audit_mod, "AUDIT_DIR", aud_dir)
    monkeypatch.setattr(audit_mod, "_LOCK_FILE", aud_dir / ".audit.lock")
    monkeypatch.setattr(audit_mod, "_CROSS_PROCESS_LOCK", audit_mod._CrossProcessLock(aud_dir / ".audit.lock"))
    monkeypatch.setattr(pm_mod, "_metadata_dir", lambda: pm_dir)
    monkeypatch.setattr(rem_mod, "_remediation_dir", lambda: rem_dir)
    monkeypatch.setattr(sh_mod, "_history_dir", lambda: hist_dir)
    monkeypatch.setattr(fp_mod, "_store_dir", lambda: fp_dir)
    fp_mod._invalidate_cache()
    monkeypatch.setattr(msig_mod, "_CUSTOM_SIGNATURES_DIR", msig_dir)
    monkeypatch.setattr(mprot_mod, "_CUSTOM_PROTECTION_DIR", mprot_dir)
    monkeypatch.setattr(dep_mod, "_CUSTOM_ADVISORY_DIR", adv_dir)
    monkeypatch.setattr(fdb_mod, "_CUSTOM_DB_DIR", fdb_dir)
    fdb_mod._INITIALIZED_PATHS.clear()
    monkeypatch.setattr(rm_mod, "_CUSTOM_BUDGET_DIR", rm_dir)
    if hasattr(sc_mod, "_cache_dir"):
        sc_dir = cache_dir / "scan_cache"
        sc_dir.mkdir(parents=True, exist_ok=True)
        monkeypatch.setattr(sc_mod, "_cache_dir", lambda d=sc_dir: d)
    if hasattr(ic_mod, "_inc_dir"):
        ic_dir = cache_dir / "incremental"
        ic_dir.mkdir(parents=True, exist_ok=True)
        monkeypatch.setattr(ic_mod, "_inc_dir", lambda d=ic_dir: d)

    prev_fmt = QSettings.defaultFormat()
    QSettings.setDefaultFormat(QSettings.Format.IniFormat)
    QSettings.setPath(QSettings.Format.IniFormat, QSettings.Scope.UserScope, str(qs_dir))
    yield
    QSettings.setDefaultFormat(prev_fmt)
    fp_mod._invalidate_cache()
    fdb_mod._INITIALIZED_PATHS.clear()


@pytest.fixture
def gui_clamav_database(tmp_path, monkeypatch):
    """Use a real, bounded ClamAV database for time-sensitive GUI tests.

    Cold loading a machine's full signature set can take tens of seconds.
    Only the database path is isolated. The engine, process and verdicts are real.
    """
    import hashlib
    from app.core import clamav_integration as clam

    database = tmp_path / "clamav"
    database.mkdir()
    sample = b"APK Hunter isolated GUI scanner canary"
    digest = hashlib.sha256(sample).hexdigest()
    (database / "qa.hsb").write_text(
        f"{digest}:{len(sample)}:APK.Hunter.Test.Canary\n", encoding="ascii"
    )
    monkeypatch.setattr(clam, "find_clamav_database", lambda: str(database))
    return sample
