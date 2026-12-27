
import os
import sys

if sys.stdout is None:
    try:
        sys.stdout = open(os.devnull, "w", encoding="utf-8", errors="replace")
    except OSError:
        import io
        sys.stdout = io.StringIO()
if sys.stderr is None:
    try:
        sys.stderr = open(os.devnull, "w", encoding="utf-8", errors="replace")
    except OSError:
        import io
        sys.stderr = io.StringIO()

from PySide6.QtWidgets import QApplication


def _run(app, profile=None, *, check_cancel=False, check_intro=False):
    from PySide6.QtCore import QEventLoop, QSettings, QTimer

    from app.gui.main_window import MainWindow

    settings = QSettings(str(profile / "qa.ini"), QSettings.IniFormat) if profile else None
    window = MainWindow(settings=settings)
    stack = None
    if profile is None or check_intro:
        from app.gui.welcome_dialog import install_welcome
        stack = install_welcome(window)
        if check_intro:
            stack.welcome.ready.connect(lambda: QTimer.singleShot(0, stack.welcome.continue_button.click))
            intro_loop = QEventLoop()
            stack.completed.connect(intro_loop.quit)
            QTimer.singleShot(15000, intro_loop.quit)
    window.show()
    if check_intro:
        intro_loop.exec()
        visible_windows = [widget for widget in app.topLevelWidgets() if widget.isVisible()]
        passed = (
            stack.finished and stack.dashboard.isVisible() and not stack.welcome.isVisible()
            and window.isVisible() and visible_windows == [window]
            and stack.dashboard.geometry() == stack.rect()
            and window.windowTitle() == "APK Hunter | Android Security Analyzer"
        )
        window.close()
        app.processEvents()
        return 0 if passed else 5
    if not check_cancel:
        return app.exec()

    # Use the same controls and worker as an interactive custom scan. Only a
    # fixed, benign file in the temporary profile is eligible for this check.
    target = profile / "benign.bin"
    target.write_bytes(b"APK Hunter cancellation check" * 4096)
    view = window._protection_center_view
    view.set_section(3)
    controls = view._custom_refs
    controls["path_edit"].setText(str(target))
    controls["start_btn"].click()
    thread = view._thread
    if thread is None or not controls["cancel_btn"].isEnabled():
        window.close()
        return 2

    # The view registers its cleanup slot before this connection.
    thread.finished.connect(app.quit)
    QTimer.singleShot(0, controls["cancel_btn"].click)
    QTimer.singleShot(15000, app.quit)
    app.exec()
    result = view._last_result
    passed = (
        view._thread is None and view._worker is None
        and result is not None and result.cancelled and result.verdict == "Cancelled"
        and controls["start_btn"].isEnabled() and not controls["cancel_btn"].isEnabled()
    )
    window.close()
    return 0 if passed else 3


def main():
    from pathlib import Path
    from tempfile import TemporaryDirectory

    app = QApplication(sys.argv)
    app.setApplicationName("APK Hunter")
    app.setQuitOnLastWindowClosed(True)

    # QA invocations must isolate both application stores and Windows QSettings
    # before importing modules that resolve paths at import time.
    if getattr(sys, "frozen", False) and sys.argv[1:] in (["--self-test-launch"], ["--self-test-cancel"], ["--self-test-intro"]):
        with TemporaryDirectory(prefix="apk-hunter-qa-") as root:
            os.environ["APK_HUNTER_DATA_DIR"] = root
            return _run(
                app, Path(root),
                check_cancel=sys.argv[1] == "--self-test-cancel",
                check_intro=sys.argv[1] == "--self-test-intro",
            )
    return _run(app)


if __name__ == "__main__":
    sys.exit(main())
