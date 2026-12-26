"""
Headless import test for all Phase 2 modules.
Does not open any GUI window.
"""
import sys
import os
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# PySide6 requires a QApplication for some widgets — set offscreen platform so it
# works in headless environments (no display needed).
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")


# --- Core module import tests ---
def test_import_app_core_performance():
    __import__("app.core.performance", fromlist=["PerformanceTracker"])


def test_import_app_core_apk_loader():
    __import__("app.core.apk_loader", fromlist=["load_apk_lightweight"])


def test_import_app_core_scan_cache():
    __import__("app.core.scan_cache", fromlist=["ScanCache"])


def test_import_app_core_file_utils():
    __import__("app.core.file_utils", fromlist=["validate_apk"])


def test_import_app_core_tools():
    __import__("app.core.tools", fromlist=["check_tools"])


def test_import_app_core_theme():
    __import__("app.core.theme", fromlist=["build_stylesheet"])


# --- Engine module import tests ---
def test_import_app_engine_finding_manager():
    __import__("app.engine.finding_manager", fromlist=["FindingManager"])


def test_import_app_engine_quick_scan():
    __import__("app.engine.quick_scan", fromlist=["run_quick_scan"])


def test_import_app_engine_standard_scan():
    __import__("app.engine.standard_scan", fromlist=["run_standard_scan"])


def test_import_app_engine_deep_scan():
    __import__("app.engine.deep_scan", fromlist=["run_deep_scan"])


# --- Analyzer module import tests ---
def test_import_app_analyzers_manifest_analyzer():
    __import__("app.analyzers.manifest_analyzer", fromlist=["analyze_manifest"])


# --- GUI module import tests (needs QApplication) ---
def test_import_app_gui_components():
    from PySide6.QtWidgets import QApplication
    _app = QApplication.instance() or QApplication(sys.argv)
    __import__("app.gui.components", fromlist=["Badge", "BentoPanel", "Button"])


def test_import_app_gui_icons():
    from PySide6.QtWidgets import QApplication
    _app = QApplication.instance() or QApplication(sys.argv)
    __import__("app.gui.icons", fromlist=["make_icon"])


def test_import_app_gui_workers():
    from PySide6.QtWidgets import QApplication
    _app = QApplication.instance() or QApplication(sys.argv)
    __import__("app.gui.workers", fromlist=["HashWorker", "ScanWorker"])


def test_import_app_gui_main_window():
    from PySide6.QtWidgets import QApplication
    _app = QApplication.instance() or QApplication(sys.argv)
    __import__("app.gui.main_window", fromlist=["MainWindow"])


# --- Standalone script execution ---
if __name__ == "__main__":
    # Run as a standalone script with manual checking
    import subprocess
    result = subprocess.run([sys.executable, "-m", "pytest", __file__, "-v"], capture_output=True, text=True)
    print(result.stdout)
    if result.stderr:
        print(result.stderr, file=sys.stderr)
    sys.exit(result.returncode)