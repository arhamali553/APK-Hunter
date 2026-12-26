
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
from app.gui.main_window import MainWindow


def main():

    app = QApplication(sys.argv)
    app.setApplicationName("APK Hunter")
    app.setQuitOnLastWindowClosed(True)

    window = MainWindow()
    window.show()

    sys.exit(app.exec())


if __name__ == "__main__":
    main()
