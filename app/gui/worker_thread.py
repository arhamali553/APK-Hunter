"""Lifetime management for single-job Qt workers owned by a view."""
from PySide6.QtCore import QThread, Qt, Slot


class WorkerThread(QThread):
    def __init__(self, owner, worker):
        super().__init__(owner)
        self._cancel = worker.request_cancel  # Sets a threading.Event, even while run() is busy.
        worker.moveToThread(self)
        self.started.connect(worker.run)
        # Queue quit behind the result delivery on the GUI thread. On close we
        # call quit directly, so joining never needs a nested GUI event loop.
        worker.finished.connect(self.quit, Qt.QueuedConnection)
        worker.failed.connect(self.quit, Qt.QueuedConnection)
        self.finished.connect(worker.deleteLater)
        owner.destroyed.connect(self._join_before_disposal, Qt.DirectConnection)

    def shutdown(self, timeout_ms):
        self._cancel()
        self.quit()
        return self.wait(timeout_ms)

    @Slot()
    def _join_before_disposal(self):
        # deleteLater() and parent destruction can bypass closeEvent entirely.
        if self.isRunning():
            self._cancel()
            self.quit()
            self.wait()

