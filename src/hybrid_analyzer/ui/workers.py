"""Background jobs.

Worker functions never touch widgets: they report through Qt signals, which
Qt delivers on the GUI thread. This replaces the original code that updated
Tkinter widgets directly from threads.
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable
from typing import Any

from PySide6.QtCore import QObject, QRunnable, Qt, QThreadPool, Signal

log = logging.getLogger(__name__)


class JobSignals(QObject):
    progress = Signal(int, int, str)  # done, total, label
    item = Signal(object)  # streamed partial result
    result = Signal(object)  # final result
    error = Signal(str)
    finished = Signal()


class JobContext:
    """Handed to the job function: cancellation flag + thread-safe reporting."""

    def __init__(self, signals: JobSignals, cancel: threading.Event):
        self._signals = signals
        self.cancel = cancel

    def progress(self, done: int, total: int, label: str = "") -> None:
        self._signals.progress.emit(done, total, label)

    def item(self, value: Any) -> None:
        self._signals.item.emit(value)


class Job(QRunnable):
    def __init__(self, fn: Callable[[JobContext], Any]):
        super().__init__()
        self.fn = fn
        self.signals = JobSignals()
        self.cancel_event = threading.Event()
        self.setAutoDelete(True)

    def cancel(self) -> None:
        self.cancel_event.set()

    def run(self) -> None:
        try:
            value = self.fn(JobContext(self.signals, self.cancel_event))
        except Exception as exc:
            log.exception("Background job failed")
            self.signals.error.emit(str(exc) or exc.__class__.__name__)
        else:
            self.signals.result.emit(value)
        finally:
            self.signals.finished.emit()


_active: set[Job] = set()


def cancel_all(timeout_ms: int = 3000) -> None:
    """Ask every running job to stop and give them a moment to finish (used on exit)."""
    for job in list(_active):
        job.cancel()
    QThreadPool.globalInstance().waitForDone(timeout_ms)


def start(
    fn: Callable[[JobContext], Any],
    *,
    on_result: Callable[[Any], None] | None = None,
    on_error: Callable[[str], None] | None = None,
    on_progress: Callable[[int, int, str], None] | None = None,
    on_item: Callable[[Any], None] | None = None,
    on_finished: Callable[[], None] | None = None,
) -> Job:
    job = Job(fn)
    for signal, slot in (
        (job.signals.result, on_result),
        (job.signals.error, on_error),
        (job.signals.progress, on_progress),
        (job.signals.item, on_item),
        (job.signals.finished, on_finished),
    ):
        if slot is not None:
            # Queued: the slot always runs on the GUI thread, never on the worker.
            signal.connect(slot, Qt.ConnectionType.QueuedConnection)
    _active.add(job)
    job.signals.finished.connect(lambda: _active.discard(job), Qt.ConnectionType.QueuedConnection)
    QThreadPool.globalInstance().start(job)
    return job
