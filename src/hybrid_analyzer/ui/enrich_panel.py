"""Indicator table + toolbar + detail panel, with background enrichment.

Shared by the IOC Hunter and the Traffic Analysis pages.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from pathlib import Path

from PySide6.QtCore import Signal
from PySide6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QHBoxLayout,
    QLineEdit,
    QMessageBox,
    QProgressBar,
    QVBoxLayout,
    QWidget,
)

from ..core.enrichment import EnrichmentSummary
from ..core.models import Indicator, Reputation, Verdict
from ..core.report import export_indicators
from . import theme, workers
from .context import AppContext
from .reputation import IndicatorDetail, ReputationTable
from .widgets import button, label


class EnrichPanel(QWidget):
    enrichment_finished = Signal(object)  # EnrichmentSummary

    def __init__(self, ctx: AppContext, context_provider: Callable[[str], Sequence[str]] | None = None):
        super().__init__()
        self.ctx = ctx
        self.context_provider = context_provider or (lambda value: ())
        self.job: workers.Job | None = None
        self._generation = 0  # bumped when the indicator list is replaced

        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(16)

        left = QVBoxLayout()
        left.setSpacing(10)
        toolbar = QHBoxLayout()
        toolbar.setSpacing(8)
        self.search = QLineEdit()
        self.search.setPlaceholderText("Filter indicators…")
        self.search.addAction(theme.icon("search"), QLineEdit.ActionPosition.LeadingPosition)
        self.search.setMaximumWidth(260)
        self.verdict_filter = QComboBox()
        self.verdict_filter.addItem("All verdicts", None)
        for verdict in (
            Verdict.MALICIOUS,
            Verdict.SUSPICIOUS,
            Verdict.CLEAN,
            Verdict.UNKNOWN,
            Verdict.PENDING,
            Verdict.WHITELISTED,
            Verdict.ERROR,
        ):
            self.verdict_filter.addItem(verdict.value.capitalize(), verdict)
        toolbar.addWidget(self.search)
        toolbar.addWidget(self.verdict_filter)
        toolbar.addStretch()
        self.progress_label = label("", "Faint")
        self.progress = QProgressBar()
        self.progress.setFixedWidth(140)
        self.progress.setTextVisible(False)
        self.progress.hide()
        toolbar.addWidget(self.progress_label)
        toolbar.addWidget(self.progress)
        self.cancel_button = button("Stop", "stop", kind="Danger")
        self.cancel_button.hide()
        self.export_button = button("Export", "download", tooltip="Export the visible rows to CSV or JSON")
        self.recheck_button = button("Re-check", tooltip="Ignore the cache and query the services again")
        self.enrich_button = button("Check reputation", "bolt", kind="Primary")
        for widget in (self.cancel_button, self.export_button, self.recheck_button, self.enrich_button):
            toolbar.addWidget(widget)
        left.addLayout(toolbar)

        self.table = ReputationTable(ctx)
        left.addWidget(self.table, 1)
        self.summary = label("", "Faint")
        left.addWidget(self.summary)
        layout.addLayout(left, 1)

        self.detail = IndicatorDetail(self.table)
        layout.addWidget(self.detail)

        self.search.textChanged.connect(self._apply_filter)
        self.verdict_filter.currentIndexChanged.connect(self._apply_filter)
        self.table.current_changed.connect(self._show_detail)
        self.enrich_button.clicked.connect(lambda: self.enrich(force=False))
        self.recheck_button.clicked.connect(lambda: self.enrich(force=True))
        self.cancel_button.clicked.connect(self.cancel)
        self.export_button.clicked.connect(self.export)
        self.table.source.modelReset.connect(self._update_summary)
        self.table.source.dataChanged.connect(self._update_summary)
        self.table.source.rowsInserted.connect(self._update_summary)
        self._update_buttons()

    # ----------------------------------------------------------------- data
    def set_indicators(self, indicators: Sequence[Indicator]) -> None:
        # A running check belongs to the previous list: stop it and drop its late results.
        self.cancel()
        self._generation += 1
        known = self.ctx.cache.get_many(i.value for i in indicators)
        self.table.source.set_rows(known.get(i.value) or Reputation(i.value, i.kind) for i in indicators)
        self._update_buttons()
        if indicators:
            self.table.selectRow(0)

    def reputations(self) -> list[Reputation]:
        return list(self.table.source.rows)

    def _apply_filter(self) -> None:
        self.table.proxy.set_filter(self.search.text(), self.verdict_filter.currentData())

    def _show_detail(self, rep: Reputation | None) -> None:
        self.detail.show_reputation(rep, self.context_provider(rep.value) if rep else ())

    def _update_summary(self, *_) -> None:
        rows = self.table.source.rows
        counts = {v: 0 for v in Verdict}
        for rep in rows:
            counts[Verdict.WHITELISTED if rep.whitelisted else rep.verdict] += 1
        parts = [f"{len(rows):,} indicators"]
        parts += [
            f"{counts[v]} {v.value}" for v in (Verdict.MALICIOUS, Verdict.SUSPICIOUS, Verdict.PENDING) if counts[v]
        ]
        self.summary.setText("  ·  ".join(parts))

    def _update_buttons(self) -> None:
        running = self.job is not None
        has_rows = bool(self.table.source.rows)
        self.enrich_button.setEnabled(has_rows and not running)
        self.recheck_button.setEnabled(has_rows and not running)
        self.export_button.setEnabled(has_rows)
        self.cancel_button.setVisible(running)
        self.progress.setVisible(running)
        if not running:
            self.progress_label.setText("")

    # ------------------------------------------------------------ enrichment
    def enrich(self, force: bool = False) -> None:
        if not self.ctx.has_reputation_service():
            answer = QMessageBox.question(
                self,
                "No reputation service",
                "Add a VirusTotal or AbuseIPDB API key (both have free tiers) to check reputations.\n\n"
                "Open Settings now?",
            )
            if answer == QMessageBox.StandardButton.Yes:
                self.ctx.navigate.emit("settings")
            return
        selected = self.table.selected() if force else []
        targets = [Indicator(r.value, r.kind) for r in (selected if len(selected) > 1 else self.table.visible())]
        if not targets:
            return
        enricher = self.ctx.make_enricher()
        self.progress.setRange(0, len(targets))
        self.progress.setValue(0)

        def work(job: workers.JobContext) -> EnrichmentSummary:
            return enricher.enrich(targets, job.cancel, job.item, job.progress, force=force)

        generation = self._generation

        def on_item(rep) -> None:
            if generation == self._generation:
                self.table.source.upsert(rep)

        self.job = workers.start(
            work,
            on_item=on_item,
            on_progress=self._on_progress,
            on_result=self._on_done,
            on_error=lambda msg: QMessageBox.critical(self, "Reputation check failed", msg),
            on_finished=self._on_finished,
        )
        self._update_buttons()

    def _on_progress(self, done: int, total: int, value: str) -> None:
        self.progress.setValue(done)
        self.progress_label.setText(f"{done}/{total}  {value[:40]}" if value else f"{done}/{total}")

    def _on_done(self, summary: EnrichmentSummary) -> None:
        text = (
            f"Checked {summary.looked_up}, from cache {summary.from_cache}, "
            f"skipped {summary.skipped}, errors {summary.errors}."
        )
        if summary.stopped_reason and summary.stopped_reason != "Cancelled":
            QMessageBox.warning(self, "Reputation check stopped", summary.stopped_reason)
        self.ctx.status.emit(("Stopped. " if summary.stopped_reason else "") + text)
        self.enrichment_finished.emit(summary)
        self.ctx.cache_changed.emit()
        self._show_detail(self.table.current())

    def _on_finished(self) -> None:
        self.job = None
        self._update_buttons()

    def cancel(self) -> None:
        if self.job is not None:
            self.job.cancel()
            self.progress_label.setText("Stopping…")

    # ---------------------------------------------------------------- export
    def export(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "Export indicators", "indicators.csv", "CSV (*.csv);;JSON (*.json)")
        if path:
            export_indicators(self.table.visible(), Path(path))
            self.ctx.status.emit(f"Exported {len(self.table.visible())} indicators to {Path(path).name}")
