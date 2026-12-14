"""Intel Cache: everything looked up so far, the whitelist, housekeeping."""

from __future__ import annotations

from PySide6.QtWidgets import QComboBox, QHBoxLayout, QLineEdit, QMessageBox

from ...core.models import Verdict
from .. import theme
from ..context import AppContext
from ..reputation import IndicatorDetail, ReputationTable
from ..widgets import Page, button, label


class ArchivePage(Page):
    def __init__(self, ctx: AppContext):
        super().__init__(
            "Intel Cache",
            "Every reputation result is cached locally to save API quota. Whitelisted indicators "
            "are never looked up again. Right-click rows for more actions.",
        )
        self.ctx = ctx

        toolbar = QHBoxLayout()
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search value or owner…")
        self.search.addAction(theme.icon("search"), QLineEdit.ActionPosition.LeadingPosition)
        self.search.setMaximumWidth(300)
        self.verdict = QComboBox()
        self.verdict.addItem("All verdicts", None)
        for verdict in (
            Verdict.MALICIOUS,
            Verdict.SUSPICIOUS,
            Verdict.CLEAN,
            Verdict.UNKNOWN,
            Verdict.WHITELISTED,
            Verdict.ERROR,
            Verdict.PENDING,
        ):
            self.verdict.addItem(verdict.value.capitalize(), verdict)
        self.count = label("", "Faint")
        purge = button("Delete selected", "trash", kind="Danger")
        purge.clicked.connect(self.delete_selected)
        toolbar.addWidget(self.search)
        toolbar.addWidget(self.verdict)
        toolbar.addStretch()
        toolbar.addWidget(self.count)
        toolbar.addWidget(purge)
        self.root.addLayout(toolbar)

        body = QHBoxLayout()
        body.setSpacing(16)
        self.table = ReputationTable(ctx, allow_delete=True)
        self.detail = IndicatorDetail(self.table, show_context=False)
        self.table.current_changed.connect(self.detail.show_reputation)
        body.addWidget(self.table, 1)
        body.addWidget(self.detail)
        self.root.addLayout(body, 1)

        self.search.textChanged.connect(self.refresh)
        self.verdict.currentIndexChanged.connect(self.refresh)
        ctx.cache_changed.connect(self.refresh)
        self.refresh()

    def refresh(self) -> None:
        rows = self.ctx.cache.search(self.search.text().strip(), self.verdict.currentData())
        self.table.source.set_rows(rows)
        self.count.setText(f"{len(rows):,} indicator(s)")
        self.detail.show_reputation(None)

    def delete_selected(self) -> None:
        reps = self.table.selected()
        if not reps:
            return
        answer = QMessageBox.question(self, "Delete from cache", f"Delete {len(reps)} cached result(s)?")
        if answer == QMessageBox.StandardButton.Yes:
            self.ctx.cache.delete(r.value for r in reps)
            self.ctx.cache_changed.emit()
