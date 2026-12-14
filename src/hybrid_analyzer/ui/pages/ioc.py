"""IOC Hunter: extract indicators from free text / log files and check them."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QCheckBox, QFileDialog, QHBoxLayout, QMessageBox, QPlainTextEdit, QSplitter

from ...core.indicators import ExtractionResult, extract
from ...core.models import IndicatorType
from .. import workers
from ..context import AppContext
from ..enrich_panel import EnrichPanel
from ..widgets import Card, Page, button, label

MAX_FILE_BYTES = 50 * 1024 * 1024
SAMPLE = """# Paste anything: firewall logs, EDR alerts, e-mail headers, a threat report...
2026-12-01T09:14:02Z DENY tcp 10.0.4.21:51432 -> 45.33.32.156:4444
2026-12-01T09:14:05Z dns query testphp.vulnweb.com from 10.0.4.21
Phishing link reported by user: hxxp://testphp[.]vulnweb[.]com/login.php
Attachment sha256: 275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f
Resolver 1.1.1.1 answered for github.com"""


def _plural(count: int, noun: str) -> str:
    suffix = "" if count == 1 else ("es" if noun.endswith("sh") else "s")
    return f"{count} {noun}{suffix}"


class IocHunterPage(Page):
    def __init__(self, ctx: AppContext):
        super().__init__(
            "IOC Hunter",
            "Pull IPs, domains, URLs and hashes out of logs, alerts or threat reports — "
            "defanged notation included — and check their reputation.",
        )
        self.ctx = ctx
        self.extraction = ExtractionResult()
        self.job: workers.Job | None = None

        splitter = QSplitter(Qt.Orientation.Vertical)
        splitter.setChildrenCollapsible(False)

        source = Card("Source")
        self.editor = QPlainTextEdit()
        self.editor.setObjectName("Code")
        self.editor.setPlaceholderText(SAMPLE)
        self.editor.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        source.body.addWidget(self.editor, 1)
        row = QHBoxLayout()
        load = button("Open log file…", "upload")
        load.clicked.connect(self.open_file)
        sample = button("Try a sample", kind="Ghost")
        sample.clicked.connect(lambda: self.editor.setPlainText(SAMPLE))
        self.include_private = QCheckBox("Include private / internal addresses")
        self.counts = label("", "Faint")
        self.extract_button = button("Extract indicators", "search", kind="Primary")
        self.extract_button.clicked.connect(self.run_extraction)
        row.addWidget(load)
        row.addWidget(sample)
        row.addSpacing(10)
        row.addWidget(self.include_private)
        row.addStretch()
        row.addWidget(self.counts)
        row.addWidget(self.extract_button)
        source.body.addLayout(row)
        splitter.addWidget(source)

        self.panel = EnrichPanel(ctx, context_provider=self._context_lines)
        splitter.addWidget(self.panel)
        splitter.setSizes([230, 520])
        self.root.addWidget(splitter, 1)

        ctx.send_to_ioc_hunter.connect(self.load_text)

    def _context_lines(self, value: str) -> list[str]:
        return [f"{n:>5} │ {text}" for n, text in self.extraction.context.get(value, [])]

    def load_text(self, text: str) -> None:
        self.editor.setPlainText(text)
        self.ctx.navigate.emit("ioc")
        self.run_extraction()

    def open_file(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, "Open log or report", "", "Text files (*.txt *.log *.csv *.json *.md *.eml);;All files (*)"
        )
        if not path:
            return
        size = Path(path).stat().st_size
        if size > MAX_FILE_BYTES:
            QMessageBox.warning(self, "File too large", "Files up to 50 MiB can be loaded in the editor.")
            return
        self.editor.setPlainText(Path(path).read_text(encoding="utf-8", errors="replace"))
        self.run_extraction()

    def run_extraction(self) -> None:
        text = self.editor.toPlainText()
        if not text.strip() or self.job is not None:
            return
        include_private = self.include_private.isChecked()
        self.extract_button.setEnabled(False)
        self.counts.setText("Extracting…")

        def done(result: ExtractionResult) -> None:
            self.extraction = result
            self.panel.set_indicators(result.indicators)
            parts = [
                _plural(result.count(kind), name)
                for kind, name in (
                    (IndicatorType.IP, "IP"),
                    (IndicatorType.DOMAIN, "domain"),
                    (IndicatorType.URL, "URL"),
                    (IndicatorType.HASH, "hash"),
                )
            ]
            if result.skipped_private:
                parts.append(f"{_plural(result.skipped_private, 'private IP')} hidden")
            self.counts.setText("  ·  ".join(parts))
            if result.indicators:
                self.ctx.cache.log_activity("IOC Hunter", "Indicators extracted", ", ".join(parts))
                self.ctx.cache_changed.emit()

        def finished() -> None:
            self.job = None
            self.extract_button.setEnabled(True)

        self.job = workers.start(
            lambda job: extract(text, include_private=include_private),
            on_result=done,
            on_error=lambda msg: QMessageBox.critical(self, "Extraction failed", msg),
            on_finished=finished,
        )
