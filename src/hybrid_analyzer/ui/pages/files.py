"""File Inspector: hashes, real type, entropy, embedded IOCs and hash reputation."""

from __future__ import annotations

import webbrowser

from PySide6.QtWidgets import QGridLayout, QHBoxLayout, QMessageBox, QProgressBar, QVBoxLayout, QWidget

from ...core.cache import utc_now
from ...core.enrichment import compute_verdict
from ...core.filescan import FileReport, analyze_file
from ...core.models import Indicator, IndicatorType, Reputation, Verdict
from ...core.report import human_bytes
from ...services.virustotal import VirusTotalClient, gui_link
from .. import theme, workers
from ..context import AppContext
from ..widgets import (
    Card,
    DropZone,
    EmptyState,
    FindingsList,
    Page,
    Pill,
    ScoreBar,
    button,
    clear_layout,
    copy_to_clipboard,
    label,
    verdict_pill,
)


class FilesPage(Page):
    def __init__(self, ctx: AppContext):
        super().__init__(
            "File Inspector",
            "Static triage of a suspicious file: hashes, real file type, entropy and embedded "
            "network indicators. The file is only read, never executed.",
        )
        self.ctx = ctx
        self.report: FileReport | None = None
        self.job: workers.Job | None = None

        self.drop = DropZone(
            "Drop a file to inspect",
            "Attachments, downloads, binaries… Only its hash is ever sent to VirusTotal.",
            "All files (*)",
            icon_name="file",
        )
        self.drop.file_selected.connect(self.inspect)
        self.root.addWidget(self.drop)
        self.progress = QProgressBar()
        self.progress.setTextVisible(False)
        self.progress.hide()
        self.root.addWidget(self.progress)

        self.content = QWidget()
        grid = QGridLayout(self.content)
        grid.setContentsMargins(0, 0, 0, 0)
        grid.setSpacing(16)

        identity = Card("Identity")
        self.name = label("", "MonoBig", wrap=True, selectable=True)
        identity.body.addWidget(self.name)
        self.meta = label("", "Muted", wrap=True)
        identity.body.addWidget(self.meta)
        self.hash_labels: dict[str, object] = {}
        for algo in ("SHA-256", "SHA-1", "MD5"):
            row = QHBoxLayout()
            caption = label(algo, "Faint")
            caption.setFixedWidth(60)
            value = label("", "Mono", selectable=True)
            copy = button("", "copy", kind="Ghost", tooltip=f"Copy {algo}")
            copy.clicked.connect(lambda _=False, v=value: copy_to_clipboard(v.text()))
            row.addWidget(caption)
            row.addWidget(value, 1)
            row.addWidget(copy)
            identity.body.addLayout(row)
            self.hash_labels[algo] = value
        entropy_row = QHBoxLayout()
        entropy_row.addWidget(label("Entropy", "Faint"))
        self.entropy_bar = ScoreBar()
        entropy_row.addWidget(self.entropy_bar, 1)
        self.entropy_value = label("", "Mono")
        entropy_row.addWidget(self.entropy_value)
        identity.body.addLayout(entropy_row)
        identity.body.addStretch()
        grid.addWidget(identity, 0, 0)

        reputation = Card("Hash reputation")
        self.vt_badges = QHBoxLayout()
        reputation.body.addLayout(self.vt_badges)
        self.vt_text = label("Not checked yet.", "Muted", wrap=True)
        reputation.body.addWidget(self.vt_text)
        actions = QHBoxLayout()
        self.vt_button = button("Check on VirusTotal", "bolt", kind="Primary")
        self.vt_button.clicked.connect(self.check_hash)
        self.vt_open = button("Open", "external")
        self.vt_open.clicked.connect(self._open_vt)
        actions.addWidget(self.vt_button)
        actions.addWidget(self.vt_open)
        actions.addStretch()
        reputation.body.addLayout(actions)
        reputation.body.addStretch()

        embedded = Card("Embedded indicators")
        self.embedded_text = label("", "Muted", wrap=True)
        embedded.body.addWidget(self.embedded_text)
        self.embedded_list = label("", "Mono", wrap=True, selectable=True)
        embedded.body.addWidget(self.embedded_list)
        send = button("Send to IOC Hunter", "ioc")
        send.clicked.connect(self._send_to_hunter)
        embedded.body.addWidget(send)
        embedded.body.addStretch()

        right = QVBoxLayout()
        right.setSpacing(16)
        right.addWidget(reputation)
        right.addWidget(embedded, 1)
        grid.addLayout(right, 0, 1)

        findings = Card("Findings")
        self.findings = FindingsList("Nothing stands out", "Type, extension and entropy look consistent.")
        findings.body.addWidget(self.findings)
        grid.addWidget(findings, 1, 0, 1, 2)
        grid.setColumnStretch(0, 3)
        grid.setColumnStretch(1, 2)
        grid.setRowStretch(1, 1)

        self.empty = EmptyState("file", "No file selected", "Hashing is done locally; nothing is uploaded.")
        self.root.addWidget(self.empty, 1)
        self.root.addWidget(self.content, 1)
        self.content.hide()
        ctx.settings_changed.connect(self._refresh_reputation)

    # -------------------------------------------------------------- analysis
    def inspect(self, path: str) -> None:
        if self.job is not None:
            return
        self.progress.setRange(0, 1000)
        self.progress.setValue(0)
        self.progress.show()

        def work(job: workers.JobContext):
            return analyze_file(
                path, job.cancel, lambda done, total: job.progress(int(done * 1000 / total) if total else 1000, 1000)
            )

        def finished() -> None:
            self.job = None
            self.progress.hide()
            self._refresh_reputation()  # the result arrives before the job is marked as done

        self.job = workers.start(
            work,
            on_progress=lambda done, _t, _l: self.progress.setValue(done),
            on_result=self._show,
            on_error=lambda msg: QMessageBox.critical(self, "Cannot read file", msg),
            on_finished=finished,
        )

    def _show(self, report: FileReport | None) -> None:
        if report is None:
            return
        self.report = report
        self.drop.title.setText(report.path.name)
        self.drop.hint.setText("Drop another file to replace it.")
        self.name.setText(report.path.name)
        self.meta.setText(f"{report.file_type}  ·  {human_bytes(report.size)}  ·  {report.strings_scanned:,} strings")
        for algo, value in (("SHA-256", report.sha256), ("SHA-1", report.sha1), ("MD5", report.md5)):
            self.hash_labels[algo].setText(value)
        self.entropy_bar.set_value(int(report.entropy / 8 * 100))
        self.entropy_value.setText(f"{report.entropy:.2f} / 8")

        indicators = report.indicators.indicators
        self.embedded_text.setText(
            f"{len(indicators)} indicator(s) found in printable strings."
            if indicators
            else "No URLs, domains, IPs or e-mails in the file's strings."
        )
        self.embedded_list.setText(
            "\n".join(i.value for i in indicators[:15]) + ("\n…" if len(indicators) > 15 else "")
        )
        self.findings.set_findings(report.findings)

        self._refresh_reputation()
        self.empty.hide()
        self.content.show()
        self.ctx.cache.log_activity(
            "File Inspector", report.path.name, f"{report.file_type}, {len(report.findings)} finding(s)"
        )
        self.ctx.cache_changed.emit()

    def _refresh_reputation(self) -> None:
        if self.report is not None:
            self._show_reputation(self.ctx.cache.get(self.report.sha256))

    def _show_reputation(self, rep: Reputation | None) -> None:
        clear_layout(self.vt_badges)
        has_key = self.ctx.settings.has("virustotal_key")
        self.vt_button.setEnabled(has_key and self.job is None)
        self.vt_open.setEnabled(self.report is not None)
        if rep is None or rep.verdict is Verdict.PENDING:
            self.vt_text.setText("Not checked yet." if has_key else "Add a VirusTotal key in Settings to check hashes.")
            return
        self.vt_badges.addWidget(verdict_pill(rep.verdict))
        if rep.vt_total:
            self.vt_badges.addWidget(
                Pill(f"{rep.vt_malicious}/{rep.vt_total} engines", theme.VERDICT_COLORS[rep.verdict])
            )
        self.vt_badges.addStretch()
        names = [t[5:] for t in rep.tags if t.startswith("name:")]
        if rep.verdict is Verdict.UNKNOWN:
            self.vt_text.setText("VirusTotal has never seen this file. Unknown is not the same as safe.")
        else:
            self.vt_text.setText(("Known as: " + ", ".join(names[:3])) if names else "")

    def check_hash(self) -> None:
        if self.report is None or self.job is not None:
            return
        settings = self.ctx.settings
        indicator = Indicator(self.report.sha256, IndicatorType.HASH)
        self.vt_button.setEnabled(False)
        self.vt_text.setText("Querying VirusTotal…")

        def work(job: workers.JobContext) -> Reputation:
            result = VirusTotalClient(settings.virustotal_key, settings.vt_requests_per_minute).lookup(
                indicator, job.cancel
            )
            rep = Reputation(
                indicator.value, indicator.kind, verdict=compute_verdict(result, None), checked_at=utc_now()
            )
            if result is not None:
                rep.vt_malicious, rep.vt_suspicious, rep.vt_total = result.malicious, result.suspicious, result.total
                rep.tags = result.tags + [f"name:{n}" for n in result.names]
            self.ctx.cache.upsert(rep)  # sqlite connection is per call: safe from the worker
            return rep

        def finished() -> None:
            self.job = None
            self._refresh_reputation()
            self.ctx.cache_changed.emit()

        self.job = workers.start(
            work,
            on_error=lambda msg: QMessageBox.warning(self, "VirusTotal", msg),
            on_finished=finished,
        )

    def _open_vt(self) -> None:
        if self.report is not None:
            webbrowser.open_new_tab(gui_link(Indicator(self.report.sha256, IndicatorType.HASH)))

    def _send_to_hunter(self) -> None:
        if self.report is not None and self.report.indicators.indicators:
            self.ctx.send_to_ioc_hunter.emit("\n".join(i.value for i in self.report.indicators.indicators))
