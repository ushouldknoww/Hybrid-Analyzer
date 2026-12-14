"""Traffic Analysis: PCAP parsing, offline heuristics, reputation and AI triage."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QFileDialog,
    QGridLayout,
    QHBoxLayout,
    QMessageBox,
    QProgressBar,
    QTabWidget,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from ...core import heuristics
from ...core.models import Finding, Severity, Verdict
from ...core.pcap import PcapAnalysis, analyze_pcap
from ...core.report import human_bytes, pcap_markdown
from ...services.llm import triage_report
from .. import theme, workers
from ..context import AppContext
from ..enrich_panel import EnrichPanel
from ..tables import RowsModel, cell, make_table
from ..widgets import DropZone, EmptyState, FindingsList, Page, StatCard, button, label


class NetworkPage(Page):
    def __init__(self, ctx: AppContext):
        super().__init__(
            "Traffic Analysis",
            "Load a Wireshark/tcpdump capture: offline heuristics flag scans, beaconing, clear-text "
            "credentials and DGA domains; then check every external host's reputation.",
        )
        self.ctx = ctx
        self.analysis: PcapAnalysis | None = None
        self.findings: list[Finding] = []
        self.ai_report: str | None = None
        self.job: workers.Job | None = None

        self.export_button = button("Export report", "download")
        self.export_button.clicked.connect(self.export_report)
        self.export_button.setEnabled(False)
        self.header.actions.addWidget(self.export_button)

        self.drop = DropZone(
            "Drop a capture file here",
            "PCAP and PCAP-NG from Wireshark, tcpdump or tshark. Analysis runs fully offline.",
            "Captures (*.pcap *.pcapng *.cap);;All files (*)",
        )
        self.drop.file_selected.connect(self.load)
        self.root.addWidget(self.drop)

        self.progress_row = QWidget()
        progress_layout = QHBoxLayout(self.progress_row)
        progress_layout.setContentsMargins(0, 0, 0, 0)
        self.progress_label = label("", "Muted")
        self.progress = QProgressBar()
        self.progress.setTextVisible(False)
        cancel = button("Stop", "stop", kind="Danger")
        cancel.clicked.connect(lambda: self.job and self.job.cancel())
        progress_layout.addWidget(self.progress_label)
        progress_layout.addWidget(self.progress, 1)
        progress_layout.addWidget(cancel)
        self.progress_row.hide()
        self.root.addWidget(self.progress_row)

        stats = QGridLayout()
        stats.setSpacing(14)
        self.stat_packets = StatCard("Packets")
        self.stat_hosts = StatCard("External hosts", "#22D3EE")
        self.stat_dns = StatCard("Domains", "#8B5CF6")
        self.stat_findings = StatCard("Findings", theme.SEVERITY_COLORS[Severity.HIGH])
        for column, card in enumerate((self.stat_packets, self.stat_hosts, self.stat_dns, self.stat_findings)):
            stats.addWidget(card, 0, column)
        self.stats = QWidget()
        self.stats.setLayout(stats)
        stats.setContentsMargins(0, 0, 0, 0)
        self.stats.hide()
        self.root.addWidget(self.stats)

        self.tabs = QTabWidget()
        self.findings_list = FindingsList(
            "No suspicious patterns", "None of the offline heuristics fired on this capture."
        )
        self.tabs.addTab(self.findings_list, "Findings")

        self.reputation = EnrichPanel(ctx, context_provider=self._context_lines)
        self.reputation.enrichment_finished.connect(self._after_enrichment)
        self.tabs.addTab(self.reputation, "Reputation")

        self.conv_model = RowsModel(
            ("Proto", "Source", "Destination", "Service", "Packets", "Sent", "Received", "Duration"),
            mono_columns=(1, 2),
        )
        self.tabs.addTab(
            make_table(self.conv_model, (70, 210, 210, 110, 90, 90, 90), sort=(5, Qt.SortOrder.DescendingOrder)),
            "Conversations",
        )

        self.dns_model = RowsModel(("Domain", "Queries", "TLS (SNI)", "Failed"), mono_columns=(0,))
        self.tabs.addTab(
            make_table(self.dns_model, (420, 100, 100), sort=(1, Qt.SortOrder.DescendingOrder)), "DNS && TLS"
        )

        self.http_model = RowsModel(("Method", "URL", "Client", "Server"), mono_columns=(1,))
        self.tabs.addTab(make_table(self.http_model, (80, 520, 140)), "HTTP")

        ai_tab = QWidget()
        ai_layout = QVBoxLayout(ai_tab)
        ai_layout.setContentsMargins(0, 10, 0, 0)
        ai_bar = QHBoxLayout()
        self.ai_hint = label("", "Faint", wrap=True)
        ai_bar.addWidget(self.ai_hint, 1)
        self.ai_button = button("Generate AI triage", "sparkles", kind="Primary")
        self.ai_button.clicked.connect(self.generate_ai_report)
        ai_bar.addWidget(self.ai_button)
        ai_layout.addLayout(ai_bar)
        self.ai_view = QTextBrowser()
        self.ai_view.setOpenExternalLinks(True)
        ai_layout.addWidget(self.ai_view, 1)
        self.tabs.addTab(ai_tab, "AI Triage")

        self.empty = EmptyState(
            "network", "No capture loaded", "Tip: generate a demo capture with  python scripts/make_demo_pcap.py"
        )
        self.root.addWidget(self.empty, 1)
        self.root.addWidget(self.tabs, 1)
        self.tabs.hide()
        ctx.settings_changed.connect(self._update_ai_hint)
        self._update_ai_hint()

    # ------------------------------------------------------------- loading
    def load(self, path: str) -> None:
        if self.job is not None:
            self.ctx.status.emit("Wait for the current task to finish (or stop it) before loading another capture")
            return
        self.progress_row.show()
        self.progress.setRange(0, 100)
        self.progress.setValue(0)
        self.progress_label.setText(f"Reading {Path(path).name}…")

        def work(job: workers.JobContext):
            def progress(position: int, size: int, packets: int) -> None:
                job.progress(int(position * 100 / size) if size else 0, 100, f"{packets:,} packets")

            analysis = analyze_pcap(path, job.cancel, progress)
            if analysis is None:
                return None
            return analysis, heuristics.run_all(analysis)

        def on_progress(done: int, _total: int, text: str) -> None:
            self.progress.setValue(done)
            self.progress_label.setText(f"Parsing {Path(path).name} — {text}")

        def on_finished() -> None:
            self.job = None
            self.progress_row.hide()

        self.job = workers.start(
            work,
            on_progress=on_progress,
            on_result=self._show,
            on_error=lambda msg: QMessageBox.critical(
                self, "Cannot read capture", f"The file is not a valid PCAP/PCAP-NG capture.\n\n{msg}"
            ),
            on_finished=on_finished,
        )

    def _show(self, result) -> None:
        if result is None:
            self.ctx.status.emit("Capture analysis cancelled")
            return
        self.analysis, self.findings = result
        self.ai_report = None
        a = self.analysis
        self.drop.title.setText(a.path.name)
        self.drop.hint.setText(
            f"{human_bytes(a.path.stat().st_size)} · {a.duration:,.0f} s of traffic. Drop another file to replace it."
        )

        high = sum(1 for f in self.findings if f.severity is Severity.HIGH)
        self.stat_packets.set(a.packets, human_bytes(a.total_bytes))
        self.stat_hosts.set(len(a.public_hosts()), f"{len(a.conversations):,} conversations")
        self.stat_dns.set(len(set(a.dns_queries) | set(a.tls_sni)), f"{len(a.dns_nxdomain)} failed lookups")
        self.stat_findings.set(len(self.findings), f"{high} high severity" if high else "no high severity")
        self.findings_list.set_findings(self.findings)
        self.reputation.set_indicators(a.indicators())

        self.conv_model.set_rows(
            [
                (
                    cell(c.proto),
                    cell(f"{c.src}:{c.sport}" if c.sport is not None else c.src),
                    cell(f"{c.dst}:{c.dport}" if c.dport is not None else c.dst),
                    cell(c.service or "—"),
                    cell(f"{c.packets:,}", c.packets),
                    cell(human_bytes(c.bytes_out), c.bytes_out),
                    cell(human_bytes(c.bytes_in), c.bytes_in),
                    cell(f"{c.last - c.first:,.1f} s", c.last - c.first),
                )
                for c in a.conversations
            ]
        )
        domains = sorted(set(a.dns_queries) | set(a.tls_sni) | set(a.dns_nxdomain))
        self.dns_model.set_rows(
            [
                (cell(d), cell(a.dns_queries.get(d, 0)), cell(a.tls_sni.get(d, 0)), cell(a.dns_nxdomain.get(d, 0)))
                for d in domains
            ]
        )
        self.http_model.set_rows([(cell(r.method), cell(r.url), cell(r.src), cell(r.dst)) for r in a.http_requests])
        self.ai_view.setMarkdown("")

        self.empty.hide()
        self.stats.show()
        self.tabs.show()
        self.tabs.setCurrentIndex(0)
        self.export_button.setEnabled(True)
        self._update_ai_hint()
        self.ctx.cache.log_activity(
            "Traffic Analysis",
            a.path.name,
            f"{a.packets:,} packets, {len(a.public_hosts())} external hosts, {len(self.findings)} findings",
        )
        self.ctx.cache_changed.emit()

    def _context_lines(self, value: str) -> list[str]:
        if self.analysis is None:
            return []
        lines = []
        for c in self.analysis.conversations:
            if value in (c.src, c.dst):
                lines.append(
                    f"{c.proto:<4} {c.src}:{c.sport} → {c.dst}:{c.dport}  {c.packets} pkts  "
                    f"{human_bytes(c.bytes)}  {c.service}"
                )
        if value in self.analysis.dns_queries:
            lines.append(f"DNS  queried {self.analysis.dns_queries[value]} time(s)")
        if value in self.analysis.tls_sni:
            lines.append(f"TLS  server name in {self.analysis.tls_sni[value]} handshake(s)")
        lines += [f"HTTP {r.method} {r.url} from {r.src}" for r in self.analysis.http_requests if r.url == value]
        return lines[:200]

    def _after_enrichment(self, _summary) -> None:
        flagged = [
            r
            for r in self.reputation.reputations()
            if r.verdict in (Verdict.MALICIOUS, Verdict.SUSPICIOUS) and not r.whitelisted
        ]
        if self.analysis is not None:
            self.ctx.cache.log_activity(
                "Traffic Analysis", f"Reputation for {self.analysis.path.name}", f"{len(flagged)} flagged indicator(s)"
            )

    # ------------------------------------------------------------- AI report
    def _update_ai_hint(self) -> None:
        s = self.ctx.settings
        if not s.has("openai_key"):
            self.ai_hint.setText("Add an OpenAI API key in Settings to generate an AI triage report.")
        else:
            self.ai_hint.setText(
                f"Sends the analysis summary (domains, external IPs, findings — no payloads) to OpenAI "
                f"model {s.openai_model}. Review your organisation's data policy first."
            )
        self.ai_button.setEnabled(s.has("openai_key") and self.analysis is not None)

    def generate_ai_report(self) -> None:
        if self.analysis is None or self.job is not None:
            return
        settings = self.ctx.settings
        if not settings.ai_consent:
            answer = QMessageBox.question(
                self,
                "Send data to OpenAI?",
                "The report summary (external IPs, domains, URLs and findings) will be sent to OpenAI. "
                "Packet payloads and credentials are never included.\n\nContinue? (You can change this in Settings.)",
            )
            if answer != QMessageBox.StandardButton.Yes:
                return
            settings.ai_consent = True
            self.ctx.save_settings(settings)

        summary = pcap_markdown(self.analysis, self.findings, self.reputation.reputations())
        self.ai_button.setEnabled(False)
        self.ai_view.setMarkdown("_Waiting for the model…_")

        def done(text: str) -> None:
            self.ai_report = text
            self.ai_view.setMarkdown(text)
            self.ctx.cache.log_activity("Traffic Analysis", "AI triage report", self.analysis.path.name)
            self.ctx.cache_changed.emit()

        def failed(message: str) -> None:
            self.ai_view.setMarkdown(f"**Report failed:** {message}")

        def finished() -> None:
            self.job = None
            self._update_ai_hint()

        self.job = workers.start(
            lambda job: triage_report(settings.openai_key, settings.openai_model, summary, settings.report_language),
            on_result=done,
            on_error=failed,
            on_finished=finished,
        )

    def export_report(self) -> None:
        if self.analysis is None:
            return
        default = f"{self.analysis.path.stem}-report.md"
        path, _ = QFileDialog.getSaveFileName(self, "Export report", default, "Markdown (*.md)")
        if path:
            Path(path).write_text(
                pcap_markdown(self.analysis, self.findings, self.reputation.reputations(), self.ai_report),
                encoding="utf-8",
            )
            self.ctx.status.emit(f"Report saved to {Path(path).name}")
