"""Overview: verdict distribution, recent activity, service status, quick actions."""

from __future__ import annotations

from datetime import datetime

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QGridLayout, QHBoxLayout, QLabel, QVBoxLayout, QWidget

from ...core.models import Verdict
from .. import theme
from ..context import SERVICES, AppContext
from ..widgets import Card, DonutChart, Page, StatCard, button, clear_layout, divider, label

QUICK_ACTIONS = (
    ("network", "Analyze a capture", "PCAP heuristics + reputation", "network"),
    ("ioc", "Hunt IOCs", "Logs, alerts, threat reports", "ioc"),
    ("file", "Inspect a file", "Hashes, type, entropy", "files"),
    ("credentials", "Check credentials", "Passwords and accounts", "credentials"),
)
TOOL_ICONS = {
    "Traffic Analysis": "network",
    "IOC Hunter": "ioc",
    "File Inspector": "file",
    "Credential Exposure": "credentials",
}


class DashboardPage(Page):
    def __init__(self, ctx: AppContext):
        super().__init__("Security Overview", "Offline forensics, threat intelligence and AI triage in one workbench.")
        self.ctx = ctx

        stats = QGridLayout()
        stats.setSpacing(14)
        self.total = StatCard("Indicators tracked")
        self.malicious = StatCard("Malicious", theme.VERDICT_COLORS[Verdict.MALICIOUS])
        self.suspicious = StatCard("Suspicious", theme.VERDICT_COLORS[Verdict.SUSPICIOUS])
        self.whitelisted = StatCard("Whitelisted", theme.VERDICT_COLORS[Verdict.WHITELISTED])
        for column, card in enumerate((self.total, self.malicious, self.suspicious, self.whitelisted)):
            stats.addWidget(card, 0, column)
        self.root.addLayout(stats)

        middle = QHBoxLayout()
        middle.setSpacing(16)
        chart_card = Card("Verdict distribution")
        self.chart = DonutChart()
        chart_card.body.addWidget(self.chart, 1)
        middle.addWidget(chart_card, 5)

        activity_card = Card("Recent activity")
        self.activity = QVBoxLayout()
        self.activity.setSpacing(0)
        activity_card.body.addLayout(self.activity)
        activity_card.body.addStretch()
        middle.addWidget(activity_card, 6)
        self.root.addLayout(middle, 1)

        bottom = QHBoxLayout()
        bottom.setSpacing(16)
        actions = Card("Start an investigation")
        action_grid = QGridLayout()
        action_grid.setSpacing(10)
        for index, (icon_name, title, hint, page) in enumerate(QUICK_ACTIONS):
            action = button(f"  {title}\n  {hint}", icon_name)
            action.setStyleSheet("text-align: left; padding: 12px 14px;")
            action.setMinimumHeight(58)
            action.clicked.connect(lambda _=False, p=page: ctx.navigate.emit(p))
            action_grid.addWidget(action, index // 2, index % 2)
        actions.body.addLayout(action_grid)
        bottom.addWidget(actions, 5)

        services = Card("Intelligence sources")
        self.services = QVBoxLayout()
        self.services.setSpacing(8)
        services.body.addLayout(self.services)
        configure = button("Configure API keys", kind="Link")
        configure.clicked.connect(lambda: ctx.navigate.emit("settings"))
        services.body.addWidget(configure)
        bottom.addWidget(services, 6)
        self.root.addLayout(bottom)

        ctx.cache_changed.connect(self.refresh)
        ctx.settings_changed.connect(self.refresh)
        self.refresh()

    def refresh(self) -> None:
        counts = self.ctx.cache.verdict_counts()
        total = sum(counts.values())
        self.total.set(total, f"{counts[Verdict.PENDING]:,} not checked yet")
        self.malicious.set(counts[Verdict.MALICIOUS], "≥3 engines or abuse score ≥75")
        self.suspicious.set(counts[Verdict.SUSPICIOUS], "worth a closer look")
        self.whitelisted.set(counts[Verdict.WHITELISTED], "never re-checked")
        self.chart.set_data(
            [
                (v.value, counts[v], theme.VERDICT_COLORS[v])
                for v in (
                    Verdict.MALICIOUS,
                    Verdict.SUSPICIOUS,
                    Verdict.CLEAN,
                    Verdict.UNKNOWN,
                    Verdict.WHITELISTED,
                    Verdict.ERROR,
                    Verdict.PENDING,
                )
            ]
        )

        clear_layout(self.activity)
        events = self.ctx.cache.recent_activity(6)
        if not events:
            self.activity.addWidget(label("Nothing yet — start with one of the tools below.", "Muted"))
        for index, event in enumerate(events):
            if index:
                self.activity.addWidget(divider())
            row = QHBoxLayout()
            row.setContentsMargins(0, 8, 0, 8)
            glyph = QLabel()
            glyph.setPixmap(theme.icon(TOOL_ICONS.get(event["tool"], "shield"), theme.ACCENT, 18).pixmap(18, 18))
            row.addWidget(glyph, 0, Qt.AlignmentFlag.AlignTop)
            text = QVBoxLayout()
            text.setSpacing(2)
            text.addWidget(label(f"<b>{event['title']}</b>"))
            text.addWidget(label(event["summary"], "Muted", wrap=True))
            row.addLayout(text, 1)
            when = datetime.fromisoformat(event["ts"]).astimezone()
            row.addWidget(label(when.strftime("%d %b %H:%M"), "Faint"), 0, Qt.AlignmentFlag.AlignTop)
            wrapper = QWidget()
            wrapper.setLayout(row)
            self.activity.addWidget(wrapper)

        clear_layout(self.services)
        for attr, name, purpose, _ in SERVICES:
            ok = self.ctx.settings.has(attr)
            if attr == "hibp_key":
                status, color = (
                    ("Connected", theme.VERDICT_COLORS[Verdict.CLEAN])
                    if ok
                    else ("Passwords only", theme.VERDICT_COLORS[Verdict.SUSPICIOUS])
                )
            else:
                status, color = (
                    ("Connected", theme.VERDICT_COLORS[Verdict.CLEAN]) if ok else ("Not configured", theme.FAINT)
                )
            row = QHBoxLayout()
            dot = QLabel()
            dot.setFixedSize(8, 8)
            dot.setStyleSheet(f"background: {color}; border-radius: 4px;")
            row.addWidget(dot)
            row.addWidget(label(f"<b>{name}</b>  <span style='color:{theme.FAINT}'>{purpose}</span>"), 1)
            row.addWidget(label(status, "Muted"))
            self.services.addLayout(row)
