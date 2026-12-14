"""Settings: API keys (OS keychain), quotas, AI options."""

from __future__ import annotations

import webbrowser
from dataclasses import replace

from PySide6.QtWidgets import QCheckBox, QComboBox, QFormLayout, QGridLayout, QHBoxLayout, QLineEdit, QSpinBox

from ...core.config import SECRET_ENV
from .. import theme
from ..context import SERVICES, AppContext
from ..widgets import Card, Page, button, label


class SettingsPage(Page):
    def __init__(self, ctx: AppContext):
        super().__init__("Settings", "API keys are stored in your operating system's keychain, never in plain files.")
        self.ctx = ctx
        self.key_fields: dict[str, QLineEdit] = {}

        grid = QGridLayout()
        grid.setSpacing(16)

        keys = Card("API keys")
        if ctx.store.keychain_available:
            keys.body.addWidget(label("Environment variables (e.g. VT_API_KEY) override stored keys.", "Faint"))
        else:
            keys.body.addWidget(
                label(
                    "No OS keychain found: keys will be kept for this session only. "
                    "Use environment variables to make them permanent.",
                    "Muted",
                    wrap=True,
                )
            )
        for attr, name, purpose, url in SERVICES:
            row = QHBoxLayout()
            text = label(f"<b>{name}</b><br><span style='color:{theme.FAINT}'>{purpose}</span>")
            text.setFixedWidth(190)
            field = QLineEdit()
            field.setEchoMode(QLineEdit.EchoMode.Password)
            field.setPlaceholderText(f"or set {SECRET_ENV[attr]}")
            get = button("Get a key", "external", kind="Ghost")
            get.clicked.connect(lambda _=False, u=url: webbrowser.open_new_tab(u))
            row.addWidget(text)
            row.addWidget(field, 1)
            row.addWidget(get)
            keys.body.addLayout(row)
            self.key_fields[attr] = field
        show = QCheckBox("Show keys")
        show.toggled.connect(self._toggle_visibility)
        keys.body.addWidget(show)
        keys.body.addStretch()
        grid.addWidget(keys, 0, 0, 2, 1)

        limits = Card("Quotas & cache")
        form = QFormLayout()
        form.setSpacing(12)
        self.vt_rate = QSpinBox()
        self.vt_rate.setRange(1, 1000)
        self.vt_rate.setSuffix(" requests / min")
        self.ttl = QSpinBox()
        self.ttl.setRange(1, 365)
        self.ttl.setSuffix(" days")
        form.addRow("VirusTotal rate", self.vt_rate)
        form.addRow("Re-check results older than", self.ttl)
        limits.body.addLayout(form)
        limits.body.addWidget(label("The free VirusTotal API allows 4 requests/min and 500/day.", "Faint", wrap=True))
        grid.addWidget(limits, 0, 1)

        ai = Card("AI triage")
        ai_form = QFormLayout()
        ai_form.setSpacing(12)
        self.model = QComboBox()
        self.model.setEditable(True)
        self.model.addItems(["gpt-5-mini", "gpt-5-nano", "gpt-5", "gpt-4.1-mini"])
        self.language = QComboBox()
        self.language.setEditable(True)
        self.language.addItems(["English", "Italiano", "Español", "Français", "Deutsch"])
        ai_form.addRow("Model", self.model)
        ai_form.addRow("Report language", self.language)
        ai.body.addLayout(ai_form)
        self.consent = QCheckBox("Allow sending analysis summaries to OpenAI without asking")
        ai.body.addWidget(self.consent)
        grid.addWidget(ai, 1, 1)
        grid.setColumnStretch(0, 3)
        grid.setColumnStretch(1, 2)
        self.root.addLayout(grid)

        bar = QHBoxLayout()
        self.saved = label("", "Faint")
        bar.addWidget(self.saved)
        bar.addStretch()
        revert = button("Revert")
        revert.clicked.connect(self.load)
        save = button("Save settings", kind="Primary")
        save.clicked.connect(self.save)
        bar.addWidget(revert)
        bar.addWidget(save)
        self.root.addLayout(bar)
        self.root.addStretch()
        self.load()

    def _toggle_visibility(self, visible: bool) -> None:
        mode = QLineEdit.EchoMode.Normal if visible else QLineEdit.EchoMode.Password
        for field in self.key_fields.values():
            field.setEchoMode(mode)

    def load(self) -> None:
        s = self.ctx.settings
        for attr, field in self.key_fields.items():
            field.setText(getattr(s, attr))
        self.vt_rate.setValue(s.vt_requests_per_minute)
        self.ttl.setValue(s.cache_ttl_days)
        self.model.setCurrentText(s.openai_model)
        self.language.setCurrentText(s.report_language)
        self.consent.setChecked(s.ai_consent)
        self.saved.setText("")

    def save(self) -> None:
        updated = replace(
            self.ctx.settings,
            **{attr: field.text().strip() for attr, field in self.key_fields.items()},
            vt_requests_per_minute=self.vt_rate.value(),
            cache_ttl_days=self.ttl.value(),
            openai_model=self.model.currentText().strip() or "gpt-5-mini",
            report_language=self.language.currentText().strip() or "English",
            ai_consent=self.consent.isChecked(),
        )
        self.ctx.save_settings(updated)
        self.saved.setText("Saved.")
        self.ctx.status.emit("Settings saved")
