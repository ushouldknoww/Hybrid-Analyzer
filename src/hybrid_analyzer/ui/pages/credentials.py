"""Credential Exposure: Pwned Passwords (k-anonymity) and HIBP account breaches."""

from __future__ import annotations

from PySide6.QtWidgets import QGridLayout, QHBoxLayout, QLineEdit, QMessageBox, QPlainTextEdit

from ...core.indicators import extract
from ...core.models import IndicatorType, Severity, Verdict
from ...services.hibp import Breach, HIBPClient, password_exposure
from ...services.http import ServiceError
from .. import theme, workers
from ..context import AppContext
from ..tables import RowsModel, make_table
from ..widgets import Card, Page, Pill, button, label

GOOD = theme.VERDICT_COLORS[Verdict.CLEAN]
BAD = theme.VERDICT_COLORS[Verdict.MALICIOUS]


class CredentialsPage(Page):
    def __init__(self, ctx: AppContext):
        super().__init__(
            "Credential Exposure", "Check whether a password or an account appears in known data breaches."
        )
        self.ctx = ctx
        self.password_job: workers.Job | None = None
        self.accounts_job: workers.Job | None = None

        grid = QGridLayout()
        grid.setSpacing(16)

        # --- password -----------------------------------------------------
        pw = Card("Password check")
        pw.body.addWidget(
            label(
                "Uses Have I Been Pwned's k-anonymity model: only the first 5 characters of the password's SHA-1 "
                "hash are sent. The password itself never leaves this computer. No API key needed.",
                "Muted",
                wrap=True,
            )
        )
        row = QHBoxLayout()
        self.password = QLineEdit()
        self.password.setEchoMode(QLineEdit.EchoMode.Password)
        self.password.setPlaceholderText("Password to test")
        self.password.returnPressed.connect(self.check_password)
        reveal = button("", "eye", kind="Ghost", tooltip="Show / hide")
        reveal.setCheckable(True)
        reveal.toggled.connect(
            lambda on: self.password.setEchoMode(QLineEdit.EchoMode.Normal if on else QLineEdit.EchoMode.Password)
        )
        self.password_button = button("Check", "shield", kind="Primary")
        self.password_button.clicked.connect(self.check_password)
        row.addWidget(self.password, 1)
        row.addWidget(reveal)
        row.addWidget(self.password_button)
        pw.body.addLayout(row)
        result_row = QHBoxLayout()
        self.password_pill = Pill("", theme.MUTED)
        self.password_pill.hide()
        self.password_result = label("", wrap=True)
        self.password_result.setStyleSheet("font-size: 15px; font-weight: 600;")
        result_row.addWidget(self.password_pill)
        result_row.addWidget(self.password_result, 1)
        pw.body.addLayout(result_row)
        pw.body.addStretch()
        grid.addWidget(pw, 0, 0)

        # --- accounts -----------------------------------------------------
        acc = Card("Account breaches")
        self.accounts_hint = label("", "Muted", wrap=True)
        acc.body.addWidget(self.accounts_hint)
        self.accounts = QPlainTextEdit()
        self.accounts.setObjectName("Code")
        self.accounts.setPlaceholderText("one@example.com\nother@example.org\n…or paste any text containing e-mails")
        self.accounts.setMaximumHeight(110)
        acc.body.addWidget(self.accounts)
        bar = QHBoxLayout()
        self.accounts_status = label("", "Faint")
        bar.addWidget(self.accounts_status, 1)
        self.accounts_button = button("Check accounts", "search", kind="Primary")
        self.accounts_button.clicked.connect(self.check_accounts)
        bar.addWidget(self.accounts_button)
        acc.body.addLayout(bar)
        grid.addWidget(acc, 0, 1)
        grid.setColumnStretch(0, 1)
        grid.setColumnStretch(1, 1)
        self.root.addLayout(grid)

        results = Card("Breaches found")
        self.model = RowsModel(
            ("Account", "Breach", "Date", "Accounts affected", "Exposed data", "Verified"), mono_columns=(0,)
        )
        self.table = make_table(self.model, (230, 170, 100, 170, 360))
        results.body.addWidget(self.table)
        self.root.addWidget(results, 1)

        ctx.settings_changed.connect(self._update_hint)
        self._update_hint()

    def _update_hint(self) -> None:
        if self.ctx.settings.has("hibp_key"):
            self.accounts_hint.setText("Looks up each e-mail address in Have I Been Pwned (rate-limited by your plan).")
        else:
            self.accounts_hint.setText("Requires a Have I Been Pwned API key (paid). Add it in Settings.")
        self.accounts_button.setEnabled(self.ctx.settings.has("hibp_key") and self.accounts_job is None)

    # ------------------------------------------------------------ password
    def check_password(self) -> None:
        secret = self.password.text()
        if not secret or self.password_job is not None:
            return
        self.password_button.setEnabled(False)

        def done(count: int) -> None:
            if count:
                self.password_pill.set("exposed", BAD)
                self.password_result.setText(f"Seen {count:,} times in breaches — do not use it.")
            else:
                self.password_pill.set("not found", GOOD)
                self.password_result.setText("Not found in known breaches. That alone does not make it strong.")
            self.password_pill.show()

        def finished() -> None:
            self.password_job = None
            self.password_button.setEnabled(True)

        self.password_job = workers.start(
            lambda job: password_exposure(secret),
            on_result=done,
            on_error=lambda msg: QMessageBox.warning(self, "Password check failed", msg),
            on_finished=finished,
        )
        self.password.clear()  # do not keep the secret in the widget

    # ------------------------------------------------------------ accounts
    def check_accounts(self) -> None:
        emails = [i.value for i in extract(self.accounts.toPlainText(), kinds=(IndicatorType.EMAIL,)).indicators]
        if not emails:
            self.accounts_status.setText("No e-mail addresses found.")
            return
        client = HIBPClient(self.ctx.settings.hibp_key)
        self.model.set_rows([])
        self.accounts_button.setEnabled(False)
        found_rows: list[tuple] = []

        def work(job: workers.JobContext) -> int:
            breached = 0
            for index, email in enumerate(emails):
                if job.cancel.is_set():
                    break
                job.progress(index, len(emails), email)
                try:
                    breaches = client.breaches(email, job.cancel)
                except ServiceError as exc:
                    if exc.fatal:
                        raise
                    breaches = []
                job.item((email, breaches))
                breached += bool(breaches)
            return breached

        def on_item(item: tuple[str, list[Breach]]) -> None:
            email, breaches = item
            for b in breaches:
                found_rows.append(
                    (
                        (email, email),
                        (b.title, b.title),
                        (b.breach_date, b.breach_date),
                        (f"{b.pwn_count:,}", b.pwn_count),
                        (", ".join(b.data_classes), len(b.data_classes)),
                        ("yes" if b.is_verified else "no", b.is_verified),
                    )
                )
            self.model.set_rows(list(found_rows))

        def done(breached: int) -> None:
            self.accounts_status.setText(f"{breached} of {len(emails)} account(s) found in breaches.")
            severity = Severity.HIGH if breached else Severity.INFO
            self.ctx.cache.log_activity(
                "Credential Exposure", f"{len(emails)} account(s) checked", f"{breached} breached ({severity.value})"
            )
            self.ctx.cache_changed.emit()

        def finished() -> None:
            self.accounts_job = None
            self._update_hint()

        self.accounts_job = workers.start(
            work,
            on_item=on_item,
            on_progress=lambda done_, total, email: self.accounts_status.setText(
                f"Checking {done_ + 1}/{total}: {email}"
            ),
            on_result=done,
            on_error=lambda msg: QMessageBox.critical(self, "Breach check failed", msg),
            on_finished=finished,
        )
