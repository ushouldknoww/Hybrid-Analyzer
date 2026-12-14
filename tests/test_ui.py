"""End-to-end smoke test of the GUI with real background threads (offscreen, no network)."""

import os
import time

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
QtWidgets = pytest.importorskip("PySide6.QtWidgets")

from scapy.utils import wrpcap  # noqa: E402

import make_demo_pcap  # noqa: E402
from hybrid_analyzer.core.cache import Cache  # noqa: E402
from hybrid_analyzer.core.config import SettingsStore  # noqa: E402
from hybrid_analyzer.core.enrichment import Enricher  # noqa: E402
from hybrid_analyzer.core.models import IndicatorType, Verdict  # noqa: E402
from hybrid_analyzer.services.virustotal import VTResult  # noqa: E402
from hybrid_analyzer.ui import theme  # noqa: E402
from hybrid_analyzer.ui.context import AppContext  # noqa: E402
from hybrid_analyzer.ui.main_window import MainWindow  # noqa: E402


def wait_for(app, predicate, timeout=20.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        app.processEvents()
        if predicate():
            return
        time.sleep(0.01)
    raise AssertionError("condition not reached in time")


class FakeVT:
    def lookup(self, indicator, cancel=None):
        if indicator.kind is IndicatorType.DOMAIN and len(indicator.value.split(".")[0]) == 16:
            return VTResult(9, 1, 90)
        return VTResult(0, 0, 90)


@pytest.fixture(scope="module")
def app():
    instance = QtWidgets.QApplication.instance() or QtWidgets.QApplication([])
    theme.load_fonts()
    instance.setStyleSheet(theme.STYLESHEET)
    return instance


@pytest.fixture
def window(app, tmp_path, monkeypatch):
    for name in ("critical", "warning", "information"):
        monkeypatch.setattr(QtWidgets.QMessageBox, name, staticmethod(lambda *a, **k: pytest.fail(f"dialog: {a}")))
    for env in ("VT_API_KEY", "ABUSEIPDB_API_KEY", "HIBP_API_KEY", "OPENAI_API_KEY"):
        monkeypatch.delenv(env, raising=False)
    ctx = AppContext(Cache(tmp_path / "cache.db"), SettingsStore(tmp_path / "settings.json", use_keyring=False))
    ctx.settings.virustotal_key = "test"
    monkeypatch.setattr(ctx, "make_enricher", lambda: Enricher(ctx.cache, vt=FakeVT()))
    win = MainWindow(ctx)
    win.show()
    yield win
    win.close()


def test_every_page_opens(app, window):
    for key in window.pages:
        window.show_page(key)
        app.processEvents()
        assert window.stack.currentWidget() is window.pages[key]


def test_capture_analysis_and_enrichment(app, window, tmp_path):
    pcap = tmp_path / "demo.pcap"
    wrpcap(str(pcap), make_demo_pcap.build())
    page = window.pages["network"]
    page.load(str(pcap))
    wait_for(app, lambda: page.analysis is not None and page.job is None)

    assert len(page.findings) >= 9
    assert page.conv_model.rowCount() == len(page.analysis.conversations)
    assert page.export_button.isEnabled()

    panel = page.reputation
    panel.enrich()
    wait_for(app, lambda: panel.job is None)
    verdicts = {r.value: r.verdict for r in panel.reputations()}
    assert all(v is not Verdict.PENDING for v in verdicts.values())
    assert Verdict.MALICIOUS in verdicts.values()
    # Results are cached and visible in the Intel Cache page.
    archive = window.pages["archive"]
    assert archive.table.source.rowCount() == len(verdicts)

    report = tmp_path / "report.md"
    from hybrid_analyzer.core.report import pcap_markdown

    report.write_text(pcap_markdown(page.analysis, page.findings, panel.reputations()))
    assert "Possible port scan" in report.read_text()


def test_ioc_extraction_and_whitelist(app, window):
    page = window.pages["ioc"]
    page.editor.setPlainText("beacon to 45.33.32.156 and hxxp://bad[.]example[.]org/x from 10.0.0.5")
    page.run_extraction()
    wait_for(app, lambda: page.job is None and page.panel.table.source.rowCount() == 2)
    table = page.panel.table
    table.selectRow(0)
    rep = table.current()
    table.set_whitelisted([rep], True)
    assert window.ctx.cache.get(rep.value).whitelisted
    assert page.panel.detail.whitelist_button.text() == "Unwhitelist"


def test_file_inspector(app, window, tmp_path):
    sample = tmp_path / "invoice.pdf"
    sample.write_bytes(b"MZ" + bytes(100) + b"http://drop.example.net/a.bin\x00")
    page = window.pages["files"]
    page.inspect(str(sample))
    wait_for(app, lambda: page.report is not None and page.job is None)
    assert page.hash_labels["SHA-256"].text() == page.report.sha256
    assert page.vt_button.isEnabled()


def test_settings_are_saved(app, window, tmp_path):
    page = window.pages["settings"]
    page.ttl.setValue(12)
    page.save()
    assert window.ctx.settings.cache_ttl_days == 12
    assert '"cache_ttl_days": 12' in (tmp_path / "settings.json").read_text()


def test_password_check_runs_in_background(app, window, monkeypatch):
    monkeypatch.setattr("hybrid_analyzer.ui.pages.credentials.password_exposure", lambda secret: 42)
    page = window.pages["credentials"]
    page.password.setText("hunter2")
    page.check_password()
    assert page.password.text() == ""  # secret cleared immediately
    wait_for(app, lambda: page.password_job is None)
    assert "42" in page.password_result.text()
