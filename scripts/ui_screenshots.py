"""Render every page with demo data to PNG files (used for the README).

Usage:  QT_QPA_PLATFORM=offscreen python scripts/ui_screenshots.py docs/screenshots

Uses a throw-away cache and settings; never touches your real data or keychain.
Reputation verdicts are illustrative: only the randomly generated (non-existent)
DGA domains from the demo capture are marked malicious.
"""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path

from PySide6.QtWidgets import QApplication

import make_demo_pcap
from hybrid_analyzer.core import heuristics
from hybrid_analyzer.core.cache import Cache, utc_now
from hybrid_analyzer.core.config import SettingsStore
from hybrid_analyzer.core.filescan import analyze_file
from hybrid_analyzer.core.models import IndicatorType, Reputation, Verdict
from hybrid_analyzer.core.pcap import analyze_pcap
from hybrid_analyzer.ui import theme
from hybrid_analyzer.ui.context import AppContext
from hybrid_analyzer.ui.main_window import MainWindow


def demo_reputation(value: str, kind: IndicatorType, index: int) -> Reputation:
    rep = Reputation(value, kind, checked_at=utc_now())
    dga = kind is IndicatorType.DOMAIN and len(value.split(".")[0]) == 16
    if dga:
        rep.verdict = Verdict.MALICIOUS if index % 3 else Verdict.SUSPICIOUS
        rep.vt_malicious, rep.vt_suspicious, rep.vt_total = (11 + index % 7, 2, 94) if index % 3 else (1, 3, 94)
        rep.tags = ["dga", "malware"]
    elif value in ("8.8.8.8", "140.82.121.4", "104.16.132.229", "github.com", "api.github.com", "www.cloudflare.com"):
        rep.verdict, rep.vt_malicious, rep.vt_suspicious, rep.vt_total = Verdict.CLEAN, 0, 0, 94
        if kind is IndicatorType.IP:
            rep.abuse_score, rep.abuse_reports = 0, 0
            rep.owner = {"8.8.8.8": "GOOGLE", "140.82.121.4": "GITHUB", "104.16.132.229": "CLOUDFLARENET"}[value]
            rep.country = "US"
    else:
        rep.verdict, rep.checked_at = Verdict.PENDING, None
    return rep


def main(out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp())
    pcap = work / "incident-2026-12-01.pcap"
    from scapy.utils import wrpcap

    wrpcap(str(pcap), make_demo_pcap.build())

    app = QApplication(sys.argv)
    theme.load_fonts()
    app.setStyleSheet(theme.STYLESHEET)
    store = SettingsStore(work / "settings.json", use_keyring=False)
    ctx = AppContext(Cache(work / "cache.db"), store)
    ctx.settings.virustotal_key = ctx.settings.abuseipdb_key = "demo"  # in memory only, for the status dots

    analysis = analyze_pcap(pcap)
    findings = heuristics.run_all(analysis)
    for index, indicator in enumerate(analysis.indicators()):
        rep = demo_reputation(indicator.value, indicator.kind, index)
        if rep.verdict is not Verdict.PENDING:
            ctx.cache.upsert(rep)
    ctx.cache.set_whitelisted("8.8.8.8", IndicatorType.IP, True)
    ctx.cache.log_activity("IOC Hunter", "Indicators extracted", "4 IPs · 3 domains · 1 URL · 1 hash")
    ctx.cache.log_activity("File Inspector", "invoice_2026.pdf.exe", "Windows executable (PE), 2 finding(s)")
    ctx.cache.log_activity("Credential Exposure", "3 account(s) checked", "1 breached")

    window = MainWindow(ctx)
    window.resize(1440, 900)
    window.show()
    network = window.pages["network"]
    network._show((analysis, findings))

    ioc = window.pages["ioc"]
    ioc.editor.setPlainText(ioc.editor.placeholderText())

    sample = work / "invoice_2026.pdf"
    sample.write_bytes(
        b"MZ\x90\x00"
        + bytes(200)
        + b"http://update-check.example-cdn.net/gate.php\x00"
        + b"Mozilla/5.0 (Windows NT 10.0)\x00"
        + bytes(range(256)) * 64
    )
    window.pages["files"]._show(analyze_file(sample))
    window.pages["dashboard" if "dashboard" in window.pages else "overview"].refresh()

    def shot(key: str, name: str, setup=None) -> None:
        window.show_page(key)
        if setup:
            setup()
        for _ in range(5):
            app.processEvents()
        window.grab().save(str(out / f"{name}.png"))
        print("saved", name)

    shot("overview", "01-overview")
    shot("network", "02-traffic-findings", lambda: network.tabs.setCurrentIndex(0))
    shot(
        "network",
        "03-traffic-reputation",
        lambda: (network.tabs.setCurrentIndex(1), network.reputation.table.selectRow(0)),
    )
    shot("network", "04-traffic-conversations", lambda: network.tabs.setCurrentIndex(2))
    shot("ioc", "05-ioc-hunter", ioc.run_extraction)
    shot("ioc", "05-ioc-hunter")  # second pass: extraction finished in the thread pool
    shot("files", "06-file-inspector")
    shot("credentials", "07-credentials")
    shot("archive", "08-intel-cache", lambda: window.pages["archive"].table.selectRow(0))
    shot("settings", "09-settings")


if __name__ == "__main__":
    main(Path(sys.argv[1] if len(sys.argv) > 1 else "docs/screenshots"))
