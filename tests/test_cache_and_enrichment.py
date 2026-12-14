import threading
from datetime import UTC, datetime, timedelta

import pytest

from hybrid_analyzer.core.cache import Cache
from hybrid_analyzer.core.enrichment import Enricher, compute_verdict
from hybrid_analyzer.core.models import Indicator, IndicatorType, Reputation, Verdict
from hybrid_analyzer.services.abuseipdb import AbuseResult
from hybrid_analyzer.services.http import AuthError, ServiceError
from hybrid_analyzer.services.virustotal import VTResult


@pytest.fixture
def cache(tmp_path):
    return Cache(tmp_path / "cache.db")


class FakeVT:
    def __init__(self, results=None, error=None):
        self.results = results or {}
        self.error = error
        self.calls = []

    def lookup(self, indicator, cancel=None):
        self.calls.append(indicator.value)
        if self.error:
            raise self.error
        return self.results.get(indicator.value)


class FakeAbuse:
    def __init__(self, score):
        self.score = score

    def check(self, ip, cancel=None):
        return AbuseResult(self.score, 3, "NL", "Example ISP", "Data Center", is_tor=True)


def run(enricher, indicators, force=False):
    results = []
    summary = enricher.enrich(indicators, threading.Event(), results.append, force=force)
    return results, summary


def test_compute_verdict_thresholds():
    assert compute_verdict(None, None) is Verdict.UNKNOWN
    assert compute_verdict(VTResult(0, 0, 90), None) is Verdict.CLEAN
    assert compute_verdict(VTResult(1, 0, 90), None) is Verdict.SUSPICIOUS
    assert compute_verdict(VTResult(5, 0, 90), None) is Verdict.MALICIOUS
    assert compute_verdict(VTResult(0, 0, 90), AbuseResult(30, 1, None, None, None, False)) is Verdict.SUSPICIOUS
    assert compute_verdict(VTResult(1, 0, 90), AbuseResult(90, 1, None, None, None, False)) is Verdict.MALICIOUS


def test_cache_round_trip_and_whitelist(cache):
    rep = Reputation(
        "8.8.8.8",
        IndicatorType.IP,
        Verdict.CLEAN,
        vt_malicious=0,
        vt_total=90,
        tags=["dns"],
        checked_at=datetime.now(UTC).isoformat(),
    )
    cache.upsert(rep)
    cache.set_whitelisted("8.8.8.8", IndicatorType.IP, True)
    cache.upsert(rep)  # a new lookup must not clear the whitelist flag
    stored = cache.get("8.8.8.8")
    assert stored.whitelisted and stored.tags == ["dns"]
    assert cache.verdict_counts()[Verdict.WHITELISTED] == 1
    assert [r.value for r in cache.search("8.8", Verdict.WHITELISTED)] == ["8.8.8.8"]
    cache.delete(["8.8.8.8"])
    assert cache.get("8.8.8.8") is None


def test_cache_freshness(cache):
    old = (datetime.now(UTC) - timedelta(days=10)).isoformat()
    rep = Reputation("x.com", IndicatorType.DOMAIN, Verdict.CLEAN, checked_at=old)
    assert not cache.is_fresh(rep, ttl_days=7)
    assert cache.is_fresh(rep, ttl_days=30)
    assert not cache.is_fresh(Reputation("y.com", IndicatorType.DOMAIN, Verdict.ERROR, checked_at=old), 30)


def test_enricher_uses_cache_and_merges_sources(cache):
    vt = FakeVT({"1.2.3.4": VTResult(4, 1, 90, country="RU", owner="Evil AS")})
    enricher = Enricher(cache, vt=vt, abuse=FakeAbuse(80))
    indicator = Indicator("1.2.3.4", IndicatorType.IP)

    results, summary = run(enricher, [indicator])
    assert results[0].verdict is Verdict.MALICIOUS
    assert results[0].abuse_score == 80 and results[0].country == "RU"
    assert "tor-exit" in results[0].tags
    assert summary.looked_up == 1

    results, summary = run(enricher, [indicator])
    assert summary.from_cache == 1 and vt.calls == ["1.2.3.4"]

    run(enricher, [indicator], force=True)
    assert vt.calls == ["1.2.3.4", "1.2.3.4"]


def test_whitelisted_indicators_are_never_looked_up(cache):
    cache.set_whitelisted("good.example", IndicatorType.DOMAIN, True)
    vt = FakeVT()
    results, _ = run(Enricher(cache, vt=vt), [Indicator("good.example", IndicatorType.DOMAIN)], force=True)
    assert vt.calls == [] and results[0].whitelisted


def test_fatal_error_stops_the_batch(cache):
    vt = FakeVT(error=AuthError("VirusTotal: API key rejected"))
    indicators = [Indicator(f"{i}.example.com", IndicatorType.DOMAIN) for i in range(3)]
    results, summary = run(Enricher(cache, vt=vt), indicators)
    assert results == [] and vt.calls == ["0.example.com"]
    assert "rejected" in summary.stopped_reason


def test_transient_error_marks_indicator_and_continues(cache):
    vt = FakeVT(error=ServiceError("VirusTotal: network error"))
    indicators = [Indicator(f"{i}.example.com", IndicatorType.DOMAIN) for i in range(2)]
    results, summary = run(Enricher(cache, vt=vt), indicators)
    assert [r.verdict for r in results] == [Verdict.ERROR, Verdict.ERROR]
    assert summary.errors == 2


def test_unsupported_types_are_skipped_without_keys(cache):
    results, summary = run(Enricher(cache), [Indicator("example.com", IndicatorType.DOMAIN)])
    assert summary.skipped == 1 and results[0].verdict is Verdict.PENDING
