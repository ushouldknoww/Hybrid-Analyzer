"""Reputation enrichment: cache first, then VirusTotal and AbuseIPDB."""

from __future__ import annotations

import threading
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from ..services.abuseipdb import AbuseIPDBClient, AbuseResult
from ..services.http import Cancelled, ServiceError
from ..services.virustotal import SUPPORTED as VT_SUPPORTED
from ..services.virustotal import VirusTotalClient, VTResult
from .cache import Cache, utc_now
from .models import Indicator, IndicatorType, Reputation, Verdict

# Thresholds: a few engines flag almost anything popular, so one VT hit is
# "suspicious", not "malicious".
VT_MALICIOUS_MIN = 3
ABUSE_MALICIOUS_MIN = 75
ABUSE_SUSPICIOUS_MIN = 25


def compute_verdict(vt: VTResult | None, abuse: AbuseResult | None) -> Verdict:
    if vt is None and abuse is None:
        return Verdict.UNKNOWN
    verdict = Verdict.CLEAN
    if vt is not None:
        if vt.malicious >= VT_MALICIOUS_MIN:
            verdict = Verdict.MALICIOUS
        elif vt.malicious >= 1 or vt.suspicious >= 2:
            verdict = Verdict.SUSPICIOUS
    if abuse is not None:
        if abuse.score >= ABUSE_MALICIOUS_MIN:
            verdict = Verdict.MALICIOUS
        elif abuse.score >= ABUSE_SUSPICIOUS_MIN and verdict is Verdict.CLEAN:
            verdict = Verdict.SUSPICIOUS
    return verdict


@dataclass
class EnrichmentSummary:
    total: int = 0
    from_cache: int = 0
    looked_up: int = 0
    skipped: int = 0
    errors: int = 0
    stopped_reason: str | None = None


class Enricher:
    def __init__(
        self,
        cache: Cache,
        vt: VirusTotalClient | None = None,
        abuse: AbuseIPDBClient | None = None,
        ttl_days: int = 7,
    ):
        self.cache = cache
        self.vt = vt
        self.abuse = abuse
        self.ttl_days = ttl_days

    def can_check(self, kind: IndicatorType) -> bool:
        return (self.vt is not None and kind in VT_SUPPORTED) or (self.abuse is not None and kind is IndicatorType.IP)

    def enrich(
        self,
        indicators: Sequence[Indicator],
        cancel: threading.Event,
        on_result: Callable[[Reputation], None],
        on_progress: Callable[[int, int, str], None] | None = None,
        force: bool = False,
    ) -> EnrichmentSummary:
        """Enrich indicators one by one. Fatal service errors stop the batch."""
        summary = EnrichmentSummary(total=len(indicators))
        cached = self.cache.get_many(i.value for i in indicators)

        for index, indicator in enumerate(indicators):
            if cancel.is_set():
                summary.stopped_reason = "Cancelled"
                break
            if on_progress:
                on_progress(index, len(indicators), indicator.value)

            previous = cached.get(indicator.value)
            if previous and (previous.whitelisted or (not force and self.cache.is_fresh(previous, self.ttl_days))):
                summary.from_cache += 1
                on_result(previous)
                continue
            if not self.can_check(indicator.kind):
                summary.skipped += 1
                rep = previous or Reputation(indicator.value, indicator.kind)
                rep.note = "No configured service supports this indicator type"
                on_result(rep)
                continue

            rep = self._lookup(indicator, previous, cancel, summary)
            if rep is None:  # fatal error or cancellation
                break
            self.cache.upsert(rep)
            on_result(rep)

        if on_progress and summary.stopped_reason is None:
            on_progress(len(indicators), len(indicators), "")
        return summary

    def _lookup(
        self,
        indicator: Indicator,
        previous: Reputation | None,
        cancel: threading.Event,
        summary: EnrichmentSummary,
    ) -> Reputation | None:
        rep = Reputation(indicator.value, indicator.kind, whitelisted=bool(previous and previous.whitelisted))
        vt_result: VTResult | None = None
        abuse_result: AbuseResult | None = None
        try:
            if self.vt is not None and indicator.kind in VT_SUPPORTED:
                vt_result = self.vt.lookup(indicator, cancel)
            if self.abuse is not None and indicator.kind is IndicatorType.IP:
                abuse_result = self.abuse.check(indicator.value, cancel)
        except ServiceError as exc:
            if exc.fatal:
                summary.stopped_reason = str(exc)
                return None
            summary.errors += 1
            rep.verdict = Verdict.ERROR
            rep.note = str(exc)
            rep.checked_at = utc_now()
            return rep
        except Cancelled:
            summary.stopped_reason = "Cancelled"
            return None

        summary.looked_up += 1
        rep.verdict = compute_verdict(vt_result, abuse_result)
        rep.checked_at = utc_now()
        if vt_result is not None:
            rep.vt_malicious = vt_result.malicious
            rep.vt_suspicious = vt_result.suspicious
            rep.vt_total = vt_result.total
            rep.vt_reputation = vt_result.reputation
            rep.country = vt_result.country
            rep.owner = vt_result.owner
            rep.tags = vt_result.tags + [f"name:{n}" for n in vt_result.names]
        if abuse_result is not None:
            rep.abuse_score = abuse_result.score
            rep.abuse_reports = abuse_result.reports
            rep.country = rep.country or abuse_result.country
            rep.owner = rep.owner or abuse_result.isp
            if abuse_result.is_tor:
                rep.tags.append("tor-exit")
            if abuse_result.usage_type:
                rep.tags.append(abuse_result.usage_type)
        if vt_result is None and abuse_result is None:
            rep.note = "Not known to the configured services"
        return rep
