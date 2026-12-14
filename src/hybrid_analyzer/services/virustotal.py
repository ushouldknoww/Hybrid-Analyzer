"""VirusTotal API v3 client (IPs, domains, URLs and file hashes)."""

from __future__ import annotations

import base64
import threading
from dataclasses import dataclass, field
from urllib.parse import quote

import requests

from ..core.models import Indicator, IndicatorType
from .http import QuotaError, RateLimiter, ServiceError, get_json, new_session, wait

API = "https://www.virustotal.com/api/v3"
GUI = "https://www.virustotal.com/gui"

_ENDPOINTS = {
    IndicatorType.IP: "ip_addresses",
    IndicatorType.DOMAIN: "domains",
    IndicatorType.URL: "urls",
    IndicatorType.HASH: "files",
}
SUPPORTED = frozenset(_ENDPOINTS)


@dataclass
class VTResult:
    malicious: int
    suspicious: int
    total: int
    reputation: int | None = None
    country: str | None = None
    owner: str | None = None
    tags: list[str] = field(default_factory=list)
    names: list[str] = field(default_factory=list)  # file names, for hashes


def gui_link(indicator: Indicator) -> str:
    """Link to the indicator in the VirusTotal web interface."""
    value = indicator.value
    if indicator.kind is IndicatorType.IP:
        return f"{GUI}/ip-address/{value}"
    if indicator.kind is IndicatorType.DOMAIN:
        return f"{GUI}/domain/{value}"
    if indicator.kind is IndicatorType.HASH:
        return f"{GUI}/file/{value}"
    return f"{GUI}/search/{quote(value, safe='')}"


def _object_id(indicator: Indicator) -> str:
    if indicator.kind is IndicatorType.URL:
        # URL identifier = unpadded url-safe base64 of the URL (VT API docs).
        return base64.urlsafe_b64encode(indicator.value.encode()).decode().rstrip("=")
    return indicator.value


class VirusTotalClient:
    def __init__(self, api_key: str, requests_per_minute: int = 4, session: requests.Session | None = None):
        if not api_key:
            raise ValueError("VirusTotal API key is required")
        self._headers = {"x-apikey": api_key, "accept": "application/json"}
        self._session = session or new_session()
        self._limiter = RateLimiter(requests_per_minute, 60.0)

    def lookup(self, indicator: Indicator, cancel: threading.Event | None = None) -> VTResult | None:
        """Return the last analysis of an indicator, or None if VirusTotal does not know it."""
        if indicator.kind not in SUPPORTED:
            raise ValueError(f"VirusTotal does not support {indicator.kind.value}")
        url = f"{API}/{_ENDPOINTS[indicator.kind]}/{_object_id(indicator)}"

        for attempt in range(2):
            self._limiter.acquire(cancel)
            status, body, _ = get_json(self._session, url, service="VirusTotal", headers=self._headers)
            if status == 429:
                if attempt == 0:
                    wait(60, cancel)  # per-minute quota: wait one window and retry once
                    continue
                raise QuotaError("VirusTotal: quota exceeded (the public API allows 500 lookups per day)")
            break

        if status == 404:
            return None
        if status != 200 or not isinstance(body, dict):
            raise ServiceError(f"VirusTotal: unexpected HTTP {status}")

        attrs = body.get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {}) or {}
        return VTResult(
            malicious=int(stats.get("malicious", 0)),
            suspicious=int(stats.get("suspicious", 0)),
            total=sum(int(v) for v in stats.values()),
            reputation=attrs.get("reputation"),
            country=attrs.get("country"),
            owner=attrs.get("as_owner"),
            tags=list(attrs.get("tags", []))[:10],
            names=list(attrs.get("names", []))[:5],
        )
