"""AbuseIPDB API v2 client (IP reputation from community abuse reports)."""

from __future__ import annotations

import threading
from dataclasses import dataclass

import requests

from .http import QuotaError, RateLimiter, ServiceError, get_json, new_session

API = "https://api.abuseipdb.com/api/v2/check"


@dataclass
class AbuseResult:
    score: int  # abuseConfidenceScore, 0-100
    reports: int
    country: str | None
    isp: str | None
    usage_type: str | None
    is_tor: bool


class AbuseIPDBClient:
    def __init__(self, api_key: str, requests_per_minute: int = 30, session: requests.Session | None = None):
        if not api_key:
            raise ValueError("AbuseIPDB API key is required")
        self._headers = {"Key": api_key, "Accept": "application/json"}
        self._session = session or new_session()
        self._limiter = RateLimiter(requests_per_minute, 60.0)

    def check(self, ip: str, cancel: threading.Event | None = None, max_age_days: int = 90) -> AbuseResult:
        self._limiter.acquire(cancel)
        status, body, _ = get_json(
            self._session,
            API,
            service="AbuseIPDB",
            headers=self._headers,
            params={"ipAddress": ip, "maxAgeInDays": max_age_days},
        )
        if status == 429:
            raise QuotaError("AbuseIPDB: daily quota exceeded")
        if status != 200 or not isinstance(body, dict) or "data" not in body:
            raise ServiceError(f"AbuseIPDB: unexpected HTTP {status}")
        data = body["data"]
        return AbuseResult(
            score=int(data.get("abuseConfidenceScore") or 0),
            reports=int(data.get("totalReports") or 0),
            country=data.get("countryCode"),
            isp=data.get("isp"),
            usage_type=data.get("usageType"),
            is_tor=bool(data.get("isTor", False)),
        )
