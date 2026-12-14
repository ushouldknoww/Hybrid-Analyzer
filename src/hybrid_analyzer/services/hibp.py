"""Have I Been Pwned: breached accounts (API key) and Pwned Passwords (no key).

Pwned Passwords uses k-anonymity: only the first 5 hex characters of the
password's SHA-1 leave the machine, never the password or its full hash.
"""

from __future__ import annotations

import hashlib
import threading
from dataclasses import dataclass, field
from urllib.parse import quote

import requests

from .http import TIMEOUT, QuotaError, RateLimiter, ServiceError, get_json, new_session, wait

BREACHES_API = "https://haveibeenpwned.com/api/v3/breachedaccount/"
RANGE_API = "https://api.pwnedpasswords.com/range/"


@dataclass
class Breach:
    name: str
    title: str
    domain: str
    breach_date: str
    pwn_count: int
    data_classes: list[str] = field(default_factory=list)
    is_verified: bool = True


def password_exposure(password: str, session: requests.Session | None = None) -> int:
    """How many times the password appears in known breaches (0 = not found)."""
    if not password:
        raise ValueError("Empty password")
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = digest[:5], digest[5:]
    session = session or new_session()
    try:
        # Padding hides the real size of the response from network observers.
        response = session.get(RANGE_API + prefix, headers={"Add-Padding": "true"}, timeout=TIMEOUT)
    except requests.RequestException as exc:
        raise ServiceError(f"Pwned Passwords: network error ({exc.__class__.__name__})") from exc
    if response.status_code != 200:
        raise ServiceError(f"Pwned Passwords: unexpected HTTP {response.status_code}")
    for line in response.text.splitlines():
        candidate, _, count = line.strip().partition(":")
        if candidate == suffix:
            return int(count or 0)  # padding entries have count 0
    return 0


class HIBPClient:
    def __init__(self, api_key: str, requests_per_minute: int = 10, session: requests.Session | None = None):
        if not api_key:
            raise ValueError("Have I Been Pwned API key is required")
        self._headers = {"hibp-api-key": api_key}
        self._session = session or new_session()
        self._limiter = RateLimiter(requests_per_minute, 60.0)

    def breaches(self, account: str, cancel: threading.Event | None = None) -> list[Breach]:
        url = BREACHES_API + quote(account.strip(), safe="")
        for attempt in range(2):
            self._limiter.acquire(cancel)
            status, body, response = get_json(
                self._session,
                url,
                service="Have I Been Pwned",
                headers=self._headers,
                params={"truncateResponse": "false"},
            )
            if status == 429 and attempt == 0:
                retry_after = response.headers.get("retry-after", "")
                wait(min(int(retry_after) if retry_after.isdigit() else 6, 60) + 0.5, cancel)
                continue
            break

        if status == 404:
            return []
        if status == 429:
            raise QuotaError("Have I Been Pwned: rate limit exceeded")
        if status != 200 or not isinstance(body, list):
            raise ServiceError(f"Have I Been Pwned: unexpected HTTP {status}")
        return [
            Breach(
                name=item.get("Name", ""),
                title=item.get("Title") or item.get("Name", ""),
                domain=item.get("Domain", ""),
                breach_date=item.get("BreachDate", ""),
                pwn_count=int(item.get("PwnCount") or 0),
                data_classes=list(item.get("DataClasses", [])),
                is_verified=bool(item.get("IsVerified", True)),
            )
            for item in body
        ]
