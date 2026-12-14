"""HTTP plumbing shared by the service clients."""

from __future__ import annotations

import threading
import time
from collections import deque

import requests

from .. import __version__

USER_AGENT = f"HybridAnalyzer/{__version__}"
TIMEOUT = (10, 30)  # connect, read


class ServiceError(Exception):
    """A lookup failed. ``fatal`` errors (bad key, quota) should stop a batch."""

    fatal = False


class AuthError(ServiceError):
    fatal = True


class QuotaError(ServiceError):
    fatal = True


class Cancelled(Exception):
    """Raised when the user cancels while a client is waiting."""


def new_session() -> requests.Session:
    session = requests.Session()
    session.headers["User-Agent"] = USER_AGENT
    return session


def wait(seconds: float, cancel: threading.Event | None) -> None:
    """Sleep, but wake up immediately if the user cancels."""
    if cancel is None:
        time.sleep(seconds)
    elif cancel.wait(seconds):
        raise Cancelled


class RateLimiter:
    """Sliding-window limiter: at most ``max_calls`` per ``period`` seconds."""

    def __init__(self, max_calls: int, period: float = 60.0):
        self.max_calls = max(1, int(max_calls))
        self.period = period
        self._calls: deque[float] = deque()
        self._lock = threading.Lock()

    def acquire(self, cancel: threading.Event | None = None) -> None:
        while True:
            with self._lock:
                now = time.monotonic()
                while self._calls and now - self._calls[0] >= self.period:
                    self._calls.popleft()
                if len(self._calls) < self.max_calls:
                    self._calls.append(now)
                    return
                delay = self.period - (now - self._calls[0]) + 0.05
            wait(delay, cancel)


def get_json(
    session: requests.Session,
    url: str,
    *,
    service: str,
    headers: dict | None = None,
    params: dict | None = None,
) -> tuple[int, dict | list | None, requests.Response]:
    """GET a URL and decode JSON. Network failures become ServiceError."""
    try:
        response = session.get(url, headers=headers, params=params, timeout=TIMEOUT)
    except requests.RequestException as exc:
        raise ServiceError(f"{service}: network error ({exc.__class__.__name__})") from exc
    if response.status_code in (401, 403):
        raise AuthError(f"{service}: API key rejected (HTTP {response.status_code})")
    body = None
    if response.content:
        try:
            body = response.json()
        except ValueError:
            body = None
    return response.status_code, body, response
