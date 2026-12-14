"""Shared data types."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import StrEnum


class IndicatorType(StrEnum):
    IP = "ip"
    DOMAIN = "domain"
    URL = "url"
    HASH = "hash"
    EMAIL = "email"


class Verdict(StrEnum):
    MALICIOUS = "malicious"
    SUSPICIOUS = "suspicious"
    CLEAN = "clean"
    UNKNOWN = "unknown"  # looked up, but no service knows it
    PENDING = "pending"  # not looked up yet
    WHITELISTED = "whitelisted"
    ERROR = "error"

    @property
    def rank(self) -> int:
        """Higher = more severe. Used for sorting."""
        return _VERDICT_RANK[self]


_VERDICT_RANK = {
    Verdict.MALICIOUS: 6,
    Verdict.SUSPICIOUS: 5,
    Verdict.ERROR: 4,
    Verdict.UNKNOWN: 3,
    Verdict.PENDING: 2,
    Verdict.CLEAN: 1,
    Verdict.WHITELISTED: 0,
}


class Severity(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return {"high": 3, "medium": 2, "low": 1, "info": 0}[self.value]


@dataclass(frozen=True)
class Indicator:
    value: str
    kind: IndicatorType


@dataclass
class Reputation:
    """Merged reputation of one indicator, as stored in the cache."""

    value: str
    kind: IndicatorType
    verdict: Verdict = Verdict.PENDING
    vt_malicious: int | None = None
    vt_suspicious: int | None = None
    vt_total: int | None = None
    vt_reputation: int | None = None
    abuse_score: int | None = None
    abuse_reports: int | None = None
    country: str | None = None
    owner: str | None = None  # AS owner / ISP
    tags: list[str] = field(default_factory=list)
    checked_at: str | None = None  # ISO-8601 UTC
    whitelisted: bool = False
    note: str | None = None  # last error / extra info

    def to_dict(self) -> dict:
        data = asdict(self)
        data["kind"] = self.kind.value
        data["verdict"] = self.verdict.value
        return data


@dataclass
class Finding:
    """Result of an offline heuristic."""

    severity: Severity
    title: str
    detail: str
    indicators: list[str] = field(default_factory=list)
