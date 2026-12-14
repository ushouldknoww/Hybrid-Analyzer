"""Indicator-of-compromise (IOC) classification and extraction from free text.

Handles defanged notation (``hxxp://evil[.]com``) so that IOCs copied from
threat reports are recognised as well.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable
from dataclasses import dataclass, field

from .models import Indicator, IndicatorType

# Extensions that look like TLDs but are almost always file names in logs.
_FILE_EXTENSIONS = frozenset(
    """apk bak bat bin c cab cfg class conf cpp cs css csv dat db deb dll dmg doc docm docx eml
    exe gif gz h hta htm html ico img ini iso jar java jpeg jpg js json lnk log md mp3 mp4
    msg msi odt pdf php png ppt pptx ps1 py rar rb rpm rs rtf scr sh so sqlite svg sys tar
    tgz tmp ts txt vbs wasm wav xls xlsm xlsx xml yaml yml zip""".split()  # noqa: SIM905 - easier to read and edit as text
)

_REFANG_RULES = (
    (re.compile(r"h[xX]{2}p(s?)://"), r"http\1://"),
    (re.compile(r"\[\s*\.\s*\]|\(\s*\.\s*\)|\{\s*\.\s*\}|\[dot\]", re.I), "."),
    (re.compile(r"\[\s*:\s*\]"), ":"),
    (re.compile(r"\[://\]"), "://"),
    (re.compile(r"\[\s*(?:at|@)\s*\]|\(\s*at\s*\)", re.I), "@"),
)

_URL_RE = re.compile(r"\b(?:https?|ftp)://[^\s\"'<>()\[\]{}]+", re.I)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,63}\b")
_IPV4_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w]|\.\d)")
_IPV6_RE = re.compile(r"(?<![\w:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])")
_DOMAIN_RE = re.compile(r"(?<![\w@.-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}(?![\w-])")
_HASH_RE = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{64}|[0-9A-Fa-f]{40}|[0-9A-Fa-f]{32})(?![0-9A-Fa-f])")

MAX_CONTEXT_LINES = 50


def refang(text: str) -> str:
    """Convert defanged notation back to the real indicator."""
    for pattern, repl in _REFANG_RULES:
        text = pattern.sub(repl, text)
    return text


def defang(value: str) -> str:
    """Make an indicator safe to paste into reports and chats."""
    value = re.sub(r"^http", "hxxp", value, flags=re.I)
    return value.replace(".", "[.]").replace("@", "[@]")


def is_public_ip(value: str) -> bool:
    """True for globally routable unicast addresses (no private, multicast, broadcast...)."""
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return ip.is_global and not ip.is_multicast


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _looks_like_domain(value: str) -> bool:
    tld = value.rsplit(".", 1)[-1].lower()
    return tld not in _FILE_EXTENSIONS and not _is_ip(value)


@dataclass
class ExtractionResult:
    indicators: list[Indicator] = field(default_factory=list)
    # indicator value -> list of (1-based line number, line text)
    context: dict[str, list[tuple[int, str]]] = field(default_factory=dict)
    skipped_private: int = 0

    def count(self, kind: IndicatorType) -> int:
        return sum(1 for i in self.indicators if i.kind is kind)


def extract(
    text: str,
    kinds: Iterable[IndicatorType] = (
        IndicatorType.IP,
        IndicatorType.DOMAIN,
        IndicatorType.URL,
        IndicatorType.HASH,
    ),
    include_private: bool = False,
) -> ExtractionResult:
    """Extract unique IOCs from text, keeping the lines where each one appears."""
    wanted = set(kinds)
    result = ExtractionResult()
    seen: dict[str, Indicator] = {}
    private_seen: set[str] = set()

    def add(value: str, kind: IndicatorType, line_no: int, line: str) -> None:
        if value not in seen:
            seen[value] = Indicator(value, kind)
            result.indicators.append(seen[value])
        ctx = result.context.setdefault(value, [])
        if len(ctx) < MAX_CONTEXT_LINES and (not ctx or ctx[-1][0] != line_no):
            ctx.append((line_no, line.strip()[:400]))

    for line_no, original in enumerate(text.splitlines(), start=1):
        line = refang(original)
        # Remove matched spans so that, e.g., the host of a URL is not counted twice.
        for match in _URL_RE.finditer(line):
            if IndicatorType.URL in wanted:
                add(match.group(0).rstrip(".,;:"), IndicatorType.URL, line_no, original)
        line = _URL_RE.sub(" ", line)

        for match in _EMAIL_RE.finditer(line):
            if IndicatorType.EMAIL in wanted:
                add(match.group(0).lower(), IndicatorType.EMAIL, line_no, original)
        line = _EMAIL_RE.sub(" ", line)

        if IndicatorType.IP in wanted:
            for match in (*_IPV4_RE.finditer(line), *_IPV6_RE.finditer(line)):
                candidate = match.group(0)
                if not _is_ip(candidate):
                    continue
                normalised = str(ipaddress.ip_address(candidate))
                if include_private or is_public_ip(normalised):
                    add(normalised, IndicatorType.IP, line_no, original)
                elif normalised not in private_seen:
                    private_seen.add(normalised)
        line = _IPV4_RE.sub(" ", line)

        if IndicatorType.HASH in wanted:
            for match in _HASH_RE.finditer(line):
                add(match.group(0).lower(), IndicatorType.HASH, line_no, original)
        line = _HASH_RE.sub(" ", line)

        if IndicatorType.DOMAIN in wanted:
            for match in _DOMAIN_RE.finditer(line):
                candidate = match.group(0).lower()
                if _looks_like_domain(candidate):
                    add(candidate, IndicatorType.DOMAIN, line_no, original)

    result.skipped_private = len(private_seen)
    return result
