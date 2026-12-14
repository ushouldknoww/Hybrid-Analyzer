"""Application-wide state shared by the pages."""

from __future__ import annotations

from PySide6.QtCore import QObject, Signal

from ..core.cache import Cache
from ..core.config import Settings, SettingsStore
from ..core.enrichment import Enricher
from ..services.abuseipdb import AbuseIPDBClient
from ..services.virustotal import VirusTotalClient

SERVICES = (
    ("virustotal_key", "VirusTotal", "IPs, domains, URLs, file hashes", "https://www.virustotal.com/gui/join-us"),
    ("abuseipdb_key", "AbuseIPDB", "IP abuse reports", "https://www.abuseipdb.com/register"),
    ("hibp_key", "Have I Been Pwned", "Breached accounts", "https://haveibeenpwned.com/API/Key"),
    ("openai_key", "OpenAI", "AI triage reports", "https://platform.openai.com/api-keys"),
)


class AppContext(QObject):
    settings_changed = Signal()
    cache_changed = Signal()
    navigate = Signal(str)  # page key
    status = Signal(str)  # transient status-bar message
    send_to_ioc_hunter = Signal(str)  # text to load into the IOC Hunter

    def __init__(self, cache: Cache, store: SettingsStore):
        super().__init__()
        self.cache = cache
        self.store = store
        self.settings: Settings = store.load()

    def save_settings(self, settings: Settings) -> None:
        self.store.save(settings)
        self.settings = settings
        self.settings_changed.emit()

    def make_enricher(self) -> Enricher:
        s = self.settings
        vt = VirusTotalClient(s.virustotal_key, s.vt_requests_per_minute) if s.has("virustotal_key") else None
        abuse = AbuseIPDBClient(s.abuseipdb_key) if s.has("abuseipdb_key") else None
        return Enricher(self.cache, vt=vt, abuse=abuse, ttl_days=s.cache_ttl_days)

    def has_reputation_service(self) -> bool:
        return self.settings.has("virustotal_key") or self.settings.has("abuseipdb_key")
