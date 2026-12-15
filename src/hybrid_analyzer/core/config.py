"""User settings.

Non-secret options live in a JSON file in the user config directory. API keys
are kept in the operating-system keychain (via ``keyring``) and never written
to disk in clear text. Environment variables override stored keys, which is
handy for CI and for shared machines.
"""

from __future__ import annotations

import json
import logging
import os
from dataclasses import asdict, dataclass, fields
from pathlib import Path

import platformdirs

log = logging.getLogger(__name__)

APP_DIR_NAME = "HybridAnalyzer"
_KEYRING_SERVICE = "hybrid-analyzer"

# setting name -> environment variable
SECRET_ENV = {
    "virustotal_key": "VT_API_KEY",
    "abuseipdb_key": "ABUSEIPDB_API_KEY",
    "hibp_key": "HIBP_API_KEY",
    "openai_key": "OPENAI_API_KEY",
}


def data_dir() -> Path:
    return Path(platformdirs.user_data_dir(APP_DIR_NAME, appauthor=False))


def config_dir() -> Path:
    return Path(platformdirs.user_config_dir(APP_DIR_NAME, appauthor=False))


@dataclass
class Settings:
    virustotal_key: str = ""
    abuseipdb_key: str = ""
    hibp_key: str = ""
    openai_key: str = ""
    openai_model: str = "gpt-5-mini"
    report_language: str = "English"
    vt_requests_per_minute: int = 4  # public VirusTotal API quota
    cache_ttl_days: int = 7
    ai_consent: bool = False  # user accepted sending IOCs to OpenAI

    def has(self, key_name: str) -> bool:
        return bool(getattr(self, key_name).strip())


class SettingsStore:
    def __init__(self, path: Path | None = None, use_keyring: bool = True):
        self.path = path or config_dir() / "settings.json"
        self._keyring = None
        if use_keyring:
            try:
                import keyring
                from keyring.backends.fail import Keyring as FailKeyring

                if not isinstance(keyring.get_keyring(), FailKeyring):
                    self._keyring = keyring
            except Exception:
                log.warning("No OS keychain available: API keys will be kept for this session only")

    @property
    def keychain_available(self) -> bool:
        return self._keyring is not None

    def load(self) -> Settings:
        settings = Settings()
        if self.path.exists():
            try:
                stored = json.loads(self.path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                log.warning("Ignoring unreadable settings file %s", self.path)
                stored = {}
            for f in fields(Settings):
                if f.name in stored and f.name not in SECRET_ENV:
                    default = getattr(settings, f.name)
                    try:
                        setattr(settings, f.name, type(default)(stored[f.name]))
                    except (TypeError, ValueError):
                        log.warning("Ignoring invalid value for setting %s", f.name)
        for name, env in SECRET_ENV.items():
            value = os.environ.get(env) or self._get_secret(name)
            setattr(settings, name, value or "")
        return settings

    def save(self, settings: Settings) -> None:
        public = {k: v for k, v in asdict(settings).items() if k not in SECRET_ENV}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(public, indent=2), encoding="utf-8")
        for name, env in SECRET_ENV.items():
            value = getattr(settings, name)
            # A key that comes from the environment is never copied into the keychain.
            if value and value == os.environ.get(env):
                continue
            self._set_secret(name, value)

    def _get_secret(self, name: str) -> str | None:
        if not self._keyring:
            return None
        try:
            return self._keyring.get_password(_KEYRING_SERVICE, name)
        except Exception:
            log.exception("Could not read %s from the keychain", name)
            return None

    def _set_secret(self, name: str, value: str) -> None:
        if not self._keyring:
            return
        try:
            if value:
                self._keyring.set_password(_KEYRING_SERVICE, name, value)
            elif self._keyring.get_password(_KEYRING_SERVICE, name) is not None:
                self._keyring.delete_password(_KEYRING_SERVICE, name)
        except Exception:
            log.exception("Could not write %s to the keychain", name)
