import hashlib
import os

from hybrid_analyzer.core.config import Settings, SettingsStore
from hybrid_analyzer.core.filescan import analyze_file, detect_type
from hybrid_analyzer.core.models import Severity
from hybrid_analyzer.core.report import export_indicators, human_bytes, pcap_markdown


def test_detect_type():
    assert detect_type(b"MZ\x90\x00") == "Windows executable (PE)"
    assert detect_type(b"%PDF-1.7") == "PDF document"
    assert detect_type(b"plain text") == "Text"
    assert detect_type(b"\xff\xfe\x00\x81") == "Unknown binary data"


def test_disguised_executable_is_flagged(tmp_path):
    payload = b"MZ" + b"\x00" * 100 + b"connect to http://update.badhost.example/payload\x00" + b"\x01" * 50
    path = tmp_path / "invoice.pdf"
    path.write_bytes(payload)
    report = analyze_file(path)
    assert report.sha256 == hashlib.sha256(payload).hexdigest()
    assert report.md5 == hashlib.md5(payload).hexdigest()
    assert report.file_type == "Windows executable (PE)"
    titles = {f.title: f.severity for f in report.findings}
    assert titles["Extension does not match content"] is Severity.HIGH
    assert "Executable with embedded network indicators" in titles
    assert "http://update.badhost.example/payload" in {i.value for i in report.indicators.indicators}


def test_strings_spanning_chunk_borders(tmp_path, monkeypatch):
    monkeypatch.setattr("hybrid_analyzer.core.filescan.CHUNK", 64)
    url = "https://split-across-chunks.example.com/very/long/path/to/resource"
    path = tmp_path / "blob.bin"
    path.write_bytes(b"\x00" * 40 + url.encode() + b"\x00" * 40)
    values = {i.value for i in analyze_file(path).indicators.indicators}
    assert url in values


def test_high_entropy(tmp_path):
    path = tmp_path / "random.bin"
    path.write_bytes(os.urandom(64 * 1024))
    report = analyze_file(path)
    assert report.entropy > 7.9
    assert any(f.title == "High entropy content" for f in report.findings)


def test_settings_store_keeps_secrets_out_of_the_file(tmp_path, monkeypatch):
    monkeypatch.setenv("VT_API_KEY", "from-env")
    store = SettingsStore(tmp_path / "settings.json", use_keyring=False)
    store.save(Settings(virustotal_key="secret", cache_ttl_days=3, openai_model="m"))
    assert "secret" not in (tmp_path / "settings.json").read_text()
    loaded = store.load()
    assert loaded.cache_ttl_days == 3 and loaded.openai_model == "m"
    assert loaded.virustotal_key == "from-env"


def test_settings_store_does_not_copy_environment_keys_to_the_keychain(tmp_path, monkeypatch):
    stored = {}

    class FakeKeyring:
        def get_password(self, service, name):
            return stored.get(name)

        def set_password(self, service, name, value):
            stored[name] = value

        def delete_password(self, service, name):
            stored.pop(name, None)

    monkeypatch.setenv("VT_API_KEY", "from-env")
    store = SettingsStore(tmp_path / "settings.json", use_keyring=False)
    store._keyring = FakeKeyring()
    settings = store.load()
    settings.abuseipdb_key = "typed"
    store.save(settings)
    assert stored == {"abuseipdb_key": "typed"}


def test_settings_store_ignores_corrupt_file(tmp_path):
    path = tmp_path / "settings.json"
    path.write_text("{not json")
    assert SettingsStore(path, use_keyring=False).load().cache_ttl_days == 7


def test_exports(tmp_path):
    from hybrid_analyzer.core.models import IndicatorType, Reputation, Verdict
    from hybrid_analyzer.core.pcap import PcapAnalysis

    reps = [Reputation("1.2.3.4", IndicatorType.IP, Verdict.MALICIOUS, vt_malicious=5, vt_total=90)]
    export_indicators(reps, tmp_path / "out.csv")
    export_indicators(reps, tmp_path / "out.json")
    assert "1.2.3.4,ip,malicious,5,90" in (tmp_path / "out.csv").read_text()
    assert '"verdict": "malicious"' in (tmp_path / "out.json").read_text()

    md = pcap_markdown(PcapAnalysis(path=tmp_path / "x.pcap"), [], reps, ai_report="All good.")
    assert "`1.2.3.4`" in md and "## AI triage" in md
    assert human_bytes(512) == "512 B" and human_bytes(3 * 1024 * 1024) == "3.0 MiB"
