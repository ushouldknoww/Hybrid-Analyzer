from hybrid_analyzer.core.indicators import defang, extract, is_public_ip, refang
from hybrid_analyzer.core.models import IndicatorType


def test_refang_and_defang_round_trip():
    assert refang("hxxps://evil[.]example[.]com/a") == "https://evil.example.com/a"
    assert refang("user[at]mail(.)com") == "user@mail.com"
    assert refang(defang("http://bad.example.org/x")) == "http://bad.example.org/x"


def test_public_ip_filter_excludes_non_routable():
    assert is_public_ip("8.8.8.8")
    assert is_public_ip("2606:4700:4700::1111")
    for address in (
        "10.0.0.1",
        "192.168.1.1",
        "127.0.0.1",
        "224.0.0.251",
        "239.255.255.250",
        "255.255.255.255",
        "169.254.1.1",
        "::1",
        "not-an-ip",
    ):
        assert not is_public_ip(address), address


def test_extract_handles_each_indicator_type():
    text = "8.8.8.8 Example.COM hxxp://evil[.]com/x d41d8cd98f00b204e9800998ecf8427e report.pdf hello"
    found = {i.value: i.kind for i in extract(text).indicators}
    assert found == {
        "8.8.8.8": IndicatorType.IP,
        "example.com": IndicatorType.DOMAIN,
        "http://evil.com/x": IndicatorType.URL,
        "d41d8cd98f00b204e9800998ecf8427e": IndicatorType.HASH,
    }
    emails = extract("contact someone@example.com", kinds=(IndicatorType.EMAIL,)).indicators
    assert [e.value for e in emails] == ["someone@example.com"]


def test_extract_from_log_lines():
    text = "\n".join(
        [
            "2026-01-01 10:00:01 ALLOW 192.168.1.5:51515 -> 8.8.8.8:53 udp",
            "2026-01-01 10:00:02 GET hxxp://malware[.]example[.]net/payload.exe from 203.0.113.9",
            "dropped file sha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 by setup.exe",
            "version 1.2.3.4.5 should not be an IP; neither should 999.1.1.1",
            "resolved cdn.example.org to 2606:4700:4700::1111 at 10:20:30",
            "repeat 8.8.8.8",
        ]
    )
    result = extract(text)
    values = {i.value: i.kind for i in result.indicators}

    assert values["8.8.8.8"] is IndicatorType.IP
    assert values["http://malware.example.net/payload.exe"] is IndicatorType.URL
    assert values["e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"] is IndicatorType.HASH
    assert values["cdn.example.org"] is IndicatorType.DOMAIN
    assert values["2606:4700:4700::1111"] is IndicatorType.IP
    # Private addresses, documentation ranges, versions and file names are skipped.
    for absent in ("192.168.1.5", "203.0.113.9", "1.2.3.4", "999.1.1.1", "setup.exe", "malware.example.net"):
        assert absent not in values, absent
    assert result.skipped_private >= 2
    assert [n for n, _ in result.context["8.8.8.8"]] == [1, 6]


def test_extract_can_include_private_addresses():
    result = extract("10.1.2.3 talked to 8.8.4.4", include_private=True)
    assert {i.value for i in result.indicators} == {"10.1.2.3", "8.8.4.4"}
