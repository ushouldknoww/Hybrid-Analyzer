import hashlib

import pytest
import requests

from hybrid_analyzer.core.models import Indicator, IndicatorType
from hybrid_analyzer.services import hibp, virustotal
from hybrid_analyzer.services.abuseipdb import AbuseIPDBClient
from hybrid_analyzer.services.http import AuthError, QuotaError, RateLimiter, ServiceError


class FakeResponse:
    def __init__(self, status, payload=None, text="", headers=None):
        self.status_code = status
        self._payload = payload
        self.text = text
        self.headers = headers or {}
        self.content = b"x" if payload is not None or text else b""

    def json(self):
        if self._payload is None:
            raise ValueError("no json")
        return self._payload


class FakeSession:
    def __init__(self, *responses):
        self.responses = list(responses)
        self.requests = []
        self.headers = {}

    def get(self, url, headers=None, params=None, timeout=None):
        self.requests.append((url, headers, params))
        response = self.responses.pop(0)
        if isinstance(response, Exception):
            raise response
        return response


VT_OK = {
    "data": {
        "attributes": {
            "last_analysis_stats": {"malicious": 7, "suspicious": 1, "harmless": 60, "undetected": 20},
            "reputation": -42,
            "country": "NL",
            "as_owner": "Example AS",
            "tags": ["c2"],
        }
    }
}


def test_virustotal_lookup_parses_stats():
    session = FakeSession(FakeResponse(200, VT_OK))
    client = virustotal.VirusTotalClient("key", requests_per_minute=100, session=session)
    result = client.lookup(Indicator("1.2.3.4", IndicatorType.IP))
    assert (result.malicious, result.suspicious, result.total) == (7, 1, 88)
    assert result.owner == "Example AS"
    url, headers, _ = session.requests[0]
    assert url.endswith("/ip_addresses/1.2.3.4") and headers["x-apikey"] == "key"


def test_virustotal_url_id_is_unpadded_base64():
    session = FakeSession(FakeResponse(404, {"error": {}}))
    client = virustotal.VirusTotalClient("key", requests_per_minute=100, session=session)
    assert client.lookup(Indicator("http://a.b/", IndicatorType.URL)) is None
    assert session.requests[0][0].endswith("/urls/aHR0cDovL2EuYi8")


@pytest.mark.parametrize(("status", "error"), [(401, AuthError), (403, AuthError), (500, ServiceError)])
def test_virustotal_errors(status, error):
    client = virustotal.VirusTotalClient("key", 100, session=FakeSession(FakeResponse(status, {})))
    with pytest.raises(error):
        client.lookup(Indicator("x.com", IndicatorType.DOMAIN))


def test_virustotal_quota_after_retry(monkeypatch):
    monkeypatch.setattr(virustotal, "wait", lambda seconds, cancel: None)
    session = FakeSession(FakeResponse(429, {}), FakeResponse(429, {}))
    client = virustotal.VirusTotalClient("key", 100, session=session)
    with pytest.raises(QuotaError):
        client.lookup(Indicator("x.com", IndicatorType.DOMAIN))
    assert len(session.requests) == 2


def test_network_errors_become_service_errors():
    session = FakeSession(requests.ConnectionError("boom"))
    client = virustotal.VirusTotalClient("key", 100, session=session)
    with pytest.raises(ServiceError) as info:
        client.lookup(Indicator("x.com", IndicatorType.DOMAIN))
    assert not info.value.fatal


def test_gui_links():
    assert virustotal.gui_link(Indicator("1.2.3.4", IndicatorType.IP)).endswith("/gui/ip-address/1.2.3.4")
    assert virustotal.gui_link(Indicator("http://x/?a=b", IndicatorType.URL)).endswith(
        "/search/http%3A%2F%2Fx%2F%3Fa%3Db"
    )


def test_abuseipdb_check():
    payload = {
        "data": {
            "abuseConfidenceScore": 100,
            "totalReports": 12,
            "countryCode": "CN",
            "isp": "ISP",
            "usageType": "Data Center/Web Hosting/Transit",
            "isTor": False,
        }
    }
    session = FakeSession(FakeResponse(200, payload))
    result = AbuseIPDBClient("key", session=session).check("1.2.3.4")
    assert result.score == 100 and result.reports == 12
    assert session.requests[0][2] == {"ipAddress": "1.2.3.4", "maxAgeInDays": 90}


def test_pwned_password_uses_k_anonymity():
    digest = hashlib.sha1(b"password").hexdigest().upper()
    body = f"0018A45C4D1DEF81644B54AB7F969B88D65:0\r\n{digest[5:]}:9545824\r\n"
    session = FakeSession(FakeResponse(200, text=body))
    assert hibp.password_exposure("password", session=session) == 9545824
    url = session.requests[0][0]
    assert url.endswith("/range/" + digest[:5])
    assert digest[5:] not in url


def test_pwned_password_not_found():
    session = FakeSession(FakeResponse(200, text="00000000000000000000000000000000000:0\r\n"))
    assert hibp.password_exposure("a-very-unlikely-passphrase", session=session) == 0


def test_hibp_breaches():
    payload = [
        {
            "Name": "Adobe",
            "Title": "Adobe",
            "Domain": "adobe.com",
            "BreachDate": "2013-10-04",
            "PwnCount": 152445165,
            "DataClasses": ["Email addresses", "Passwords"],
            "IsVerified": True,
        }
    ]
    session = FakeSession(FakeResponse(200, payload), FakeResponse(404))
    client = hibp.HIBPClient("key", requests_per_minute=100, session=session)
    breaches = client.breaches("test@example.com")
    assert breaches[0].title == "Adobe" and "Passwords" in breaches[0].data_classes
    assert session.requests[0][0].endswith("/breachedaccount/test%40example.com")
    assert client.breaches("clean@example.com") == []


def test_rate_limiter_waits(monkeypatch):
    waits = []
    monkeypatch.setattr("hybrid_analyzer.services.http.wait", lambda s, c: waits.append(s))
    clock = iter([0.0, 0.1, 0.2, 61.0])
    monkeypatch.setattr("hybrid_analyzer.services.http.time.monotonic", lambda: next(clock))
    limiter = RateLimiter(2, 60)
    limiter.acquire()
    limiter.acquire()
    limiter.acquire()  # third call must wait for the window
    assert len(waits) == 1 and 59 < waits[0] <= 60.1
