import pytest
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

import make_demo_pcap
from hybrid_analyzer.core import heuristics
from hybrid_analyzer.core.models import IndicatorType, Severity
from hybrid_analyzer.core.pcap import (
    Conversation,
    PcapAnalysis,
    analyze_pcap,
    parse_http_request,
    parse_tls_sni,
)
from make_demo_pcap import MAC_GATEWAY, MAC_HOST


@pytest.fixture(scope="module")
def demo(tmp_path_factory):
    path = tmp_path_factory.mktemp("pcap") / "demo.pcap"
    wrpcap(str(path), make_demo_pcap.build())
    return analyze_pcap(path)


def eth():
    # Fixed addresses: an empty Ether() makes scapy send ARP requests when the file is written.
    return Ether(src=MAC_HOST, dst=MAC_GATEWAY)


def titles(findings):
    return {f.title for f in findings}


def test_tls_sni_parser():
    assert parse_tls_sni(make_demo_pcap.client_hello("Api.GitHub.com")) == "api.github.com"
    assert parse_tls_sni(b"\x16\x03\x01\x00") is None
    assert parse_tls_sni(b"GET / HTTP/1.1\r\n") is None
    # Truncated hello must not raise.
    assert parse_tls_sni(make_demo_pcap.client_hello("example.com")[:60]) is None


def test_http_parser_detects_basic_auth():
    method, host, path, basic = parse_http_request(
        b"POST /login HTTP/1.1\r\nHost: Example.org\r\nAuthorization: Basic dTpw\r\n\r\nbody"
    )
    assert (method, host, path, basic) == ("POST", "example.org", "/login", True)
    assert parse_http_request(b"HELLO world") is None


def test_demo_capture_is_parsed(demo):
    assert demo.packets > 100
    assert set(demo.tls_sni) == {"github.com", "api.github.com", "www.cloudflare.com"}
    assert len(demo.dns_nxdomain) == 12
    assert {c.protocol for c in demo.credentials} == {"HTTP Basic auth", "FTP"}
    kinds = {i.kind for i in demo.indicators()}
    assert kinds == {IndicatorType.IP, IndicatorType.DOMAIN, IndicatorType.URL}
    assert all(not v.value.startswith("192.168.") for v in demo.indicators())


def test_demo_capture_triggers_every_offline_heuristic(demo):
    found = titles(heuristics.run_all(demo))
    for expected in (
        "Credentials sent in clear text (FTP)",
        "Credentials sent in clear text (HTTP Basic auth)",
        "Possible port scan",
        "Periodic connections (possible C2 beaconing)",
        "Unencrypted Telnet sessions",
        "Random-looking domain names (possible DGA)",
        "Many failed DNS lookups",
        "Plain HTTP to external hosts",
        "Outbound connections to uncommon ports",
    ):
        assert expected in found, expected


def test_scan_probes_are_not_reported_as_cleartext_sessions(demo):
    # The port scan touched 110/143, but no POP3/IMAP data was exchanged.
    found = titles(heuristics.run_all(demo))
    assert "Unencrypted POP3 sessions" not in found
    assert "Unencrypted IMAP sessions" not in found


def test_findings_are_sorted_by_severity(demo):
    ranks = [f.severity.rank for f in heuristics.run_all(demo)]
    assert ranks == sorted(ranks, reverse=True)


def test_irregular_connections_are_not_beaconing():
    analysis = PcapAnalysis(path=None)
    analysis.syn_events[("10.0.0.2", "1.1.1.1", 443)] = [0, 10, 70, 75, 200, 230, 400]
    assert heuristics.beaconing(analysis) == []


def test_large_upload_detection():
    analysis = PcapAnalysis(path=None)
    conv = Conversation("TCP", "10.0.0.2", 50000, "8.8.8.8", 443, bytes_out=30 * 1024 * 1024)
    analysis.conversations = [conv]
    findings = heuristics.large_uploads(analysis)
    assert len(findings) == 1 and findings[0].severity is Severity.MEDIUM


def test_bidirectional_traffic_is_one_conversation(tmp_path):
    packets = []
    for i in range(3):
        a = eth() / IP(src="10.0.0.2", dst="1.1.1.1") / UDP(sport=5555, dport=53) / DNS(qd=DNSQR(qname="a.example"))
        b = (
            eth()
            / IP(src="1.1.1.1", dst="10.0.0.2")
            / UDP(sport=53, dport=5555)
            / DNS(qr=1, qd=DNSQR(qname="a.example"))
        )
        a.time, b.time = float(i), i + 0.5
        packets += [a, b]
    tcp = eth() / IP(src="10.0.0.2", dst="1.1.1.1") / TCP(sport=1234, dport=443, flags="PA") / Raw(b"x" * 10)
    tcp.time = 5.0
    packets.append(tcp)
    path = tmp_path / "small.pcap"
    wrpcap(str(path), packets)

    result = analyze_pcap(path)
    udp = [c for c in result.conversations if c.proto == "UDP"]
    assert len(udp) == 1 and udp[0].packets == 6 and udp[0].bytes_in > 0
    assert result.dns_queries["a.example"] == 3
    assert result.duration == 5.0
