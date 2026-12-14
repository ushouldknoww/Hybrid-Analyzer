"""Offline PCAP/PCAP-NG parsing.

Packets are streamed (never loaded all at once) and aggregated into
conversations, DNS queries, TLS server names and HTTP requests. Payload
parsing for HTTP and TLS is done by hand: it is much faster than Scapy's TLS
layer and needs no extra dependency.
"""

from __future__ import annotations

import threading
from collections import Counter, defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from .indicators import is_public_ip
from .models import Indicator, IndicatorType

COMMON_PORTS = {
    20: "FTP-DATA",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    67: "DHCP",
    68: "DHCP",
    80: "HTTP",
    110: "POP3",
    123: "NTP",
    137: "NetBIOS",
    138: "NetBIOS",
    139: "NetBIOS",
    143: "IMAP",
    161: "SNMP",
    389: "LDAP",
    443: "HTTPS",
    445: "SMB",
    465: "SMTPS",
    514: "Syslog",
    587: "SMTP",
    636: "LDAPS",
    853: "DNS-over-TLS",
    993: "IMAPS",
    995: "POP3S",
    1194: "OpenVPN",
    1433: "MSSQL",
    1521: "Oracle",
    1900: "SSDP",
    3306: "MySQL",
    3389: "RDP",
    5222: "XMPP",
    5228: "Google Play",
    5353: "mDNS",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8080: "HTTP-alt",
    8443: "HTTPS-alt",
}

_HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"CONNECT ")
MAX_SYN_EVENTS = 5000
MAX_HTTP_REQUESTS = 5000


@dataclass
class Conversation:
    proto: str
    src: str
    sport: int | None
    dst: str
    dport: int | None
    packets: int = 0
    bytes_out: int = 0  # src -> dst (src = side that sent the first packet)
    bytes_in: int = 0
    first: float = 0.0
    last: float = 0.0
    has_payload: bool = False  # application data seen (not just a handshake or a scan probe)

    @property
    def bytes(self) -> int:
        return self.bytes_out + self.bytes_in

    @property
    def service(self) -> str:
        if self.dport in COMMON_PORTS:
            return COMMON_PORTS[self.dport]
        if self.sport in COMMON_PORTS:
            return COMMON_PORTS[self.sport]
        return ""


@dataclass
class HttpRequest:
    ts: float
    src: str
    dst: str
    method: str
    host: str
    path: str

    @property
    def url(self) -> str:
        return f"http://{self.host or self.dst}{self.path}"


@dataclass
class CleartextCredential:
    ts: float
    src: str
    dst: str
    protocol: str  # the secret itself is never stored


@dataclass
class PcapAnalysis:
    path: Path
    packets: int = 0
    total_bytes: int = 0
    start: float | None = None
    end: float | None = None
    conversations: list[Conversation] = field(default_factory=list)
    protocols: Counter = field(default_factory=Counter)
    dns_queries: Counter = field(default_factory=Counter)
    dns_nxdomain: Counter = field(default_factory=Counter)
    tls_sni: Counter = field(default_factory=Counter)
    http_requests: list[HttpRequest] = field(default_factory=list)
    credentials: list[CleartextCredential] = field(default_factory=list)
    # (src, dst, dport) -> timestamps of TCP connection attempts (SYN)
    syn_events: dict[tuple[str, str, int], list[float]] = field(default_factory=dict)

    @property
    def duration(self) -> float:
        if self.start is None or self.end is None:
            return 0.0
        return max(0.0, self.end - self.start)

    def public_hosts(self) -> set[str]:
        hosts = set()
        for conv in self.conversations:
            for ip in (conv.src, conv.dst):
                if is_public_ip(ip):
                    hosts.add(ip)
        return hosts

    def indicators(self) -> list[Indicator]:
        """IOCs worth a reputation lookup: public IPs, domains seen, HTTP URLs."""
        found: dict[str, Indicator] = {}
        for ip in sorted(self.public_hosts()):
            found[ip] = Indicator(ip, IndicatorType.IP)
        for domain in sorted(set(self.dns_queries) | set(self.tls_sni)):
            if "." in domain and not domain.endswith((".local", ".arpa", ".lan", ".home", ".internal")):
                found.setdefault(domain, Indicator(domain, IndicatorType.DOMAIN))
        for request in self.http_requests:
            if request.host and "." in request.host:
                found.setdefault(request.url, Indicator(request.url, IndicatorType.URL))
        return list(found.values())


def parse_tls_sni(payload: bytes) -> str | None:
    """Extract the server name from a TLS ClientHello, if the payload holds one."""
    try:
        if len(payload) < 43 or payload[0] != 0x16 or payload[5] != 0x01:
            return None
        pos = 9 + 2 + 32  # record(5) + handshake hdr(4) + version + random
        pos += 1 + payload[pos]  # session id
        pos += 2 + int.from_bytes(payload[pos : pos + 2], "big")  # cipher suites
        pos += 1 + payload[pos]  # compression methods
        end = pos + 2 + int.from_bytes(payload[pos : pos + 2], "big")
        pos += 2
        while pos + 4 <= min(end, len(payload)):
            ext_type = int.from_bytes(payload[pos : pos + 2], "big")
            ext_len = int.from_bytes(payload[pos + 2 : pos + 4], "big")
            pos += 4
            if ext_type == 0:  # server_name
                name_len = int.from_bytes(payload[pos + 3 : pos + 5], "big")
                name = payload[pos + 5 : pos + 5 + name_len]
                if payload[pos + 2] == 0 and len(name) == name_len:
                    return name.decode("ascii", errors="ignore").lower() or None
                return None
            pos += ext_len
    except IndexError:
        return None
    return None


def parse_http_request(payload: bytes) -> tuple[str, str, str, bool] | None:
    """Return (method, host, path, has_basic_auth) for an HTTP request payload."""
    if not payload.startswith(_HTTP_METHODS):
        return None
    head = payload.split(b"\r\n\r\n", 1)[0]
    lines = head.split(b"\r\n")
    parts = lines[0].split(b" ")
    if len(parts) < 3 or not parts[2].startswith(b"HTTP/"):
        return None
    host, basic_auth = "", False
    for line in lines[1:]:
        name, _, value = line.partition(b":")
        name = name.strip().lower()
        if name == b"host":
            host = value.strip().decode("ascii", errors="ignore").lower()
        elif name == b"authorization" and value.strip().lower().startswith(b"basic "):
            basic_auth = True
    path = parts[1].decode("ascii", errors="ignore")
    if path.startswith("http://"):  # proxy-style absolute URI
        path = "/" + path.split("/", 3)[-1] if path.count("/") >= 3 else "/"
    return parts[0].decode("ascii"), host, path, basic_auth


def _cleartext_login(dport: int, payload: bytes) -> str | None:
    if dport in (21, 110) and payload[:5].upper() == b"PASS ":
        return "FTP" if dport == 21 else "POP3"
    if dport == 143 and b" LOGIN " in payload[:200].upper():
        return "IMAP"
    return None


def analyze_pcap(
    path: str | Path,
    cancel: threading.Event | None = None,
    on_progress: Callable[[int, int, int], None] | None = None,
) -> PcapAnalysis | None:
    """Parse a capture file. Returns None if cancelled.

    ``on_progress(bytes_read, file_size, packets)`` is called every 2,000 packets.
    """
    # Scapy is slow to import; load it only when a capture is analysed.
    from scapy.layers.dns import DNS
    from scapy.layers.inet import ICMP, IP, TCP, UDP
    from scapy.layers.inet6 import IPv6
    from scapy.utils import PcapReader

    path = Path(path)
    file_size = path.stat().st_size
    analysis = PcapAnalysis(path=path)
    conversations: dict[tuple, Conversation] = {}
    syn_events: dict[tuple[str, str, int], list[float]] = defaultdict(list)

    with PcapReader(str(path)) as reader:
        for packet in reader:
            analysis.packets += 1
            if analysis.packets % 2000 == 0:
                if cancel is not None and cancel.is_set():
                    return None
                if on_progress:
                    position = getattr(getattr(reader, "f", None), "tell", lambda: 0)()
                    on_progress(position, file_size, analysis.packets)

            ts = float(packet.time)
            size = len(packet)
            analysis.total_bytes += size
            analysis.start = ts if analysis.start is None else min(analysis.start, ts)
            analysis.end = ts if analysis.end is None else max(analysis.end, ts)

            if packet.haslayer(IP):
                net = packet[IP]
            elif packet.haslayer(IPv6):
                net = packet[IPv6]
            else:
                analysis.protocols["Non-IP"] += 1
                continue
            src, dst = net.src, net.dst

            if packet.haslayer(TCP):
                layer, proto = packet[TCP], "TCP"
            elif packet.haslayer(UDP):
                layer, proto = packet[UDP], "UDP"
            else:
                layer, proto = None, "ICMP" if packet.haslayer(ICMP) else "Other"
            sport = int(layer.sport) if layer is not None else None
            dport = int(layer.dport) if layer is not None else None
            analysis.protocols[proto] += 1

            # Aggregate both directions into one conversation.
            key = (proto, src, sport, dst, dport)
            conv = conversations.get(key)
            outbound = True
            if conv is None:
                conv = conversations.get((proto, dst, dport, src, sport))
                outbound = False
            if conv is None:
                conv = Conversation(proto, src, sport, dst, dport, first=ts)
                conversations[key] = conv
                outbound = True
            conv.packets += 1
            conv.last = max(conv.last, ts)
            if outbound:
                conv.bytes_out += size
            else:
                conv.bytes_in += size

            if proto == "TCP":
                flags = int(layer.flags)
                if flags & 0x02 and not flags & 0x10:  # SYN without ACK = connection attempt
                    events = syn_events[(src, dst, dport)]
                    if len(events) < MAX_SYN_EVENTS:
                        events.append(ts)
                payload = bytes(layer.payload)
                if payload:
                    conv.has_payload = True
                    _inspect_tcp_payload(analysis, ts, src, dst, dport, payload)

            if packet.haslayer(DNS):
                _inspect_dns(analysis, packet[DNS])

    analysis.conversations = sorted(conversations.values(), key=lambda c: c.bytes, reverse=True)
    analysis.syn_events = dict(syn_events)
    if on_progress:
        on_progress(file_size, file_size, analysis.packets)
    return analysis


def _inspect_tcp_payload(analysis: PcapAnalysis, ts: float, src: str, dst: str, dport: int, payload: bytes) -> None:
    sni = parse_tls_sni(payload)
    if sni:
        analysis.tls_sni[sni] += 1
        return
    request = parse_http_request(payload)
    if request:
        method, host, path, basic_auth = request
        if len(analysis.http_requests) < MAX_HTTP_REQUESTS:
            analysis.http_requests.append(HttpRequest(ts, src, dst, method, host, path))
        if basic_auth:
            analysis.credentials.append(CleartextCredential(ts, src, dst, "HTTP Basic auth"))
        return
    protocol = _cleartext_login(dport, payload)
    if protocol:
        analysis.credentials.append(CleartextCredential(ts, src, dst, protocol))


def _inspect_dns(analysis: PcapAnalysis, dns) -> None:
    question = dns.qd
    # Scapy >= 2.6 returns a list-like field; older versions a single record.
    if isinstance(question, list):
        if not question:
            return
        record = question[0]
    elif question is None:
        return
    else:
        record = question
    qname = getattr(record, "qname", b"")
    name = (qname.decode("utf-8", errors="ignore") if isinstance(qname, bytes) else str(qname)).rstrip(".").lower()
    if not name:
        return
    if dns.qr == 0:
        analysis.dns_queries[name] += 1
    elif dns.rcode == 3:
        analysis.dns_nxdomain[name] += 1
