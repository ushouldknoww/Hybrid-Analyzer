"""Generate a synthetic capture that triggers every offline heuristic.

Usage:  python scripts/make_demo_pcap.py [output.pcap]

All traffic is fabricated. External addresses are well-known public services
(Google/Cloudflare DNS, GitHub) plus scanme.nmap.org, a host the Nmap project
explicitly provides for testing.
"""

from __future__ import annotations

import base64
import random
import struct
import sys

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

WORKSTATION = "192.168.1.23"
ATTACKER = "192.168.1.66"
ROUTER = "192.168.1.1"
NAS = "192.168.1.10"
DNS_SERVER = "8.8.8.8"
GITHUB = "140.82.121.4"
CLOUDFLARE = "104.16.132.229"
TEST_SITE = "44.228.249.3"  # testphp.vulnweb.com (Acunetix test site)
SCANME = "45.33.32.156"  # scanme.nmap.org


def client_hello(server_name: str) -> bytes:
    """Minimal TLS 1.2 ClientHello carrying an SNI extension."""
    name = server_name.encode()
    sni = struct.pack("!HBH", len(name) + 3, 0, len(name)) + name
    extensions = struct.pack("!HH", 0, len(sni)) + sni
    body = (
        b"\x03\x03"
        + bytes(32)  # version + random
        + b"\x00"  # session id
        + b"\x00\x02\x13\x01"  # one cipher suite
        + b"\x01\x00"  # null compression
        + struct.pack("!H", len(extensions))
        + extensions
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


# Fixed, locally administered addresses. With Ether() left empty, scapy resolves the MAC of every
# packet when it writes the file, which sends ARP requests on the real network and waits for each.
MAC_HOST = "02:00:00:00:00:01"
MAC_GATEWAY = "02:00:00:00:00:02"


class Capture:
    def __init__(self, start: float = 1_765_700_000.0):
        self.packets = []
        self.t = start
        self.sport = 50000

    def add(self, pkt, at: float | None = None):
        pkt = Ether(src=MAC_HOST, dst=MAC_GATEWAY) / pkt
        pkt.time = self.t if at is None else at
        self.packets.append(pkt)
        if at is None:
            self.t += 0.01

    def tcp_session(self, src, dst, dport, payload: bytes = b"", at: float | None = None, reply: bytes = b"OK"):
        self.sport += 1
        sport = self.sport
        base = self.t if at is None else at
        self.add(IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags="S"), base)
        self.add(IP(src=dst, dst=src) / TCP(sport=dport, dport=sport, flags="SA"), base + 0.02)
        self.add(IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags="A"), base + 0.04)
        if payload:
            self.add(IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags="PA") / Raw(payload), base + 0.05)
            self.add(IP(src=dst, dst=src) / TCP(sport=dport, dport=sport, flags="PA") / Raw(reply), base + 0.09)
        self.add(IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags="FA"), base + 0.12)
        if at is None:
            self.t = base + 0.2

    def dns(self, name: str, nxdomain: bool = False):
        self.sport += 1
        query = DNS(id=self.sport & 0xFFFF, rd=1, qd=DNSQR(qname=name))
        self.add(IP(src=WORKSTATION, dst=DNS_SERVER) / UDP(sport=self.sport, dport=53) / query)
        answer = DNS(id=self.sport & 0xFFFF, qr=1, rd=1, ra=1, rcode=3 if nxdomain else 0, qd=DNSQR(qname=name))
        self.add(IP(src=DNS_SERVER, dst=WORKSTATION) / UDP(sport=53, dport=self.sport) / answer)


def build() -> list:
    rng = random.Random(7)
    cap = Capture()

    # Normal browsing.
    for name, ip in (("github.com", GITHUB), ("api.github.com", GITHUB), ("www.cloudflare.com", CLOUDFLARE)):
        cap.dns(name)
        cap.tcp_session(WORKSTATION, ip, 443, client_hello(name), reply=bytes(rng.getrandbits(8) for _ in range(900)))

    # Plain HTTP with Basic authentication to a public test site.
    cap.dns("testphp.vulnweb.com")
    auth = base64.b64encode(b"demo:demo").decode()
    cap.tcp_session(
        WORKSTATION,
        TEST_SITE,
        80,
        f"GET /login.php HTTP/1.1\r\nHost: testphp.vulnweb.com\r\nAuthorization: Basic {auth}\r\n\r\n".encode(),
        reply=b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
    )

    # FTP login and Telnet to devices on the LAN.
    cap.tcp_session(WORKSTATION, NAS, 21, b"PASS hunter2\r\n", reply=b"230 Login successful.\r\n")
    cap.tcp_session(WORKSTATION, ROUTER, 23, b"admin\r\n", reply=b"Password: ")

    # DGA-like lookups, most of them failing.
    for _ in range(12):
        label = "".join(rng.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(16))
        cap.dns(f"{label}.com", nxdomain=True)

    # Beaconing: the workstation checks in every 60 s (+-1 s) on port 4444.
    start = cap.t
    for i in range(10):
        cap.tcp_session(WORKSTATION, SCANME, 4444, b"\x00\x01beacon", at=start + i * 60 + rng.uniform(-1, 1))

    # Port scan of the router from another LAN host.
    scan_start = start + 5
    for offset, port in enumerate(
        (21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 3306, 3389, 5900, 8080, 8443)
    ):
        cap.add(
            IP(src=ATTACKER, dst=ROUTER) / TCP(sport=40000 + offset, dport=port, flags="S"), scan_start + offset * 0.01
        )
        cap.add(
            IP(src=ROUTER, dst=ATTACKER) / TCP(sport=port, dport=40000 + offset, flags="RA"),
            scan_start + offset * 0.01 + 0.001,
        )

    return sorted(cap.packets, key=lambda p: p.time)


if __name__ == "__main__":
    output = sys.argv[1] if len(sys.argv) > 1 else "demo.pcap"
    wrpcap(output, build())
    print(f"Wrote {output}")
