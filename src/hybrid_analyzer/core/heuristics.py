"""Offline detection heuristics run on a parsed capture.

They need no API key and no network access. Each heuristic is deliberately
simple and explainable; thresholds are module constants so they can be tuned.
"""

from __future__ import annotations

import math
import statistics
from collections import Counter, defaultdict
from itertools import pairwise

from .indicators import is_public_ip
from .models import Finding, Severity
from .pcap import COMMON_PORTS, PcapAnalysis

PORT_SCAN_MIN_PORTS = 15
HOST_SWEEP_MIN_HOSTS = 20
BEACON_MIN_CONNECTIONS = 6
BEACON_MAX_JITTER = 0.15  # coefficient of variation of the intervals
BEACON_MIN_INTERVAL = 5.0  # seconds; faster bursts are normal traffic
DGA_MIN_LABEL_LENGTH = 12
DGA_MIN_ENTROPY = 3.5
NXDOMAIN_MIN_NAMES = 10
LARGE_UPLOAD_BYTES = 20 * 1024 * 1024
CLEARTEXT_SERVICES = {21: "FTP", 23: "Telnet", 110: "POP3", 143: "IMAP", 512: "rexec", 513: "rlogin", 514: "rsh"}


def run_all(analysis: PcapAnalysis) -> list[Finding]:
    findings: list[Finding] = []
    for heuristic in (
        cleartext_credentials,
        port_scans,
        beaconing,
        cleartext_protocols,
        dga_domains,
        large_uploads,
        uncommon_ports,
    ):
        findings.extend(heuristic(analysis))
    return sorted(findings, key=lambda f: f.severity.rank, reverse=True)


def _label_entropy(label: str) -> float:
    counts = Counter(label)
    return -sum((n / len(label)) * math.log2(n / len(label)) for n in counts.values())


def _main_label(domain: str) -> str:
    """Longest label except the TLD (rough, but needs no public-suffix list)."""
    labels = domain.split(".")[:-1]
    return max(labels, key=len) if labels else ""


def _connection_starts(timestamps: list[float]) -> list[float]:
    """Collapse SYN retransmissions (within 1 s) into a single attempt."""
    starts: list[float] = []
    for ts in sorted(timestamps):
        if not starts or ts - starts[-1] > 1.0:
            starts.append(ts)
    return starts


def cleartext_credentials(analysis: PcapAnalysis) -> list[Finding]:
    grouped: dict[tuple[str, str, str], int] = Counter((c.src, c.dst, c.protocol) for c in analysis.credentials)
    return [
        Finding(
            Severity.HIGH,
            f"Credentials sent in clear text ({protocol})",
            f"{src} sent login credentials to {dst} without encryption ({count} time(s)). "
            "Anyone on the path can read them: rotate the password and switch to an encrypted protocol.",
            indicators=[dst],
        )
        for (src, dst, protocol), count in grouped.items()
    ]


def port_scans(analysis: PcapAnalysis) -> list[Finding]:
    ports_per_pair: dict[tuple[str, str], set[int]] = defaultdict(set)
    hosts_per_port: dict[tuple[str, int], set[str]] = defaultdict(set)
    for src, dst, dport in analysis.syn_events:
        ports_per_pair[(src, dst)].add(dport)
        hosts_per_port[(src, dport)].add(dst)

    findings = [
        Finding(
            Severity.HIGH,
            "Possible port scan",
            f"{src} tried to connect to {len(ports)} different TCP ports on {dst}.",
            indicators=[src, dst],
        )
        for (src, dst), ports in ports_per_pair.items()
        if len(ports) >= PORT_SCAN_MIN_PORTS
    ]
    findings += [
        Finding(
            Severity.MEDIUM,
            "Possible host sweep",
            f"{src} tried port {port} on {len(hosts)} different hosts.",
            indicators=[src],
        )
        for (src, port), hosts in hosts_per_port.items()
        if len(hosts) >= HOST_SWEEP_MIN_HOSTS
    ]
    return findings


def beaconing(analysis: PcapAnalysis) -> list[Finding]:
    findings = []
    for (src, dst, dport), timestamps in analysis.syn_events.items():
        starts = _connection_starts(timestamps)
        if len(starts) < BEACON_MIN_CONNECTIONS:
            continue
        intervals = [b - a for a, b in pairwise(starts)]
        mean = statistics.fmean(intervals)
        if mean < BEACON_MIN_INTERVAL:
            continue
        jitter = statistics.pstdev(intervals) / mean
        if jitter <= BEACON_MAX_JITTER:
            findings.append(
                Finding(
                    Severity.MEDIUM if is_public_ip(dst) else Severity.LOW,
                    "Periodic connections (possible C2 beaconing)",
                    f"{src} connected to {dst}:{dport} {len(starts)} times, every {mean:.1f}s "
                    f"(jitter {jitter:.0%}). Malware often checks in with its command server at fixed intervals; "
                    "software updaters and monitoring agents do too, so verify the destination.",
                    indicators=[dst],
                )
            )
    return findings


def cleartext_protocols(analysis: PcapAnalysis) -> list[Finding]:
    by_service: dict[str, set[str]] = defaultdict(set)
    for conv in analysis.conversations:
        if conv.proto == "TCP" and conv.dport in CLEARTEXT_SERVICES and conv.has_payload:
            by_service[CLEARTEXT_SERVICES[conv.dport]].add(conv.dst)
    findings = [
        Finding(
            Severity.MEDIUM,
            f"Unencrypted {service} sessions",
            f"{service} sends everything, including credentials, in clear text. "
            f"Servers: {', '.join(sorted(hosts)[:10])}.",
            indicators=sorted(hosts)[:20],
        )
        for service, hosts in by_service.items()
    ]
    http_hosts = sorted({r.host or r.dst for r in analysis.http_requests if is_public_ip(r.dst)})
    if http_hosts:
        findings.append(
            Finding(
                Severity.LOW,
                "Plain HTTP to external hosts",
                f"{len(http_hosts)} external host(s) contacted over unencrypted HTTP: {', '.join(http_hosts[:8])}.",
                indicators=http_hosts[:20],
            )
        )
    return findings


def dga_domains(analysis: PcapAnalysis) -> list[Finding]:
    findings = []
    candidates = []
    for domain in analysis.dns_queries:
        label = _main_label(domain)
        if len(label) >= DGA_MIN_LABEL_LENGTH and _label_entropy(label) >= DGA_MIN_ENTROPY:
            candidates.append(domain)
    if candidates:
        findings.append(
            Finding(
                Severity.MEDIUM if len(candidates) >= 5 else Severity.LOW,
                "Random-looking domain names (possible DGA)",
                f"{len(candidates)} queried domain(s) have long, high-entropy names, typical of domain-generation "
                "algorithms used by malware (but also of some CDNs and trackers).",
                indicators=sorted(candidates)[:20],
            )
        )
    if len(analysis.dns_nxdomain) >= NXDOMAIN_MIN_NAMES:
        findings.append(
            Finding(
                Severity.MEDIUM,
                "Many failed DNS lookups",
                f"{len(analysis.dns_nxdomain)} distinct names returned NXDOMAIN. A burst of failed lookups is a "
                "classic sign of DGA malware searching for its active server.",
                indicators=sorted(analysis.dns_nxdomain, key=analysis.dns_nxdomain.get, reverse=True)[:20],
            )
        )
    return findings


def large_uploads(analysis: PcapAnalysis) -> list[Finding]:
    sent: Counter = Counter()
    for conv in analysis.conversations:
        if not is_public_ip(conv.src) and is_public_ip(conv.dst):
            sent[(conv.src, conv.dst)] += conv.bytes_out
    return [
        Finding(
            Severity.MEDIUM,
            "Large upload to an external host",
            f"{src} sent {total / 1_048_576:.1f} MiB to {dst}. Check whether this transfer is expected "
            "(backup, cloud sync) or possible data exfiltration.",
            indicators=[dst],
        )
        for (src, dst), total in sent.most_common()
        if total >= LARGE_UPLOAD_BYTES
    ]


def uncommon_ports(analysis: PcapAnalysis) -> list[Finding]:
    hits: Counter = Counter()
    for conv in analysis.conversations:
        if (
            conv.proto == "TCP"
            and conv.dport is not None
            and conv.dport not in COMMON_PORTS
            and conv.dport < 49152
            and is_public_ip(conv.dst)
            and not is_public_ip(conv.src)
        ):
            hits[f"{conv.dst}:{conv.dport}"] += 1
    if not hits:
        return []
    top = [target for target, _ in hits.most_common(10)]
    return [
        Finding(
            Severity.LOW,
            "Outbound connections to uncommon ports",
            f"{len(hits)} external endpoint(s) on non-standard ports, e.g. {', '.join(top[:5])}. "
            "Often legitimate (games, VPNs, P2P) but also used by remote-access tools.",
            indicators=[t.rsplit(":", 1)[0] for t in top],
        )
    ]
