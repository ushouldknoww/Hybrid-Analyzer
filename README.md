<div align="center">

<img src="docs/logo.png" width="84" alt="Hybrid Analyzer logo">

# Hybrid Analyzer

**A desktop threat-hunting workbench that combines offline network forensics, online threat intelligence and LLM-assisted triage.**

![Version](https://img.shields.io/badge/version-1.0-3B82F6)
![Python](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)
![Qt](https://img.shields.io/badge/UI-PySide6%20%28Qt%206%29-41CD52?logo=qt&logoColor=white)
![Tests](https://img.shields.io/badge/tests-49%20passing-10B981)
![License](https://img.shields.io/badge/license-MIT-blue)
[![CI](https://github.com/ushouldknoww/Hybrid-Analyzer/actions/workflows/ci.yml/badge.svg)](https://github.com/ushouldknoww/Hybrid-Analyzer/actions/workflows/ci.yml)

<img src="docs/screenshots/01-overview.png" width="900" alt="Overview dashboard">

</div>

---

## Why "hybrid"?

Most free tools do only one thing: either they parse traffic locally or they query a reputation service. Hybrid Analyzer chains three layers, each usable on its own:

| Layer | What it does | Needs |
|---|---|---|
| **1. Offline analysis** | Parses PCAP/PCAP-NG captures, log files and binaries locally. Explainable heuristics flag port scans, C2 beaconing, clear-text credentials, DGA domains and more. | Nothing. Works air-gapped. |
| **2. Threat intelligence** | Enriches every external IP, domain, URL and file hash with VirusTotal and AbuseIPDB, merged into a single verdict and cached locally. | Free API keys |
| **3. AI triage** | Sends a *summary* (never payloads) to an LLM that writes an analyst-style report with risk level and next steps. | OpenAI API key (optional) |

## Features

| Tool | Highlights |
|---|---|
| **Traffic Analysis** | Streams captures of any size; aggregates bidirectional conversations; extracts DNS queries, NXDOMAIN responses, **TLS SNI** (hand-written ClientHello parser) and HTTP requests; runs 7 offline heuristics; one-click reputation check; Markdown report export. |
| **IOC Hunter** | Paste logs, EDR alerts or a threat report: extracts IPv4/IPv6, domains, URLs and MD5/SHA-1/SHA-256, understands **defanged** notation (`hxxp://evil[.]com`), filters private/multicast/reserved ranges, shows the source lines where each IOC appears. |
| **File Inspector** | Static triage without executing anything: hashes, real file type from magic bytes, **disguised-extension detection** (`invoice.pdf` that is really a PE), Shannon entropy (packing), embedded URLs/IPs from strings, VirusTotal hash lookup. |
| **Credential Exposure** | Password check through Have I Been Pwned's **k-anonymity** API (only 5 hex chars of the SHA-1 leave the machine, response padding enabled) and batch account-breach lookup. |
| **Intel Cache** | Local SQLite store of every verdict with TTL, whitelist, search and filters, so API quota is never wasted twice. |

<table>
<tr>
<td><img src="docs/screenshots/02-traffic-findings.png" alt="Offline findings"></td>
<td><img src="docs/screenshots/03-traffic-reputation.png" alt="Reputation"></td>
</tr>
<tr>
<td><img src="docs/screenshots/05-ioc-hunter.png" alt="IOC Hunter"></td>
<td><img src="docs/screenshots/06-file-inspector.png" alt="File Inspector"></td>
</tr>
</table>

## Offline detection heuristics

All thresholds are constants in [`core/heuristics.py`](src/hybrid_analyzer/core/heuristics.py) and every finding explains *why* it fired, including common false positives.

| Heuristic | Logic | Severity |
|---|---|---|
| Clear-text credentials | HTTP `Authorization: Basic`, FTP/POP3 `PASS`, IMAP `LOGIN` (the secret itself is never stored) | High |
| Port scan / host sweep | ≥15 distinct ports on one host, or ≥20 hosts on one port, from TCP SYNs | High / Medium |
| C2 beaconing | ≥6 connection attempts to the same endpoint, mean interval ≥5 s, jitter (coefficient of variation) ≤15 % | Medium |
| Unencrypted protocols | Telnet, FTP, POP3, IMAP, r-services sessions that carried data; plain HTTP to external hosts | Medium / Low |
| DGA domains | Longest label ≥12 chars with Shannon entropy ≥3.5 bits; burst of ≥10 NXDOMAIN names | Medium |
| Large upload | ≥20 MiB from an internal to a single external host | Medium |
| Uncommon ports | Outbound TCP to external hosts on non-standard ports | Low |

Reputation verdicts: **malicious** if ≥3 VirusTotal engines or AbuseIPDB score ≥75; **suspicious** if 1-2 engines or score ≥25. A single engine hit is deliberately not called malicious, since popular files and domains often collect one false positive.

## Architecture

```mermaid
flowchart LR
    subgraph UI["ui/ (PySide6)"]
        Pages --> Workers["workers.py<br/>QThreadPool + signals"]
    end
    subgraph Core["core/ (no Qt imports)"]
        PCAP[pcap.py] --> Heur[heuristics.py]
        IOC[indicators.py]
        File[filescan.py]
        Enr[enrichment.py] --> Cache[(cache.py<br/>SQLite)]
        Report[report.py]
    end
    subgraph Services["services/"]
        VT[VirusTotal v3]
        AB[AbuseIPDB v2]
        HIBP[Have I Been Pwned]
        LLM[OpenAI]
    end
    Workers --> Core
    Enr --> VT & AB
    Pages -.-> HIBP & LLM
```

Design decisions worth noting:

- **Strict separation**: `core/` and `services/` never import Qt, so all analysis logic is unit-tested without a display.
- **Thread safety**: background jobs never touch widgets; they report through queued Qt signals. Each job can be cancelled, including while it waits for an API rate-limit window.
- **Quota-aware clients**: a sliding-window rate limiter (VirusTotal free tier: 4 req/min), one automatic retry on HTTP 429, and fatal errors (invalid key, daily quota) stop a batch instead of failing 500 times.
- **Secrets**: API keys live in the OS keychain (`keyring`: Windows Credential Manager, macOS Keychain, Secret Service), never in plain-text files. Environment variables override them.
- **Privacy**: files are never uploaded (only hashes), passwords never leave the machine, the AI report asks for consent and receives no payloads.

## Getting started

```bash
git clone https://github.com/ushouldknoww/Hybrid-Analyzer.git
cd Hybrid-Analyzer
python -m venv .venv && source .venv/bin/activate    # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
hybrid-analyzer                                      # or: python -m hybrid_analyzer
```

Try it without any API key: open **Traffic Analysis** and load `samples/demo.pcap`, a synthetic capture that triggers every heuristic except the large upload, which would need 20 MiB of traffic (regenerate it with `python scripts/make_demo_pcap.py`).

> The app only reads capture files, so it needs no administrator rights. Record traffic with Wireshark or `tcpdump -w capture.pcap`.

### API keys (all optional)

| Service | Used for | Free tier | Environment variable |
|---|---|---|---|
| [VirusTotal](https://www.virustotal.com/gui/join-us) | IPs, domains, URLs, file hashes | 4 req/min, 500/day | `VT_API_KEY` |
| [AbuseIPDB](https://www.abuseipdb.com/register) | IP abuse reports | 1,000 checks/day | `ABUSEIPDB_API_KEY` |
| [Have I Been Pwned](https://haveibeenpwned.com/API/Key) | Breached accounts | Paid (password check is free, no key) | `HIBP_API_KEY` |
| [OpenAI](https://platform.openai.com/api-keys) | AI triage report | Pay-as-you-go | `OPENAI_API_KEY` |

## Development

```bash
pytest            # 49 tests: parsers, heuristics, API clients (mocked), cache, GUI end-to-end (offscreen)
ruff check . && ruff format --check .
QT_QPA_PLATFORM=offscreen python scripts/ui_screenshots.py docs/screenshots   # regenerate screenshots
```

```
src/hybrid_analyzer/
├── core/          # GUI-independent logic: models, indicators, pcap, heuristics, filescan, cache, config, report
├── services/      # HTTP clients: virustotal, abuseipdb, hibp, llm + rate limiter
├── ui/            # PySide6: theme, widgets, workers, main window, pages/
└── assets/        # logo (SVG + Windows .ico) and bundled fonts (Inter, JetBrains Mono, SIL OFL)
tests/             # pytest suite, including an offscreen GUI test with real threads
scripts/           # demo capture generator, screenshot renderer
```

## Limitations and roadmap

- Heuristics run on a single capture; long-term baselining (e.g. beaconing across days) would need a time-series store.
- TLS SNI is read from the first ClientHello segment; Encrypted Client Hello (ECH) hides it by design.
- Possible next steps: JA3/JA4 TLS fingerprints, YARA rules in the File Inspector, STIX 2.1 export, a headless CLI mode for CI pipelines.

## Changelog

See [CHANGELOG.md](CHANGELOG.md). Current release: **version 1.0**.

## License

MIT. Bundled fonts are under the SIL Open Font License (see `assets/fonts/`).
