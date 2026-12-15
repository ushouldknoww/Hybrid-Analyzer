# Changelog

## 1.0 — first release

First public release, rebuilt from an early CustomTkinter prototype.

### Architecture
- Analysis logic moved to `core/` and `services/`, with no GUI imports, covered by 49 tests.
- New PySide6 (Qt 6) interface replacing CustomTkinter: one window with sidebar navigation instead of
  destroying and recreating windows (which nested Tk main loops on every "back to menu").
- Background work runs in a thread pool and reports through queued Qt signals; the prototype updated
  Tkinter widgets directly from worker threads, which is not thread-safe.
- One VirusTotal client instead of two diverging implementations; duplicated port tables, whitelist
  dialogs and status logic removed.
- Data and settings live in the user's data/config directories instead of the current working
  directory; API keys are stored in the OS keychain.

### New
- File Inspector (hashes, magic-byte type, disguised extensions, entropy, embedded IOCs).
- AbuseIPDB enrichment and merged verdicts; Have I Been Pwned (k-anonymity passwords, account breaches).
- Seven offline PCAP heuristics; TLS SNI and HTTP extraction; IPv6 support.
- IOC extraction with defanged notation, IPv6 and hashes; context lines per indicator.
- Intel Cache with TTL, whitelist, search; dashboard; CSV/JSON/Markdown export; demo capture generator.

### Fixed (bugs present in the prototype)
- VirusTotal graph link was `https.www.virustotal.com/...` (missing `://`), so the button did nothing.
- Breach worker: the error lambda referenced the exception variable after the `except` block had ended
  (`NameError` instead of the error message); `total_terms` was used in `finally` before assignment.
- `except JSONDecodeError` after `except RequestException` was unreachable (it is a subclass).
- Indicators queued by the PCAP analyzer showed as "From DB" with empty values in the IP analyzer and
  were never scanned.
- One flow record was stored per packet (memory grew with capture size); flows are now aggregated.
- Multicast/broadcast addresses (mDNS, SSDP) were sent to VirusTotal, wasting quota.
- Network requests had no timeout; a stalled connection froze the scan forever.
- Saving the settings copied API keys taken from environment variables into the OS keychain, so
  they stayed stored after the variable was removed.
- The demo capture generator and the tests built Ethernet frames without MAC addresses: scapy then
  sent ARP requests on the real network while writing the file, and on Windows the tests hung.
- `iconbitmap("icon.ico")` crashed on Linux/macOS and when started outside the project folder.
- Every number in a log line was treated as a port; the IOC context now shows the real source lines.
