"""Static file triage: hashes, real file type, entropy and embedded indicators.

The file is only read, never executed.
"""

from __future__ import annotations

import hashlib
import math
import re
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from .indicators import ExtractionResult, extract
from .models import Finding, IndicatorType, Severity

CHUNK = 1 << 20
STRINGS_LIMIT = 64 * CHUNK  # only the first 64 MiB are scanned for strings
_PRINTABLE_RUN = re.compile(rb"[\x20-\x7e]{6,}")
_TRAILING_RUN = re.compile(rb"[\x20-\x7e]+\Z")

# (magic bytes, offset, description, extensions that legitimately carry it)
_SIGNATURES: tuple[tuple[bytes, int, str, frozenset[str]], ...] = (
    (b"MZ", 0, "Windows executable (PE)", frozenset({"exe", "dll", "sys", "scr", "cpl", "ocx", "com", "efi"})),
    (b"\x7fELF", 0, "Linux executable (ELF)", frozenset({"", "so", "elf", "bin", "o", "ko"})),
    (b"\xcf\xfa\xed\xfe", 0, "macOS executable (Mach-O)", frozenset({"", "dylib", "bundle"})),
    (b"\xca\xfe\xba\xbe", 0, "Mach-O universal binary / Java class", frozenset({"", "class", "dylib"})),
    (b"%PDF", 0, "PDF document", frozenset({"pdf"})),
    (
        b"PK\x03\x04",
        0,
        "ZIP container (also Office/JAR/APK)",
        frozenset({"zip", "docx", "xlsx", "pptx", "jar", "apk", "odt", "ods", "epub", "docm", "xlsm", "pptm", "whl"}),
    ),
    (
        b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",
        0,
        "OLE2 compound file (legacy Office/MSI)",
        frozenset({"doc", "xls", "ppt", "msi", "msg", "vsd"}),
    ),
    (b"Rar!\x1a\x07", 0, "RAR archive", frozenset({"rar"})),
    (b"7z\xbc\xaf\x27\x1c", 0, "7-Zip archive", frozenset({"7z"})),
    (b"\x1f\x8b", 0, "GZIP archive", frozenset({"gz", "tgz"})),
    (b"\x89PNG\r\n\x1a\n", 0, "PNG image", frozenset({"png"})),
    (b"\xff\xd8\xff", 0, "JPEG image", frozenset({"jpg", "jpeg"})),
    (b"GIF8", 0, "GIF image", frozenset({"gif"})),
    (b"{\\rtf", 0, "RTF document", frozenset({"rtf", "doc"})),
    (b"#!", 0, "Script with interpreter line", frozenset({"", "sh", "py", "pl", "rb", "bash"})),
    (b"\xd4\xc3\xb2\xa1", 0, "PCAP capture", frozenset({"pcap", "cap"})),
    (b"\x0a\x0d\x0d\x0a", 0, "PCAP-NG capture", frozenset({"pcapng", "pcap"})),
)
_EXECUTABLE_TYPES = {"Windows executable (PE)", "Linux executable (ELF)", "macOS executable (Mach-O)"}


@dataclass
class FileReport:
    path: Path
    size: int
    md5: str
    sha1: str
    sha256: str
    file_type: str
    entropy: float
    strings_scanned: int
    indicators: ExtractionResult
    findings: list[Finding] = field(default_factory=list)


def shannon_entropy(counts: list[int], total: int) -> float:
    if total == 0:
        return 0.0
    return -sum((c / total) * math.log2(c / total) for c in counts if c)


def detect_type(header: bytes) -> str:
    for magic, offset, description, _ in _SIGNATURES:
        if header[offset : offset + len(magic)] == magic:
            return description
    try:
        header.decode("utf-8")
    except UnicodeDecodeError:
        return "Unknown binary data"
    return "Text"


def _expected_extensions(file_type: str) -> frozenset[str] | None:
    for _, _, description, extensions in _SIGNATURES:
        if description == file_type:
            return extensions
    return None


def analyze_file(
    path: str | Path,
    cancel: threading.Event | None = None,
    on_progress: Callable[[int, int], None] | None = None,
) -> FileReport | None:
    """Hash and inspect a file. Returns None if cancelled."""
    path = Path(path)
    size = path.stat().st_size
    md5, sha1, sha256 = hashlib.md5(), hashlib.sha1(), hashlib.sha256()
    byte_counts = [0] * 256
    strings: list[str] = []
    header = b""
    done = 0
    tail = b""

    with path.open("rb") as handle:
        while chunk := handle.read(CHUNK):
            if cancel is not None and cancel.is_set():
                return None
            if not header:
                header = chunk[:64]
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
            for value, count in enumerate(_byte_histogram(chunk)):
                byte_counts[value] += count
            if done < STRINGS_LIMIT:
                data = tail + chunk
                # A printable run touching the end of the chunk may continue in the
                # next one: carry it over instead of cutting the string in two.
                trailing = _TRAILING_RUN.search(data)
                cut = trailing.start() if trailing else len(data)
                strings.extend(m.decode("ascii") for m in _PRINTABLE_RUN.findall(data, 0, cut))
                tail = data[cut:][-4096:]
            done += len(chunk)
            if on_progress:
                on_progress(done, size)
    strings.extend(m.decode("ascii") for m in _PRINTABLE_RUN.findall(tail))

    file_type = detect_type(header)
    entropy = shannon_entropy(byte_counts, size)
    indicators = extract(
        "\n".join(strings),
        kinds=(IndicatorType.IP, IndicatorType.DOMAIN, IndicatorType.URL, IndicatorType.EMAIL),
    )
    report = FileReport(
        path=path,
        size=size,
        md5=md5.hexdigest(),
        sha1=sha1.hexdigest(),
        sha256=sha256.hexdigest(),
        file_type=file_type,
        entropy=entropy,
        strings_scanned=len(strings),
        indicators=indicators,
    )
    report.findings = _findings(report)
    return report


def _byte_histogram(chunk: bytes) -> list[int]:
    counts = [0] * 256
    # bytes.count per value is implemented in C and far faster than a Python loop over bytes.
    for value in set(chunk):
        counts[value] = chunk.count(value)
    return counts


def _findings(report: FileReport) -> list[Finding]:
    findings: list[Finding] = []
    extension = report.path.suffix.lower().lstrip(".")
    expected = _expected_extensions(report.file_type)
    if expected is not None and extension not in expected:
        severity = Severity.HIGH if report.file_type in _EXECUTABLE_TYPES else Severity.MEDIUM
        findings.append(
            Finding(
                severity,
                "Extension does not match content",
                f"The file is named '.{extension or '(none)'}' but its content is: {report.file_type}. "
                "Disguised extensions are a common malware delivery trick.",
            )
        )
    if report.entropy >= 7.2 and report.size > 4096:
        compressed = report.file_type.startswith(("ZIP", "RAR", "7-Zip", "GZIP", "PNG", "JPEG", "GIF"))
        if not compressed:
            findings.append(
                Finding(
                    Severity.MEDIUM if report.file_type in _EXECUTABLE_TYPES else Severity.LOW,
                    "High entropy content",
                    f"Entropy {report.entropy:.2f}/8 suggests packed, encrypted or compressed data.",
                )
            )
    urls = [i.value for i in report.indicators.indicators if i.kind is IndicatorType.URL]
    hosts = [i.value for i in report.indicators.indicators if i.kind in (IndicatorType.IP, IndicatorType.DOMAIN)]
    if report.file_type in _EXECUTABLE_TYPES and (urls or hosts):
        findings.append(
            Finding(
                Severity.LOW,
                "Executable with embedded network indicators",
                f"{len(urls)} URL(s) and {len(hosts)} host(s) found in the binary's strings.",
                indicators=(urls + hosts)[:20],
            )
        )
    return findings
