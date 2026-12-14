"""Visual identity: palette, fonts, Qt stylesheet and line icons."""

from __future__ import annotations

from functools import cache
from pathlib import Path

from PySide6.QtCore import QByteArray, Qt
from PySide6.QtGui import QColor, QFontDatabase, QIcon, QPainter, QPixmap
from PySide6.QtSvg import QSvgRenderer

from ..core.models import Severity, Verdict

ASSETS = Path(__file__).resolve().parent.parent / "assets"

BG = "#1A2233"
SIDEBAR = "#151C2B"
SURFACE = "#222C3F"
SURFACE_2 = "#1D2638"
SURFACE_3 = "#2B374D"
BORDER = "#34415A"
TEXT = "#F1F5FA"
MUTED = "#A3B0C6"
FAINT = "#76849C"
ACCENT = "#3B82F6"
ACCENT_HOVER = "#5B9BFF"

UI_FONT = "Inter"
MONO_FONT = "JetBrains Mono"

VERDICT_COLORS = {
    Verdict.MALICIOUS: "#F43F5E",
    Verdict.SUSPICIOUS: "#F59E0B",
    Verdict.ERROR: "#F97316",
    Verdict.UNKNOWN: "#64748B",
    Verdict.PENDING: "#475569",
    Verdict.CLEAN: "#10B981",
    Verdict.WHITELISTED: "#8B5CF6",
}
SEVERITY_COLORS = {
    Severity.HIGH: "#F43F5E",
    Severity.MEDIUM: "#F59E0B",
    Severity.LOW: "#38BDF8",
    Severity.INFO: "#64748B",
}

# 24x24 stroke icons, drawn for this project.
_ICONS = {
    "overview": '<rect x="3" y="3" width="7" height="9" rx="1.5"/><rect x="14" y="3" width="7" height="5" rx="1.5"/>'
    '<rect x="14" y="12" width="7" height="9" rx="1.5"/><rect x="3" y="16" width="7" height="5" rx="1.5"/>',
    "ioc": '<circle cx="12" cy="12" r="8.5"/><circle cx="12" cy="12" r="3"/><path d="M12 1.5v4M12 18.5v4M1.5 12h4M18.5 12h4"/>',
    "network": '<polyline points="22 12 18 12 15 20 9 4 6 12 2 12"/>',
    "credentials": '<circle cx="7.5" cy="15.5" r="5"/><path d="M11 12 21 2"/><path d="m16 7 3 3"/><path d="m18.5 4.5 2 2"/>',
    "file": '<path d="M14 2.5H6.5a2 2 0 0 0-2 2v15a2 2 0 0 0 2 2h11a2 2 0 0 0 2-2V8z"/><path d="M14 2.5V8h5.5"/>'
    '<circle cx="11.5" cy="14" r="2.5"/><path d="m13.5 16 2 2"/>',
    "archive": '<ellipse cx="12" cy="5" rx="8.5" ry="3"/><path d="M3.5 5v14c0 1.7 3.8 3 8.5 3s8.5-1.3 8.5-3V5"/>'
    '<path d="M3.5 12c0 1.7 3.8 3 8.5 3s8.5-1.3 8.5-3"/>',
    "settings": '<path d="M4 6h10M18 6h2M4 12h4M12 12h8M4 18h12M20 18h0"/><circle cx="16" cy="6" r="2"/>'
    '<circle cx="10" cy="12" r="2"/><circle cx="18" cy="18" r="2"/>',
    "upload": '<path d="M20 15v4a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2v-4"/><polyline points="16 8 12 4 8 8"/><path d="M12 4v11"/>',
    "external": '<path d="M14 4h6v6"/><path d="M20 4 10 14"/><path d="M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5"/>',
    "copy": '<rect x="8" y="8" width="12" height="12" rx="2"/><path d="M16 8V6a2 2 0 0 0-2-2H6a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h2"/>',
    "shield": '<path d="M12 21.5s8-3.5 8-10V5l-8-3-8 3v6.5c0 6.5 8 10 8 10z"/><path d="m8.5 12 2.5 2.5 4.5-5"/>',
    "bolt": '<path d="M13 2 4 14h7l-1 8 9-12h-7z"/>',
    "search": '<circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/>',
    "stop": '<rect x="6" y="6" width="12" height="12" rx="2"/>',
    "download": '<path d="M20 15v4a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2v-4"/><polyline points="8 11 12 15 16 11"/><path d="M12 15V3"/>',
    "sparkles": '<path d="M12 3 13.8 8.2 19 10l-5.2 1.8L12 17l-1.8-5.2L5 10l5.2-1.8z"/><path d="M19 16v4M17 18h4"/>',
    "trash": '<path d="M4 7h16M10 11v6M14 11v6"/><path d="M6 7l1 13a1 1 0 0 0 1 1h8a1 1 0 0 0 1-1l1-13"/><path d="M9 7V4h6v3"/>',
    "eye": '<path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/>',
}


@cache
def icon(name: str, color: str = MUTED, size: int = 20) -> QIcon:
    svg = (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="{color}" '
        f'stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">{_ICONS[name]}</svg>'
    )
    renderer = QSvgRenderer(QByteArray(svg.encode()))
    result = QIcon()
    for scale in (1, 2):
        pixmap = QPixmap(size * scale, size * scale)
        pixmap.fill(Qt.GlobalColor.transparent)
        painter = QPainter(pixmap)
        renderer.render(painter)
        painter.end()
        pixmap.setDevicePixelRatio(scale)
        result.addPixmap(pixmap)
    return result


def app_icon() -> QIcon:
    """Vector logo (crisp at any size); icon.ico is kept for Windows packaging."""
    return QIcon(str(ASSETS / "logo.svg"))


def load_fonts() -> None:
    for path in sorted((ASSETS / "fonts").glob("*.ttf")):
        QFontDatabase.addApplicationFont(str(path))


def alpha(color: str, value: float) -> str:
    c = QColor(color)
    return f"rgba({c.red()}, {c.green()}, {c.blue()}, {value})"


STYLESHEET = f"""
* {{
    font-family: "{UI_FONT}", "Segoe UI", "Helvetica Neue", sans-serif;
    font-size: 13px;
    color: {TEXT};
    outline: none;
}}
QMainWindow, QWidget#Page, QStackedWidget, QScrollArea, QScrollArea > QWidget > QWidget {{ background: {BG}; }}
QWidget#Sidebar {{ background: {SIDEBAR}; border-right: 1px solid {BORDER}; }}
QLabel {{ background: transparent; }}
QLabel#Brand {{ font-size: 15px; font-weight: 700; letter-spacing: 0.3px; }}
QLabel#BrandSub {{ color: {FAINT}; font-size: 11px; }}
QLabel#PageTitle {{ font-size: 22px; font-weight: 700; }}
QLabel#PageSubtitle {{ color: {MUTED}; font-size: 13px; }}
QLabel#CardTitle {{ font-size: 12px; font-weight: 600; color: {MUTED}; letter-spacing: 1px; }}
QLabel#Muted {{ color: {MUTED}; }}
QLabel#Faint {{ color: {FAINT}; font-size: 12px; }}
QLabel#StatValue {{ font-size: 28px; font-weight: 700; }}
QLabel#StatLabel {{ color: {MUTED}; font-size: 12px; }}
QLabel#Mono, QLabel#MonoBig {{ font-family: "{MONO_FONT}", "Consolas", monospace; }}
QLabel#MonoBig {{ font-size: 16px; font-weight: 600; }}
QLabel#SectionLabel {{ color: {FAINT}; font-size: 11px; font-weight: 600; letter-spacing: 1.2px; padding: 14px 18px 6px 18px; }}

QPushButton#NavButton {{
    text-align: left; padding: 10px 14px; margin: 1px 10px; border: none; border-radius: 8px;
    color: {MUTED}; font-size: 13px; font-weight: 500; background: transparent;
}}
QPushButton#NavButton:hover {{ background: {SURFACE}; color: {TEXT}; }}
QPushButton#NavButton:checked {{ background: {alpha(ACCENT, 0.16)}; color: {TEXT}; font-weight: 600; }}

QFrame#Card {{ background: {SURFACE}; border: 1px solid {BORDER}; border-radius: 12px; }}
QFrame#Inset {{ background: {SURFACE_2}; border: 1px solid {BORDER}; border-radius: 10px; }}
QFrame#DropZone {{ background: {SURFACE_2}; border: 1.5px dashed {BORDER}; border-radius: 12px; }}
QFrame#DropZone[active="true"] {{ border-color: {ACCENT}; background: {alpha(ACCENT, 0.08)}; }}
QFrame#Divider {{ background: {BORDER}; max-height: 1px; min-height: 1px; border: none; }}

QPushButton {{
    background: {SURFACE_3}; border: 1px solid {BORDER}; border-radius: 8px; padding: 8px 14px; font-weight: 500;
}}
QPushButton:hover {{ border-color: {ACCENT}; }}
QPushButton:pressed {{ background: {SURFACE_2}; }}
QPushButton:disabled {{ color: {FAINT}; border-color: {BORDER}; background: {SURFACE_2}; }}
QPushButton#Primary {{ background: {ACCENT}; border: 1px solid {ACCENT}; color: white; font-weight: 600; }}
QPushButton#Primary:hover {{ background: {ACCENT_HOVER}; border-color: {ACCENT_HOVER}; }}
QPushButton#Primary:disabled {{ background: {alpha(ACCENT, 0.3)}; border-color: transparent; color: {alpha(TEXT, 0.5)}; }}
QPushButton#Danger {{ color: {VERDICT_COLORS[Verdict.MALICIOUS]}; }}
QPushButton#Danger:hover {{ border-color: {VERDICT_COLORS[Verdict.MALICIOUS]}; }}
QPushButton#Ghost {{ background: transparent; border: none; color: {MUTED}; padding: 6px 8px; }}
QPushButton#Ghost:hover {{ color: {TEXT}; background: {SURFACE_3}; }}
QPushButton#Link {{ background: transparent; border: none; color: {ACCENT_HOVER}; padding: 0; text-align: left; }}
QPushButton#Link:hover {{ color: {TEXT}; }}

QLineEdit, QPlainTextEdit, QTextEdit, QTextBrowser, QSpinBox, QComboBox {{
    background: {SURFACE_2}; border: 1px solid {BORDER}; border-radius: 8px; padding: 7px 10px;
    selection-background-color: {alpha(ACCENT, 0.45)};
}}
QLineEdit:focus, QPlainTextEdit:focus, QTextEdit:focus, QSpinBox:focus, QComboBox:focus {{ border-color: {ACCENT}; }}
QPlainTextEdit#Code {{ font-family: "{MONO_FONT}", "Consolas", monospace; font-size: 12px; }}
QTextBrowser {{ padding: 14px 18px; font-size: 13px; }}
QComboBox::drop-down {{ border: none; width: 22px; }}
QComboBox QAbstractItemView {{ background: {SURFACE}; border: 1px solid {BORDER}; selection-background-color: {SURFACE_3}; }}
QSpinBox::up-button, QSpinBox::down-button {{ width: 0; border: none; }}

QCheckBox {{ spacing: 8px; color: {MUTED}; }}
QCheckBox::indicator {{ width: 16px; height: 16px; border-radius: 4px; border: 1px solid {FAINT}; background: {SURFACE_2}; }}
QCheckBox::indicator:checked {{ background: {ACCENT}; border-color: {ACCENT}; }}

QTableView {{
    background: {SURFACE}; alternate-background-color: {SURFACE_2}; border: 1px solid {BORDER}; border-radius: 10px;
    gridline-color: transparent; selection-background-color: {alpha(ACCENT, 0.22)}; selection-color: {TEXT};
}}
QTableView::item {{ padding: 0 8px; border: none; }}
QHeaderView {{ background: transparent; }}
QHeaderView::section {{
    background: {SURFACE}; color: {FAINT}; border: none; border-bottom: 1px solid {BORDER};
    padding: 9px 8px; font-size: 11px; font-weight: 600; letter-spacing: 0.6px;
}}
QTableCornerButton::section {{ background: {SURFACE}; border: none; }}

QTabWidget::pane {{ border: none; top: -1px; }}
QTabBar::tab {{
    background: transparent; color: {MUTED}; padding: 9px 16px; margin-right: 4px; border: none;
    border-bottom: 2px solid transparent; font-weight: 500;
}}
QTabBar::tab:hover {{ color: {TEXT}; }}
QTabBar::tab:selected {{ color: {TEXT}; border-bottom: 2px solid {ACCENT}; font-weight: 600; }}

QProgressBar {{ background: {SURFACE_3}; border: none; border-radius: 3px; max-height: 6px; min-height: 6px; }}
QProgressBar::chunk {{ background: {ACCENT}; border-radius: 3px; }}

QScrollBar:vertical {{ background: transparent; width: 10px; margin: 2px; }}
QScrollBar::handle:vertical {{ background: {SURFACE_3}; border-radius: 4px; min-height: 30px; }}
QScrollBar::handle:vertical:hover {{ background: {FAINT}; }}
QScrollBar:horizontal {{ background: transparent; height: 10px; margin: 2px; }}
QScrollBar::handle:horizontal {{ background: {SURFACE_3}; border-radius: 4px; min-width: 30px; }}
QScrollBar::add-line, QScrollBar::sub-line, QScrollBar::add-page, QScrollBar::sub-page {{ background: none; border: none; width: 0; height: 0; }}

QSplitter::handle {{ background: {BG}; }}
QToolTip {{ background: {SURFACE_3}; color: {TEXT}; border: 1px solid {BORDER}; padding: 6px; border-radius: 6px; }}
QMenu {{ background: {SURFACE}; border: 1px solid {BORDER}; padding: 6px; border-radius: 8px; }}
QMenu::item {{ padding: 7px 18px; border-radius: 6px; }}
QMenu::item:selected {{ background: {SURFACE_3}; }}
QMenu::separator {{ height: 1px; background: {BORDER}; margin: 4px 8px; }}
QStatusBar {{ background: {SIDEBAR}; color: {FAINT}; border-top: 1px solid {BORDER}; font-size: 12px; }}
QStatusBar::item {{ border: none; }}
QMessageBox {{ background: {SURFACE}; }}
"""
