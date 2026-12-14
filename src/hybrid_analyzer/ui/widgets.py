"""Reusable widgets for the dark SOC look."""

from __future__ import annotations

from collections.abc import Sequence

from PySide6.QtCore import QRectF, QSize, Qt, Signal
from PySide6.QtGui import QColor, QFont, QPainter, QPen
from PySide6.QtWidgets import (
    QApplication,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from ..core.models import Finding, Verdict
from . import theme


def copy_to_clipboard(text: str) -> None:
    QApplication.clipboard().setText(text)


def label(text: str = "", name: str | None = None, wrap: bool = False, selectable: bool = False) -> QLabel:
    widget = QLabel(text)
    if name:
        widget.setObjectName(name)
    widget.setWordWrap(wrap)
    if selectable:
        widget.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
    return widget


def button(text: str, icon_name: str | None = None, kind: str | None = None, tooltip: str = "") -> QPushButton:
    widget = QPushButton(text)
    if kind:
        widget.setObjectName(kind)
    if icon_name:
        color = "#FFFFFF" if kind == "Primary" else theme.MUTED
        widget.setIcon(theme.icon(icon_name, color, 18))
        widget.setIconSize(QSize(16, 16))
    widget.setCursor(Qt.CursorShape.PointingHandCursor)
    if tooltip:
        widget.setToolTip(tooltip)
    return widget


def clear_layout(layout) -> None:
    """Remove and delete every item of a layout, recursively."""
    while layout.count():
        item = layout.takeAt(0)
        widget, child_layout = item.widget(), item.layout()
        if widget is not None:
            widget.hide()  # hide now: deleteLater alone leaves it painted until the event loop runs
            widget.deleteLater()
        elif child_layout is not None:
            clear_layout(child_layout)


def divider() -> QFrame:
    line = QFrame()
    line.setObjectName("Divider")
    return line


class Card(QFrame):
    def __init__(self, title: str | None = None, parent: QWidget | None = None, margins: int = 18):
        super().__init__(parent)
        self.setObjectName("Card")
        self.body = QVBoxLayout(self)
        self.body.setContentsMargins(margins, margins, margins, margins)
        self.body.setSpacing(12)
        if title:
            self.header = QHBoxLayout()
            self.header.addWidget(label(title.upper(), "CardTitle"))
            self.header.addStretch()
            self.body.addLayout(self.header)


class StatCard(Card):
    def __init__(self, caption: str, color: str = theme.ACCENT, parent: QWidget | None = None):
        super().__init__(parent=parent, margins=16)
        top = QHBoxLayout()
        dot = QLabel()
        dot.setFixedSize(8, 8)
        dot.setStyleSheet(f"background: {color}; border-radius: 4px;")
        top.addWidget(dot)
        top.addWidget(label(caption, "StatLabel"))
        top.addStretch()
        self.body.addLayout(top)
        self.value = label("—", "StatValue")
        self.body.addWidget(self.value)
        self.hint = label("", "Faint")
        self.body.addWidget(self.hint)

    def set(self, value: str | int, hint: str = "") -> None:
        self.value.setText(f"{value:,}" if isinstance(value, int) else value)
        self.hint.setText(hint)


class Pill(QLabel):
    """Small coloured badge."""

    def __init__(self, text: str = "", color: str = theme.MUTED):
        super().__init__()
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.set(text, color)

    def set(self, text: str, color: str) -> None:
        self.setText(text.upper())
        self.setStyleSheet(
            f"background: {theme.alpha(color, 0.16)}; color: {color}; border: 1px solid {theme.alpha(color, 0.35)};"
            "border-radius: 9px; padding: 2px 9px; font-size: 10px; font-weight: 700; letter-spacing: 0.6px;"
        )
        self.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)


def verdict_pill(verdict: Verdict) -> Pill:
    return Pill(verdict.value, theme.VERDICT_COLORS[verdict])


class PageHeader(QWidget):
    def __init__(self, title: str, subtitle: str):
        super().__init__()
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        text = QVBoxLayout()
        text.setSpacing(4)
        text.addWidget(label(title, "PageTitle"))
        text.addWidget(label(subtitle, "PageSubtitle", wrap=True))
        layout.addLayout(text, 1)
        self.actions = QHBoxLayout()
        self.actions.setSpacing(8)
        layout.addLayout(self.actions)


class Page(QWidget):
    """Base page: header + content column inside a scroll-free layout."""

    def __init__(self, title: str, subtitle: str):
        super().__init__()
        self.setObjectName("Page")
        self.root = QVBoxLayout(self)
        self.root.setContentsMargins(32, 26, 32, 22)
        self.root.setSpacing(18)
        self.header = PageHeader(title, subtitle)
        self.root.addWidget(self.header)


class EmptyState(QWidget):
    def __init__(self, icon_name: str, title: str, text: str):
        super().__init__()
        layout = QVBoxLayout(self)
        layout.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.setSpacing(8)
        glyph = QLabel()
        glyph.setPixmap(theme.icon(icon_name, theme.FAINT, 40).pixmap(40, 40))
        glyph.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(glyph)
        heading = label(title)
        heading.setStyleSheet("font-size: 15px; font-weight: 600;")
        heading.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(heading)
        body = label(text, "Muted", wrap=True)
        body.setAlignment(Qt.AlignmentFlag.AlignCenter)
        body.setMaximumWidth(420)
        layout.addWidget(body, 0, Qt.AlignmentFlag.AlignHCenter)


class DropZone(QFrame):
    file_selected = Signal(str)

    def __init__(self, title: str, hint: str, file_filter: str, icon_name: str = "upload"):
        super().__init__()
        self.setObjectName("DropZone")
        self.file_filter = file_filter
        self.setAcceptDrops(True)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setMinimumHeight(120)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(24, 18, 24, 18)
        layout.setSpacing(18)
        glyph = QLabel()
        glyph.setPixmap(theme.icon(icon_name, theme.ACCENT, 34).pixmap(34, 34))
        layout.addWidget(glyph)
        text = QVBoxLayout()
        text.setSpacing(4)
        self.title = label(title)
        self.title.setStyleSheet("font-size: 15px; font-weight: 600;")
        text.addWidget(self.title)
        self.hint = label(hint, "Muted", wrap=True)
        text.addWidget(self.hint)
        layout.addLayout(text, 1)
        browse = button("Browse…")
        browse.clicked.connect(self.browse)
        layout.addWidget(browse)

    def browse(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Select a file", "", self.file_filter)
        if path:
            self.file_selected.emit(path)

    def mouseReleaseEvent(self, event) -> None:
        if event.button() == Qt.MouseButton.LeftButton:
            self.browse()

    def _set_active(self, active: bool) -> None:
        self.setProperty("active", active)
        self.style().unpolish(self)
        self.style().polish(self)

    def dragEnterEvent(self, event) -> None:
        if event.mimeData().hasUrls():
            event.acceptProposedAction()
            self._set_active(True)

    def dragLeaveEvent(self, event) -> None:
        self._set_active(False)

    def dropEvent(self, event) -> None:
        self._set_active(False)
        urls = [u for u in event.mimeData().urls() if u.isLocalFile()]
        if urls:
            self.file_selected.emit(urls[0].toLocalFile())


class DonutChart(QWidget):
    """Ring chart with legend; used for the verdict distribution."""

    def __init__(self):
        super().__init__()
        self.items: list[tuple[str, int, str]] = []
        self.setMinimumSize(360, 190)

    def set_data(self, items: Sequence[tuple[str, int, str]]) -> None:
        self.items = [i for i in items if i[1] > 0]
        self.update()

    def paintEvent(self, event) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        size = min(self.height() - 10, 180)
        ring = QRectF(10, (self.height() - size) / 2, size, size).adjusted(10, 10, -10, -10)
        total = sum(v for _, v, _ in self.items)

        pen = QPen(QColor(theme.SURFACE_3), 18, Qt.PenStyle.SolidLine, Qt.PenCapStyle.FlatCap)
        painter.setPen(pen)
        painter.drawArc(ring, 0, 360 * 16)
        start = 90 * 16
        for _, value, color in self.items:
            span = -round(value / total * 360 * 16) if total else 0
            pen.setColor(QColor(color))
            painter.setPen(pen)
            painter.drawArc(ring, start, span)
            start += span

        painter.setPen(QColor(theme.TEXT))
        font = QFont(theme.UI_FONT, 20, QFont.Weight.Bold)
        painter.setFont(font)
        painter.drawText(ring.adjusted(0, -12, 0, -12), Qt.AlignmentFlag.AlignCenter, f"{total:,}")
        painter.setFont(QFont(theme.UI_FONT, 9))
        painter.setPen(QColor(theme.MUTED))
        painter.drawText(ring.adjusted(0, 26, 0, 26), Qt.AlignmentFlag.AlignCenter, "indicators")

        x = ring.right() + 36
        y = (self.height() - len(self.items) * 26) / 2 + 6
        for name, value, color in self.items:
            painter.setBrush(QColor(color))
            painter.setPen(Qt.PenStyle.NoPen)
            painter.drawRoundedRect(QRectF(x, y + 2, 10, 10), 3, 3)
            painter.setPen(QColor(theme.TEXT))
            painter.setFont(QFont(theme.UI_FONT, 10))
            painter.drawText(int(x + 20), int(y + 12), name.capitalize())
            painter.setPen(QColor(theme.MUTED))
            painter.drawText(int(x + 130), int(y + 12), f"{value:,}  ({value / total:.0%})")
            y += 26
        if not self.items:
            painter.setPen(QColor(theme.FAINT))
            painter.drawText(int(x), int(self.height() / 2), "No data yet")
        painter.end()


class ScoreBar(QWidget):
    """0-100 horizontal gauge."""

    def __init__(self):
        super().__init__()
        self.value: int | None = None
        self.setFixedHeight(8)

    def set_value(self, value: int | None) -> None:
        self.value = value
        self.update()

    def paintEvent(self, event) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor(theme.SURFACE_3))
        painter.drawRoundedRect(self.rect(), 4, 4)
        if self.value:
            if self.value >= 75:
                color = theme.VERDICT_COLORS[Verdict.MALICIOUS]
            elif self.value >= 25:
                color = theme.VERDICT_COLORS[Verdict.SUSPICIOUS]
            else:
                color = theme.VERDICT_COLORS[Verdict.CLEAN]
            painter.setBrush(QColor(color))
            width = max(8, int(self.width() * min(self.value, 100) / 100))
            painter.drawRoundedRect(0, 0, width, self.height(), 4, 4)
        painter.end()


class FindingWidget(QFrame):
    def __init__(self, finding: Finding):
        super().__init__()
        color = theme.SEVERITY_COLORS[finding.severity]
        self.setObjectName("Finding")
        self.setStyleSheet(
            f"QFrame#Finding {{ background: {theme.SURFACE}; border: 1px solid {theme.BORDER};"
            f"border-left: 3px solid {color}; border-radius: 10px; }}"
        )
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 12, 16, 12)
        layout.setSpacing(6)
        top = QHBoxLayout()
        top.setSpacing(10)
        top.addWidget(Pill(finding.severity.value, color))
        title = label(finding.title)
        title.setStyleSheet("font-size: 14px; font-weight: 600;")
        top.addWidget(title, 1)
        layout.addLayout(top)
        layout.addWidget(label(finding.detail, "Muted", wrap=True, selectable=True))
        if finding.indicators:
            shown = ", ".join(finding.indicators[:8]) + (" …" if len(finding.indicators) > 8 else "")
            layout.addWidget(label(shown, "Mono", wrap=True, selectable=True))


class FindingsList(QScrollArea):
    def __init__(self, empty_title: str, empty_text: str):
        super().__init__()
        self.setWidgetResizable(True)
        self.setFrameShape(QFrame.Shape.NoFrame)
        self._empty = (empty_title, empty_text)
        self.set_findings([])

    def set_findings(self, findings: Sequence[Finding]) -> None:
        container = QWidget()
        layout = QVBoxLayout(container)
        layout.setContentsMargins(0, 4, 6, 4)
        layout.setSpacing(10)
        if findings:
            for finding in findings:
                layout.addWidget(FindingWidget(finding))
            layout.addStretch()
        else:
            layout.addWidget(EmptyState("shield", *self._empty))
        self.setWidget(container)
