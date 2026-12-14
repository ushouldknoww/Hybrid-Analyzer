"""Indicator table (model, filter, verdict badges, context menu) and detail panel."""

from __future__ import annotations

import webbrowser
from collections.abc import Iterable, Sequence
from datetime import datetime

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QRectF, QSortFilterProxyModel, Qt, Signal
from PySide6.QtGui import QAction, QColor, QFont, QPainter
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QMenu,
    QPlainTextEdit,
    QStyle,
    QStyledItemDelegate,
    QTableView,
    QVBoxLayout,
)

from ..core.indicators import defang
from ..core.models import Indicator, Reputation, Verdict
from ..services.virustotal import gui_link
from . import theme
from .context import AppContext
from .widgets import Pill, ScoreBar, button, clear_layout, copy_to_clipboard, divider, label, verdict_pill

SORT_ROLE = Qt.ItemDataRole.UserRole + 1
VERDICT_ROLE = Qt.ItemDataRole.UserRole + 2
COLUMNS = ("Indicator", "Type", "Verdict", "VirusTotal", "AbuseIPDB", "Country", "Owner / ISP", "Checked")
VERDICT_COLUMN = 2


def effective_verdict(rep: Reputation) -> Verdict:
    return Verdict.WHITELISTED if rep.whitelisted else rep.verdict


def _age(iso: str | None) -> str:
    if not iso:
        return ""
    checked = datetime.fromisoformat(iso)
    seconds = (datetime.now(checked.tzinfo) - checked).total_seconds()
    for unit, size in (("d", 86400), ("h", 3600), ("m", 60)):
        if seconds >= size:
            return f"{int(seconds // size)}{unit} ago"
    return "just now"


class ReputationModel(QAbstractTableModel):
    def __init__(self):
        super().__init__()
        self.rows: list[Reputation] = []
        self._index: dict[str, int] = {}
        self._mono = QFont(theme.MONO_FONT, 9)

    def rowCount(self, parent=QModelIndex()) -> int:  # noqa: B008 - Qt API
        return 0 if parent.isValid() else len(self.rows)

    def columnCount(self, parent=QModelIndex()) -> int:  # noqa: B008
        return len(COLUMNS)

    def headerData(self, section, orientation, role=Qt.ItemDataRole.DisplayRole):
        if orientation == Qt.Orientation.Horizontal and role == Qt.ItemDataRole.DisplayRole:
            return COLUMNS[section].upper()
        return None

    def set_rows(self, rows: Iterable[Reputation]) -> None:
        self.beginResetModel()
        self.rows = list(rows)
        self._index = {r.value: i for i, r in enumerate(self.rows)}
        self.endResetModel()

    def upsert(self, rep: Reputation) -> None:
        row = self._index.get(rep.value)
        if row is None:
            self.beginInsertRows(QModelIndex(), len(self.rows), len(self.rows))
            self._index[rep.value] = len(self.rows)
            self.rows.append(rep)
            self.endInsertRows()
        else:
            self.rows[row] = rep
            self.dataChanged.emit(self.index(row, 0), self.index(row, len(COLUMNS) - 1))

    def remove(self, values: Iterable[str]) -> None:
        drop = set(values)
        self.set_rows(r for r in self.rows if r.value not in drop)

    def data(self, index, role=Qt.ItemDataRole.DisplayRole):
        if not index.isValid():
            return None
        rep = self.rows[index.row()]
        column = index.column()
        if role == Qt.ItemDataRole.DisplayRole:
            return self._display(rep, column)
        if role == SORT_ROLE:
            return self._sort_key(rep, column)
        if role == VERDICT_ROLE:
            return effective_verdict(rep)
        if role == Qt.ItemDataRole.FontRole and column == 0:
            return self._mono
        if role == Qt.ItemDataRole.ForegroundRole and column in (1, 5, 6, 7):
            return QColor(theme.MUTED)
        if role == Qt.ItemDataRole.ForegroundRole and column == 3 and rep.vt_malicious:
            return QColor(theme.VERDICT_COLORS[Verdict.MALICIOUS if rep.vt_malicious >= 3 else Verdict.SUSPICIOUS])
        if role == Qt.ItemDataRole.ToolTipRole:
            return rep.note or rep.value
        return None

    @staticmethod
    def _display(rep: Reputation, column: int) -> str:
        if column == 0:
            return rep.value
        if column == 1:
            return rep.kind.value.upper()
        if column == 2:
            return effective_verdict(rep).value
        if column == 3:
            return f"{rep.vt_malicious} / {rep.vt_total}" if rep.vt_total else "—"
        if column == 4:
            return f"{rep.abuse_score}%" if rep.abuse_score is not None else "—"
        if column == 5:
            return rep.country or ""
        if column == 6:
            return rep.owner or ""
        return _age(rep.checked_at)

    @staticmethod
    def _sort_key(rep: Reputation, column: int):
        if column == 2:
            return effective_verdict(rep).rank
        if column == 3:
            return rep.vt_malicious if rep.vt_malicious is not None else -1
        if column == 4:
            return rep.abuse_score if rep.abuse_score is not None else -1
        if column == 7:
            return rep.checked_at or ""
        return ReputationModel._display(rep, column).lower()


class ReputationFilter(QSortFilterProxyModel):
    def __init__(self):
        super().__init__()
        self.text = ""
        self.verdict: Verdict | None = None
        self.setSortRole(SORT_ROLE)

    def set_filter(self, text: str, verdict: Verdict | None) -> None:
        self.text, self.verdict = text.lower().strip(), verdict
        self.invalidateFilter()

    def filterAcceptsRow(self, source_row, _source_parent) -> bool:
        rep = self.sourceModel().rows[source_row]
        if self.verdict is not None and effective_verdict(rep) is not self.verdict:
            return False
        return not self.text or self.text in rep.value.lower() or self.text in (rep.owner or "").lower()


class VerdictDelegate(QStyledItemDelegate):
    def paint(self, painter: QPainter, option, index) -> None:
        verdict = Verdict(index.data(VERDICT_ROLE))  # Qt hands the str-enum back as plain str
        # Background (alternate rows, selection) exactly like the other cells, then the badge.
        self.initStyleOption(option, index)
        option.text = ""
        style = option.widget.style() if option.widget else QApplication.style()
        style.drawControl(QStyle.ControlElement.CE_ItemViewItem, option, painter, option.widget)
        color = QColor(theme.VERDICT_COLORS[verdict])
        text = verdict.value.upper()
        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        font = QFont(theme.UI_FONT, 7, QFont.Weight.Bold)
        font.setLetterSpacing(QFont.SpacingType.AbsoluteSpacing, 0.6)
        painter.setFont(font)
        width = painter.fontMetrics().horizontalAdvance(text) + 18
        rect = QRectF(option.rect.left() + 8, option.rect.center().y() - 9, width, 18)
        fill = QColor(color)
        fill.setAlphaF(0.16)
        painter.setBrush(fill)
        border = QColor(color)
        border.setAlphaF(0.4)
        painter.setPen(border)
        painter.drawRoundedRect(rect, 9, 9)
        painter.setPen(color)
        painter.drawText(rect, Qt.AlignmentFlag.AlignCenter, text)
        painter.restore()


class ReputationTable(QTableView):
    current_changed = Signal(object)  # Reputation | None

    def __init__(self, ctx: AppContext, allow_delete: bool = False):
        super().__init__()
        self.ctx = ctx
        self.allow_delete = allow_delete
        self.source = ReputationModel()
        self.proxy = ReputationFilter()
        self.proxy.setSourceModel(self.source)
        self.setModel(self.proxy)
        self.setItemDelegateForColumn(VERDICT_COLUMN, VerdictDelegate(self))
        self.setSortingEnabled(True)
        self.sortByColumn(VERDICT_COLUMN, Qt.SortOrder.DescendingOrder)
        self.setAlternatingRowColors(True)
        self.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.setShowGrid(False)
        self.setWordWrap(False)
        self.verticalHeader().hide()
        self.verticalHeader().setDefaultSectionSize(38)
        header = self.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        header.setStretchLastSection(True)
        header.setHighlightSections(False)
        header.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        for column, width in enumerate((280, 84, 120, 100, 95, 75, 190)):
            self.setColumnWidth(column, width)
        self.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.customContextMenuRequested.connect(self._menu)
        self.selectionModel().currentRowChanged.connect(lambda *_: self.current_changed.emit(self.current()))
        self.doubleClicked.connect(lambda *_: self._open_vt(self.current()))

    # ---------------------------------------------------------------- access
    def current(self) -> Reputation | None:
        index = self.currentIndex()
        if not index.isValid():
            return None
        return self.source.rows[self.proxy.mapToSource(index).row()]

    def selected(self) -> list[Reputation]:
        rows = {self.proxy.mapToSource(i).row() for i in self.selectionModel().selectedRows()}
        return [self.source.rows[r] for r in sorted(rows)]

    def visible(self) -> list[Reputation]:
        return [
            self.source.rows[self.proxy.mapToSource(self.proxy.index(r, 0)).row()] for r in range(self.proxy.rowCount())
        ]

    # --------------------------------------------------------------- actions
    def set_whitelisted(self, reps: Sequence[Reputation], flag: bool) -> None:
        for rep in reps:
            self.ctx.cache.set_whitelisted(rep.value, rep.kind, flag)
            rep.whitelisted = flag
            self.source.upsert(rep)
        self.ctx.cache_changed.emit()
        self.current_changed.emit(self.current())

    def _open_vt(self, rep: Reputation | None) -> None:
        if rep is not None:
            webbrowser.open_new_tab(gui_link(Indicator(rep.value, rep.kind)))

    def _menu(self, pos) -> None:
        reps = self.selected()
        if not reps:
            return
        menu = QMenu(self)
        values = "\n".join(r.value for r in reps)

        def add(text: str, slot, icon_name: str | None = None) -> None:
            action = QAction(text, menu)
            if icon_name:
                action.setIcon(theme.icon(icon_name))
            action.triggered.connect(slot)
            menu.addAction(action)

        add("Copy", lambda: copy_to_clipboard(values), "copy")
        add("Copy defanged", lambda: copy_to_clipboard("\n".join(defang(r.value) for r in reps)), "shield")
        if len(reps) == 1:
            add("Open in VirusTotal", lambda: self._open_vt(reps[0]), "external")
        menu.addSeparator()
        if all(r.whitelisted for r in reps):
            add("Remove from whitelist", lambda: self.set_whitelisted(reps, False))
        else:
            add("Add to whitelist", lambda: self.set_whitelisted(reps, True))
        if self.allow_delete:

            def delete() -> None:
                self.ctx.cache.delete(r.value for r in reps)
                self.source.remove(r.value for r in reps)
                self.ctx.cache_changed.emit()

            add("Delete from cache", delete, "trash")
        menu.exec(self.viewport().mapToGlobal(pos))


class IndicatorDetail(QFrame):
    """Right-hand panel describing the selected indicator."""

    def __init__(self, table: ReputationTable, show_context: bool = True):
        super().__init__()
        self.table = table
        self.rep: Reputation | None = None
        self.setObjectName("Card")
        self.setMinimumWidth(320)
        self.setMaximumWidth(420)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 18, 18, 18)
        layout.setSpacing(10)

        layout.addWidget(label("SELECTED INDICATOR", "CardTitle"))
        self.value = label("Select a row", "MonoBig", wrap=True, selectable=True)
        layout.addWidget(self.value)
        self.badges = QHBoxLayout()
        self.badges.setSpacing(6)
        layout.addLayout(self.badges)
        layout.addWidget(divider())

        self.vt = self._metric(layout, "VirusTotal detections")
        self.abuse = self._metric(layout, "AbuseIPDB confidence")
        self.abuse_bar = ScoreBar()
        layout.addWidget(self.abuse_bar)
        self.origin = self._metric(layout, "Network owner")
        self.community = self._metric(layout, "VirusTotal community score")
        self.tags = self._metric(layout, "Tags")
        self.note = label("", "Faint", wrap=True)
        layout.addWidget(self.note)

        self.context = QPlainTextEdit()
        self.context.setObjectName("Code")
        self.context.setReadOnly(True)
        self.context.setPlaceholderText("Where this indicator appears in the analysed source.")
        if show_context:
            layout.addWidget(label("CONTEXT", "CardTitle"))
            layout.addWidget(self.context, 1)
        else:
            layout.addStretch(1)

        actions = QHBoxLayout()
        self.open_button = button("VirusTotal", "external")
        self.open_button.clicked.connect(lambda: self.table._open_vt(self.rep))
        self.whitelist_button = button("Whitelist", "shield")
        self.whitelist_button.clicked.connect(self._toggle_whitelist)
        self.copy_button = button("", "copy", tooltip="Copy defanged")
        self.copy_button.setFixedWidth(44)
        self.copy_button.clicked.connect(lambda: self.rep and copy_to_clipboard(defang(self.rep.value)))
        actions.addWidget(self.open_button)
        actions.addWidget(self.whitelist_button)
        actions.addWidget(self.copy_button)
        layout.addLayout(actions)
        self.show_reputation(None)

    @staticmethod
    def _metric(layout: QVBoxLayout, caption: str):
        row = QHBoxLayout()
        row.addWidget(label(caption, "Muted"))
        row.addStretch()
        value = label("—", selectable=True)
        value.setStyleSheet("font-weight: 600;")
        row.addWidget(value)
        layout.addLayout(row)
        return value

    def _toggle_whitelist(self) -> None:
        if self.rep is not None:
            self.table.set_whitelisted([self.rep], not self.rep.whitelisted)

    def show_reputation(self, rep: Reputation | None, context: Sequence[str] = ()) -> None:
        self.rep = rep
        clear_layout(self.badges)
        enabled = rep is not None
        for widget in (self.open_button, self.whitelist_button, self.copy_button):
            widget.setEnabled(enabled)
        if rep is None:
            self.value.setText("Select a row")
            for metric in (self.vt, self.abuse, self.origin, self.community, self.tags):
                metric.setText("—")
            self.abuse_bar.set_value(None)
            self.note.setText("")
            self.context.setPlainText("")
            return
        self.value.setText(rep.value)
        self.badges.addWidget(verdict_pill(effective_verdict(rep)))
        self.badges.addWidget(Pill(rep.kind.value, theme.MUTED))
        self.badges.addStretch()
        self.vt.setText(
            f"{rep.vt_malicious} malicious · {rep.vt_suspicious or 0} suspicious / {rep.vt_total}"
            if rep.vt_total
            else "—"
        )
        self.abuse.setText(f"{rep.abuse_score}% · {rep.abuse_reports} reports" if rep.abuse_score is not None else "—")
        # Negative = the community voted it harmful, positive = harmless.
        self.community.setText(f"{rep.vt_reputation:+d}" if rep.vt_reputation is not None else "—")
        self.abuse_bar.set_value(rep.abuse_score)
        self.origin.setText(" · ".join(x for x in (rep.country, rep.owner) if x) or "—")
        self.tags.setText(", ".join(rep.tags[:6]) or "—")
        self.note.setText(rep.note or "")
        self.whitelist_button.setText("Unwhitelist" if rep.whitelisted else "Whitelist")
        self.context.setPlainText("\n".join(context))
