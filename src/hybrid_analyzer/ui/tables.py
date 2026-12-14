"""Generic read-only sortable table used by several pages."""

from __future__ import annotations

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QSortFilterProxyModel, Qt
from PySide6.QtGui import QColor, QFont
from PySide6.QtWidgets import QAbstractItemView, QHeaderView, QTableView

from . import theme

SORT_ROLE = Qt.ItemDataRole.UserRole + 1


class RowsModel(QAbstractTableModel):
    """Simple read-only table: rows are tuples of (display, sort) pairs."""

    def __init__(self, headers: tuple[str, ...], mono_columns: tuple[int, ...] = ()):
        super().__init__()
        self.headers = headers
        self.rows: list[tuple] = []
        self.mono_columns = mono_columns
        self._mono = QFont(theme.MONO_FONT, 9)

    def set_rows(self, rows: list[tuple]) -> None:
        self.beginResetModel()
        self.rows = rows
        self.endResetModel()

    def rowCount(self, parent=QModelIndex()) -> int:  # noqa: B008
        return 0 if parent.isValid() else len(self.rows)

    def columnCount(self, parent=QModelIndex()) -> int:  # noqa: B008
        return len(self.headers)

    def headerData(self, section, orientation, role=Qt.ItemDataRole.DisplayRole):
        if orientation == Qt.Orientation.Horizontal and role == Qt.ItemDataRole.DisplayRole:
            return self.headers[section].upper()
        return None

    def data(self, index, role=Qt.ItemDataRole.DisplayRole):
        if not index.isValid():
            return None
        display, sort = self.rows[index.row()][index.column()]
        if role == Qt.ItemDataRole.DisplayRole:
            return display
        if role == SORT_ROLE:
            return sort
        if role == Qt.ItemDataRole.FontRole and index.column() in self.mono_columns:
            return self._mono
        if role == Qt.ItemDataRole.ForegroundRole and index.column() not in self.mono_columns:
            return QColor(theme.MUTED)
        return None


def make_table(
    model: RowsModel,
    widths: tuple[int, ...],
    sort: tuple[int, Qt.SortOrder] | None = None,
) -> QTableView:
    """Sortable table. Without ``sort`` the model's own row order is kept until the user clicks a header."""
    view = QTableView()
    proxy = QSortFilterProxyModel(view)  # parented, so it lives as long as the view
    proxy.setSourceModel(model)
    proxy.setSortRole(SORT_ROLE)
    view.setModel(proxy)
    column, order = sort or (-1, Qt.SortOrder.AscendingOrder)
    view.horizontalHeader().setSortIndicator(column, order)
    view.setSortingEnabled(True)
    view.setAlternatingRowColors(True)
    view.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    view.setShowGrid(False)
    view.verticalHeader().hide()
    view.verticalHeader().setDefaultSectionSize(34)
    view.horizontalHeader().setStretchLastSection(True)
    view.horizontalHeader().setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
    view.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
    for column, width in enumerate(widths):
        view.setColumnWidth(column, width)
    return view


def cell(value, sort=None):
    return (value, value if sort is None else sort)
