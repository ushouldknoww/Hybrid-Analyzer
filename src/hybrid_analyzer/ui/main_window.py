"""Main window: sidebar navigation + stacked pages."""

from __future__ import annotations

from PySide6.QtCore import QSize, Qt
from PySide6.QtWidgets import (
    QButtonGroup,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QPushButton,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from .. import APP_NAME, __version__
from . import theme, workers
from .context import SERVICES, AppContext
from .pages.archive import ArchivePage
from .pages.credentials import CredentialsPage
from .pages.dashboard import DashboardPage
from .pages.files import FilesPage
from .pages.ioc import IocHunterPage
from .pages.network import NetworkPage
from .pages.settings import SettingsPage
from .widgets import label

NAVIGATION = (
    ("WORKSPACE", None, None, None),
    ("overview", "Overview", "overview", DashboardPage),
    ("network", "Traffic Analysis", "network", NetworkPage),
    ("ioc", "IOC Hunter", "ioc", IocHunterPage),
    ("files", "File Inspector", "file", FilesPage),
    ("credentials", "Credential Exposure", "credentials", CredentialsPage),
    ("DATA", None, None, None),
    ("archive", "Intel Cache", "archive", ArchivePage),
    ("settings", "Settings", "settings", SettingsPage),
)


class MainWindow(QMainWindow):
    def __init__(self, ctx: AppContext):
        super().__init__()
        self.ctx = ctx
        self.setWindowTitle(APP_NAME)
        self.setWindowIcon(theme.app_icon())
        self.resize(1440, 900)
        self.setMinimumSize(1180, 760)

        central = QWidget()
        layout = QHBoxLayout(central)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        self.setCentralWidget(central)

        sidebar = QWidget()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(232)
        side = QVBoxLayout(sidebar)
        side.setContentsMargins(0, 18, 0, 14)
        side.setSpacing(2)

        brand = QHBoxLayout()
        brand.setContentsMargins(18, 0, 18, 10)
        logo = QLabel()
        logo.setPixmap(theme.app_icon().pixmap(34, 34))
        brand.addWidget(logo)
        names = QVBoxLayout()
        names.setSpacing(0)
        names.addWidget(label(APP_NAME, "Brand"))
        names.addWidget(label("Threat-hunting workbench", "BrandSub"))
        brand.addLayout(names, 1)
        side.addLayout(brand)

        self.stack = QStackedWidget()
        self.pages: dict[str, QWidget] = {}
        self.buttons: dict[str, QPushButton] = {}
        group = QButtonGroup(self)
        group.setExclusive(True)
        for key, title, icon_name, page_class in NAVIGATION:
            if page_class is None:
                side.addWidget(label(key, "SectionLabel"))
                continue
            nav = QPushButton(f"  {title}")
            nav.setObjectName("NavButton")
            nav.setCheckable(True)
            nav.setCursor(Qt.CursorShape.PointingHandCursor)
            nav.setIcon(theme.icon(icon_name, theme.MUTED, 18))
            nav.setIconSize(QSize(18, 18))
            nav.toggled.connect(
                lambda checked, b=nav, i=icon_name: b.setIcon(
                    theme.icon(i, theme.ACCENT_HOVER if checked else theme.MUTED, 18)
                )
            )
            nav.clicked.connect(lambda _=False, k=key: self.show_page(k))
            group.addButton(nav)
            side.addWidget(nav)
            self.buttons[key] = nav
            page = page_class(ctx)
            self.pages[key] = page
            self.stack.addWidget(page)
        side.addStretch()

        self.service_summary = label("", "BrandSub", wrap=True)
        self.service_summary.setContentsMargins(18, 0, 18, 4)
        side.addWidget(self.service_summary)
        version = label(f"Version {__version__} · data stays local", "BrandSub")
        version.setContentsMargins(18, 0, 18, 0)
        side.addWidget(version)
        layout.addWidget(sidebar)
        layout.addWidget(self.stack, 1)

        self.statusBar().showMessage("Ready")
        ctx.status.connect(lambda text: self.statusBar().showMessage(text, 8000))
        ctx.navigate.connect(self.show_page)
        ctx.settings_changed.connect(self._update_service_summary)
        self._update_service_summary()
        self.show_page("overview")

    def closeEvent(self, event) -> None:
        workers.cancel_all()
        super().closeEvent(event)

    def show_page(self, key: str) -> None:
        self.stack.setCurrentWidget(self.pages[key])
        self.buttons[key].setChecked(True)

    def _update_service_summary(self) -> None:
        active = [name for attr, name, _, _ in SERVICES if self.ctx.settings.has(attr)]
        self.service_summary.setText(
            f"● {len(active)}/{len(SERVICES)} intel sources connected" if active else "○ Offline mode — no API keys"
        )
