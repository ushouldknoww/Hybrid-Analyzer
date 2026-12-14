"""Entry point: ``python -m hybrid_analyzer`` or the ``hybrid-analyzer`` command."""

from __future__ import annotations

import logging
import sys


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")

    from PySide6.QtWidgets import QApplication

    from . import APP_NAME
    from .core.cache import Cache
    from .core.config import SettingsStore, data_dir
    from .ui import theme
    from .ui.context import AppContext
    from .ui.main_window import MainWindow

    app = QApplication(sys.argv)
    app.setApplicationName(APP_NAME)
    app.setWindowIcon(theme.app_icon())
    theme.load_fonts()
    app.setStyleSheet(theme.STYLESHEET)

    ctx = AppContext(Cache(data_dir() / "intel-cache.db"), SettingsStore())
    window = MainWindow(ctx)
    window.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
