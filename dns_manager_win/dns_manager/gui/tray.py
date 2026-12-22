"""System tray icon with status indicator."""

from __future__ import annotations

from PySide6.QtGui import QAction, QIcon
from PySide6.QtWidgets import QMenu, QSystemTrayIcon, QApplication

from dns_manager.windows.service import DnsListener


class SystemTrayIcon(QSystemTrayIcon):
    """System tray icon with status and menu."""

    def __init__(self, main_window, listener: DnsListener):
        super().__init__()
        self.main_window = main_window
        self.listener = listener
        self._setup_ui()

    def _setup_ui(self):
        # Create menu
        menu = QMenu()

        self._status_action = menu.addAction("⏸ Остановлено")
        self._status_action.setEnabled(False)

        menu.addSeparator()

        start_action = QAction("▶ Запустить DNS", menu)
        start_action.triggered.connect(self._on_start)
        menu.addAction(start_action)

        stop_action = QAction("⏹ Остановить DNS", menu)
        stop_action.triggered.connect(self._on_stop)
        menu.addAction(stop_action)

        menu.addSeparator()

        show_action = QAction("Показать окно", menu)
        show_action.triggered.connect(self.main_window.show)
        menu.addAction(show_action)

        quit_action = QAction("Выход", menu)
        quit_action.triggered.connect(QApplication.quit)
        menu.addAction(quit_action)

        self.setContextMenu(menu)
        self.setToolTip("DNS Manager")
        self.activated.connect(self._on_tray_click)

    def _on_tray_click(self, reason):
        if reason == QSystemTrayIcon.ActivationReason.Trigger:
            self.main_window.show()
            self.main_window.raise_()
            self.main_window.activateWindow()

    def _on_start(self):
        self.main_window.start_dns()

    def _on_stop(self):
        self.main_window.stop_dns()

    def update_status(self, active: bool):
        """Update tray icon status."""
        if active:
            self.setIcon(self.standardIcon(self.StandardIcon.SystemLock))
            self.setToolTip("DNS Manager — Активен")
        else:
            self.setIcon(self.standardIcon(self.StandardIcon.SystemComputer))
            self.setToolTip("DNS Manager — Остановлен")
