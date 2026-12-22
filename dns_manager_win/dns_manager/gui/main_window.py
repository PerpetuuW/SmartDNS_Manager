"""Main application window with tabbed interface."""

from __future__ import annotations

import logging

from PySide6.QtCore import QTimer, Qt
from PySide6.QtGui import QFont
from PySide6.QtWidgets import (
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QProgressBar,
    QPushButton,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from dns_manager.gui.diagnostics import DiagnosticsPanel
from dns_manager.gui.query_log import QueryLogPanel
from dns_manager.gui.rule_panel import RulePanel
from dns_manager.gui.server_panel import ServerPanel
from dns_manager.gui.settings import SettingsPanel
from dns_manager.gui.tray import SystemTrayIcon

logger = logging.getLogger(__name__)


class DashboardPanel(QWidget):
    """Status dashboard tab."""

    def __init__(self, application):
        super().__init__()
        self.app = application
        self._setup_ui()
        self._timer = QTimer(self)
        self._timer.timeout.connect(self._update)
        self._timer.start(2000)  # Update every 2 seconds

    def _setup_ui(self):
        layout = QVBoxLayout(self)

        # Status section
        status_group = QGroupBox("Статус")
        status_layout = QVBoxLayout()

        self.status_label = QLabel("⏸ Остановлено")
        self.status_label.setFont(QFont("", 12, QFont.Weight.Bold))
        status_layout.addWidget(self.status_label)

        self.dns_label = QLabel("Системный DNS: —")
        status_layout.addWidget(self.dns_label)

        btn_layout = QHBoxLayout()
        self.start_btn = QPushButton("▶ Запустить")
        self.start_btn.clicked.connect(self._on_start)
        self.stop_btn = QPushButton("⏹ Остановить")
        self.stop_btn.clicked.connect(self._on_stop)
        self.stop_btn.setEnabled(False)
        btn_layout.addWidget(self.start_btn)
        btn_layout.addWidget(self.stop_btn)
        status_layout.addLayout(btn_layout)

        status_group.setLayout(status_layout)
        layout.addWidget(status_group)

        # Stats section
        stats_group = QGroupBox("Статистика")
        stats_layout = QVBoxLayout()

        self.queries_label = QLabel("Запросов: 0")
        stats_layout.addWidget(self.queries_label)

        self.cache_label = QLabel("Кэш: 0 / 4096 (0%)")
        stats_layout.addWidget(self.cache_label)

        self.hit_rate_label = QLabel("Попааний в кэш: —")
        stats_layout.addWidget(self.hit_rate_label)

        self.errors_label = QLabel("Ошибок: 0 (0%)")
        stats_layout.addWidget(self.errors_label)

        stats_group.setLayout(stats_layout)
        layout.addWidget(stats_group)

        layout.addStretch()

    def _on_start(self):
        self.app.start_dns()

    def _on_stop(self):
        self.app.stop_dns()

    def _update(self):
        if not self.app.is_active:
            self.status_label.setText("⏸ Остановлено")
            self.status_label.setStyleSheet("color: gray")
            self.dns_label.setText("Системный DNS: не управляется")
            self.start_btn.setEnabled(True)
            self.stop_btn.setEnabled(False)
            return

        self.status_label.setText("● Активен")
        self.status_label.setStyleSheet("color: green")
        self.start_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)

        # Check system DNS
        is_active = self.app.dns_manager.is_dns_manager_active()
        self.dns_label.setText(
            f"Системный DNS: {'127.0.0.1 (DNS Manager)' if is_active else 'НЕ установлен'}"
        )
        self.dns_label.setStyleSheet(
            "color: green" if is_active else "color: red"
        )

        # Get stats
        stats = self.app.resolver.get_stats()
        self.queries_label.setText(
            f"Запросов: {stats['total_queries']}"
        )

        cache = stats["cache"]
        self.cache_label.setText(
            f"Кэш: {cache['used']} / {cache['capacity']} ({cache['hit_rate']}%)"
        )

        self.errors_label.setText(
            f"Ошибок: {stats['total_errors']} ({stats['error_rate']}%)"
        )


class MainWindow(QMainWindow):
    """Main application window."""

    def __init__(self, application):
        super().__init__()
        self.app = application
        self.setWindowTitle("DNS Manager")
        self.resize(1000, 700)

        # Central widget with tabs
        self.tabs = QTabWidget()

        # Dashboard
        self.dashboard = DashboardPanel(application)
        self.tabs.addTab(self.dashboard, "Обзор")

        # Servers
        self.server_panel = ServerPanel(application)
        self.tabs.addTab(self.server_panel, "Серверы")

        # Rules
        self.rule_panel = RulePanel(application)
        self.tabs.addTab(self.rule_panel, "Правила")

        # Query Log
        self.query_log = QueryLogPanel(application)
        self.tabs.addTab(self.query_log, "Журнал")

        # Diagnostics
        self.diagnostics = DiagnosticsPanel(application)
        self.tabs.addTab(self.diagnostics, "Диагностика")

        # Settings
        self.settings = SettingsPanel(application)
        self.tabs.addTab(self.settings, "Настройки")

        self.setCentralWidget(self.tabs)

        # System tray
        self.tray = SystemTrayIcon(self, application.listener)
        self.tray.show()

        # Window close -> minimize to tray
        self.aboutToClose.connect(self._on_close)

    def _on_close(self):
        self.hide()
        self.tray.hide()
        # Don't actually close — let tray handle it
        # For now, just hide

    def start_dns(self):
        """Start DNS services."""
        import asyncio

        async def _start():
            await self.app.start()
            self.tray.update_status(True)

        asyncio.ensure_future(_start())

    def stop_dns(self):
        """Stop DNS services."""
        import asyncio

        async def _stop():
            await self.app.stop()
            self.tray.update_status(False)

        asyncio.ensure_future(_stop())
