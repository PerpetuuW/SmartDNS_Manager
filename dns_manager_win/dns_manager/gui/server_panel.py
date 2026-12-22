"""Server management panel."""

from __future__ import annotations

import logging

from PySide6.QtCore import QTimer, Qt
from PySide6.QtWidgets import (
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
    QHeaderView,
)

from dns_manager.utils.format import format_latency

logger = logging.getLogger(__name__)


class ServerPanel(QWidget):
    """Server list and management."""

    def __init__(self, application):
        super().__init__()
        self.app = application
        self._setup_ui()
        self._timer = QTimer(self)
        self._timer.timeout.connect(self._update)
        self._timer.start(5000)  # Update every 5 seconds

    def _setup_ui(self):
        layout = QVBoxLayout(self)

        # Server table
        table_group = QGroupBox("DNS-серверы")
        table_layout = QVBoxLayout()

        self.table = QTableWidget()
        self.table.setColumnCount(6)
        self.table.setHorizontalHeaderLabels([
            "Адрес", "Протокол", "Статус", "Латентность", "Успехи", "Отказы"
        ])
        self.table.horizontalHeader().setSectionResizeMode(
            0, QHeaderView.ResizeMode.Stretch
        )
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        table_layout.addWidget(self.table)

        table_group.setLayout(table_layout)
        layout.addWidget(table_group)

        # Server count
        self.count_label = QLabel("Серверов: 0")
        layout.addWidget(self.count_label)

        layout.addStretch()

    def _update(self):
        """Refresh server table."""
        stats = self.app.resolver.get_stats()
        servers = stats.get("servers", {})

        self.table.setRowCount(len(servers))
        for i, (url, status) in enumerate(servers.items()):
            # URL
            item_url = QTableWidgetItem(url)
            self.table.setItem(i, 0, item_url)

            # Protocol
            item_proto = QTableWidgetItem(status.get("protocol", "").upper())
            self.table.setItem(i, 1, item_proto)

            # Status
            is_up = status.get("is_up", False)
            item_status = QTableWidgetItem("● Онлайн" if is_up else "○ Оффлайн")
            item_status.setForeground(
                Qt.GlobalColor.darkGreen if is_up else Qt.GlobalColor.darkRed
            )
            self.table.setItem(i, 2, item_status)

            # Latency
            latency = status.get("latency_ms")
            item_latency = QTableWidgetItem(format_latency(latency))
            self.table.setItem(i, 3, item_latency)

            # Successes
            self.table.setItem(i, 4, QTableWidgetItem(str(status.get("successes", 0))))

            # Failures
            self.table.setItem(i, 5, QTableWidgetItem(str(status.get("failures", 0))))

        self.count_label.setText(f"Серверов: {len(servers)}")
