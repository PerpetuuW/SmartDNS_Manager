"""Query log viewer."""

from __future__ import annotations

import logging

from PySide6.QtCore import QTimer, Qt
from PySide6.QtWidgets import (
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
    QHeaderView,
)

logger = logging.getLogger(__name__)


class QueryLogPanel(QWidget):
    """DNS query log with search and filtering."""

    def __init__(self, application):
        super().__init__()
        self.app = application
        self._setup_ui()
        self._timer = QTimer(self)
        self._timer.timeout.connect(self._update)
        self._timer.start(2000)  # Update every 2 seconds

    def _setup_ui(self):
        layout = QVBoxLayout(self)

        # Search
        search_group = QGroupBox("Поиск")
        search_layout = QHBoxLayout()

        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("Поиск по домену, IP, upstream...")
        search_layout.addWidget(QLabel("Поиск:"))
        search_layout.addWidget(self.search_input)

        self.clear_btn = QPushButton("Очистить")
        self.clear_btn.clicked.connect(self._clear_log)
        search_layout.addWidget(self.clear_btn)

        search_group.setLayout(search_layout)
        layout.addWidget(search_group)

        # Log table
        log_group = QGroupBox("Журнал запросов")
        log_layout = QVBoxLayout()

        self.table = QTableWidget()
        self.table.setColumnCount(7)
        self.table.setHorizontalHeaderLabels([
            "Время", "Домен", "Тип", "IP", "Upstream", "Кэш", "Задержка"
        ])
        self.table.horizontalHeader().setSectionResizeMode(
            1, QHeaderView.ResizeMode.Stretch
        )
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.verticalHeader().setVisible(False)
        log_layout.addWidget(self.table)

        log_group.setLayout(log_layout)
        layout.addWidget(log_group)

        # Entry count
        self.count_label = QLabel("Записей: 0")
        layout.addWidget(self.count_label)

        layout.addStretch()

    def _update(self):
        """Refresh query log."""
        filter_text = self.search_input.text().strip()
        entries = self.app.resolver.get_log(limit=200, domain_filter=filter_text)

        self.table.setRowCount(len(entries))
        for i, entry in enumerate(entries):
            # Timestamp
            ts = entry.timestamp.strftime("%H:%M:%S")
            self.table.setItem(i, 0, QTableWidgetItem(ts))

            # Domain
            self.table.setItem(i, 1, QTableWidgetItem(entry.domain))

            # Type
            self.table.setItem(i, 2, QTableWidgetItem(entry.query_type))

            # IP
            self.table.setItem(i, 3, QTableWidgetItem(entry.response_ip))

            # Upstream
            upstream = entry.upstream or "—"
            self.table.setItem(i, 4, QTableWidgetItem(upstream))

            # Cache hit
            cache_text = "✓" if entry.cache_hit else "—"
            cache_item = QTableWidgetItem(cache_text)
            if entry.cache_hit:
                cache_item.setForeground(Qt.GlobalColor.darkGreen)
            self.table.setItem(i, 5, cache_item)

            # Latency
            latency = f"{entry.latency_ms:.1f}ms"
            self.table.setItem(i, 6, QTableWidgetItem(latency))

        self.count_label.setText(f"Записей: {len(entries)}")

    def _clear_log(self):
        """Clear the displayed log."""
        self.table.setRowCount(0)
        self.count_label.setText("Записей: 0")
