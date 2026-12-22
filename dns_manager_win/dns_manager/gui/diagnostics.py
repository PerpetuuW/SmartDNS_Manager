"""Diagnostics panel."""

from __future__ import annotations

import asyncio
import logging

from PySide6.QtCore import Qt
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
)

logger = logging.getLogger(__name__)


class DiagnosticsPanel(QWidget):
    """Domain checker and server diagnostics."""

    def __init__(self, application):
        super().__init__()
        self.app = application
        self._setup_ui()

    def _setup_ui(self):
        layout = QVBoxLayout(self)

        # Domain checker
        check_group = QGroupBox("Проверка домена")
        check_layout = QVBoxLayout()

        check_input_layout = QHBoxLayout()
        self.domain_input = QLineEdit()
        self.domain_input.setPlaceholderText("example.com")
        check_input_layout.addWidget(QLabel("Домен:"))
        check_input_layout.addWidget(self.domain_input)

        self.check_btn = QPushButton("Проверить")
        self.check_btn.clicked.connect(self._check_domain)
        check_input_layout.addWidget(self.check_btn)

        check_layout.addLayout(check_input_layout)

        self.check_result = QLabel("Результат появится здесь")
        self.check_result.setWordWrap(True)
        check_layout.addWidget(self.check_result)

        check_group.setLayout(check_layout)
        layout.addWidget(check_group)

        # Server test
        server_group = QGroupBox("Тест серверов")
        server_layout = QVBoxLayout()

        self.server_test_btn = QPushButton("Протестировать все серверы")
        self.server_test_btn.clicked.connect(self._test_servers)
        server_layout.addWidget(self.server_test_btn)

        self.server_test_result = QLabel("Результаты тестов:")
        self.server_test_result.setWordWrap(True)
        server_layout.addWidget(self.server_test_result)

        server_group.setLayout(server_layout)
        layout.addWidget(server_group)

        # Network info
        network_group = QGroupBox("Системный DNS")
        network_layout = QVBoxLayout()

        self.dns_status_label = QLabel("Проверка...")
        network_layout.addWidget(self.dns_status_label)

        self.check_dns_btn = QPushButton("Обновить статус")
        self.check_dns_btn.clicked.connect(self._check_dns_status)
        network_layout.addWidget(self.check_dns_btn)

        network_group.setLayout(network_layout)
        layout.addWidget(network_group)

        layout.addStretch()

    async def _check_domain_async(self, domain: str):
        """Async domain check."""
        try:
            result = await self.app.resolver.resolve(domain, "A")
            if result.error:
                self.check_result.setText(
                    f"❌ Ошибка: {result.error}\n"
                    f"Домен: {result.domain}\n"
                    f"Группа: {result.group}"
                )
            else:
                ips = ", ".join(result.ips) if result.ips else "(нет IP)"
                self.check_result.setText(
                    f"✅ Ответ:\n"
                    f"Домен: {result.domain}\n"
                    f"IP: {ips}\n"
                    f"Код: {result.response_code}\n"
                    f"Upstream: {result.upstream or '—'}\n"
                    f"Кэш: {'✓' if result.cache_hit else '—'}\n"
                    f"Задержка: {result.latency_ms:.1f}ms\n"
                    f"Группа: {result.group or 'default'}"
                )
        except Exception as e:
            self.check_result.setText(f"❌ Исключение: {e}")

    def _check_domain(self):
        domain = self.domain_input.text().strip()
        if not domain:
            return
        self.check_result.setText("Проверка...")
        asyncio.ensure_future(self._check_domain_async(domain))

    def _test_servers(self):
        """Test all configured servers."""
        stats = self.app.resolver.get_stats()
        servers = stats.get("servers", {})

        lines = ["Результаты тестов:\n"]
        for url, status in servers.items():
            is_up = status.get("is_up", False)
            latency = status.get("latency_ms")
            proto = status.get("protocol", "?").upper()
            status_text = "● Онлайн" if is_up else "○ Оффлайн"
            latency_text = f"{latency:.0f}ms" if latency else "—"
            lines.append(f"  {proto:4s} {url:50s} {status_text:10s} {latency_text}")

        self.server_test_result.setText("\n".join(lines))

    def _check_dns_status(self):
        is_active = self.app.dns_manager.is_dns_manager_active()
        if is_active:
            self.dns_status_label.setText(
                "✅ DNS Manager активен — системный DNS指向 127.0.0.1"
            )
            self.dns_status_label.setStyleSheet("color: green")
        else:
            self.dns_status_label.setText(
                "❌ DNS Manager не активен — системный DNS НЕ指向 127.0.0.1"
            )
            self.dns_status_label.setStyleSheet("color: red")
