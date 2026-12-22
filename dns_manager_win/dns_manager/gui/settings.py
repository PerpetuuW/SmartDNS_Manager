"""Settings panel."""

from __future__ import annotations

import logging

from PySide6.QtWidgets import (
    QCheckBox,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

logger = logging.getLogger(__name__)


class SettingsPanel(QWidget):
    """Application settings."""

    def __init__(self, application):
        super().__init__()
        self.app = application
        self._setup_ui()

    def _setup_ui(self):
        layout = QVBoxLayout(self)

        # Network settings
        network_group = QGroupBox("Сеть")
        network_layout = QVBoxLayout()

        # Listen address
        addr_layout = QHBoxLayout()
        addr_layout.addWidget(QLabel("Адрес прослушки:"))
        self.addr_input = QLineEdit()
        self.addr_input.setText(self.app.config.get("listen_address", "127.0.0.1"))
        addr_layout.addWidget(self.addr_input)
        network_layout.addLayout(addr_layout)

        # Listen port
        port_layout = QHBoxLayout()
        port_layout.addWidget(QLabel("Порт:"))
        self.port_input = QSpinBox()
        self.port_input.setRange(1, 65535)
        self.port_input.setValue(self.app.config.get("listen_port", 53))
        port_layout.addWidget(self.port_input)
        network_layout.addLayout(port_layout)

        network_group.setLayout(network_layout)
        layout.addWidget(network_group)

        # Cache settings
        cache_group = QGroupBox("Кэш")
        cache_layout = QVBoxLayout()

        cache_size_layout = QHBoxLayout()
        cache_size_layout.addWidget(QLabel("Размер кэша:"))
        self.cache_size_input = QSpinBox()
        self.cache_size_input.setRange(256, 65536)
        self.cache_size_input.setSingleStep(256)
        self.cache_size_input.setValue(self.app.config.get("cache_size", 4096))
        cache_size_layout.addWidget(self.cache_size_input)
        cache_layout.addLayout(cache_size_layout)

        cache_group.setLayout(cache_layout)
        layout.addWidget(cache_group)

        # System DNS
        sys_group = QGroupBox("Системный DNS")
        sys_layout = QVBoxLayout()

        self.sys_dns_label = QLabel("Статус: проверка...")
        sys_layout.addWidget(self.sys_dns_label)

        btn_layout = QHBoxLayout()
        self.enable_dns_btn = QPushButton("Включить управление DNS")
        self.enable_dns_btn.clicked.connect(self._enable_dns)
        btn_layout.addWidget(self.enable_dns_btn)

        self.disable_dns_btn = QPushButton("Отключить управление DNS")
        self.disable_dns_btn.clicked.connect(self._disable_dns)
        self.disable_dns_btn.setEnabled(False)
        btn_layout.addWidget(self.disable_dns_btn)

        sys_layout.addLayout(btn_layout)
        sys_group.setLayout(sys_layout)
        layout.addWidget(sys_group)

        # Actions
        action_group = QGroupBox("Действия")
        action_layout = QVBoxLayout()

        self.clear_cache_btn = QPushButton("Очистить кэш")
        self.clear_cache_btn.clicked.connect(self._clear_cache)
        action_layout.addWidget(self.clear_cache_btn)

        self.save_btn = QPushButton("Сохранить настройки")
        self.save_btn.clicked.connect(self._save_settings)
        action_layout.addWidget(self.save_btn)

        action_group.setLayout(action_layout)
        layout.addWidget(action_group)

        layout.addStretch()

        # Update status
        self._update_status()

    def _update_status(self):
        is_active = self.app.dns_manager.is_dns_manager_active()
        if is_active:
            self.sys_dns_label.setText("✅ Управление DNS активно")
            self.enable_dns_btn.setEnabled(False)
            self.disable_dns_btn.setEnabled(True)
        else:
            self.sys_dns_label.setText("❌ Управление DNS не активно")
            self.enable_dns_btn.setEnabled(True)
            self.disable_dns_btn.setEnabled(False)

    def _enable_dns(self):
        """Enable DNS management (set system DNS to 127.0.0.1)."""
        backup = self.app.dns_manager.backup_current_dns()
        if backup:
            self.app.config["system_dns_backup"] = backup
            self._save_config()

        ok = self.app.dns_manager.set_dns()
        if ok:
            self._update_status()
            logger.info("DNS management enabled")
        else:
            from PySide6.QtWidgets import QMessageBox
            QMessageBox.warning(
                self,
                "Ошибка",
                "Не удалось установить DNS. Возможно, нужны права администратора.",
            )

    def _disable_dns(self):
        """Disable DNS management (restore system DNS)."""
        ok = self.app.dns_manager.restore_dns(
            self.app.config.get("system_dns_backup")
        )
        if ok:
            self._update_status()
            logger.info("DNS management disabled")
        else:
            from PySide6.QtWidgets import QMessageBox
            QMessageBox.warning(
                self,
                "Ошибка",
                "Не удалось восстановить DNS.",
            )

    def _clear_cache(self):
        """Clear DNS cache."""
        self.app.cache.clear()
        from PySide6.QtWidgets import QMessageBox
        QMessageBox.information(
            self, "Кэш", "Кэш DNS очищен."
        )

    def _save_settings(self):
        """Save settings to config."""
        self.app.config["listen_address"] = self.addr_input.text()
        self.app.config["listen_port"] = self.port_input.value()
        self.app.config["cache_size"] = self.cache_size_input.value()

        self._save_config()
        from PySide6.QtWidgets import QMessageBox
        QMessageBox.information(
            self, "Настройки", "Настройки сохранены. Для применения перезапустите DNS."
        )

    def _save_config(self):
        from dns_manager.config import save_config
        save_config(self.app.config_path, self.app.config)
