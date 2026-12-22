"""Rule groups editor."""

from __future__ import annotations

import logging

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


class RulePanel(QWidget):
    """Domain routing rules editor."""

    def __init__(self, application):
        super().__init__()
        self.app = application
        self._setup_ui()

    def _setup_ui(self):
        layout = QVBoxLayout(self)

        # Manual hosts
        hosts_group = QGroupBox("Ручные HOSTS-записи")
        hosts_layout = QVBoxLayout()

        self.hosts_table = QTableWidget()
        self.hosts_table.setColumnCount(2)
        self.hosts_table.setHorizontalHeaderLabels(["Домен", "IP-адрес"])
        hosts_layout.addWidget(self.hosts_table)

        # Add host form
        add_layout = QHBoxLayout()
        self.host_domain_input = QLineEdit()
        self.host_domain_input.setPlaceholderText("Домен (например, nas.local)")
        add_layout.addWidget(QLabel("Домен:"))
        add_layout.addWidget(self.host_domain_input)
        add_layout.addWidget(QLabel("IP:"))
        self.host_ip_input = QLineEdit()
        self.host_ip_input.setPlaceholderText("192.168.1.100")
        add_layout.addWidget(self.host_ip_input)

        self.add_host_btn = QPushButton("Добавить")
        self.add_host_btn.clicked.connect(self._add_host)
        add_layout.addWidget(self.add_host_btn)

        hosts_layout.addLayout(add_layout)
        hosts_group.setLayout(hosts_layout)
        layout.addWidget(hosts_group)

        # Rules
        rules_group = QGroupBox("Правила маршрутизации")
        rules_layout = QVBoxLayout()

        self.rules_table = QTableWidget()
        self.rules_table.setColumnCount(4)
        self.rules_table.setHorizontalHeaderLabels([
            "Домен/маска", "Тип", "Группа", "Включено"
        ])
        rules_layout.addWidget(self.rules_table)

        # Add rule form
        rule_layout = QHBoxLayout()
        self.rule_domain_input = QLineEdit()
        self.rule_domain_input.setPlaceholderText(
            "Домен (*.ru, lord*, *example.com, *фрагмент*)"
        )
        rule_layout.addWidget(QLabel("Маска:"))
        rule_layout.addWidget(self.rule_domain_input)

        self.rule_group_input = QLineEdit()
        self.rule_group_input.setPlaceholderText("Группа (default)")
        rule_layout.addWidget(QLabel("Группа:"))
        rule_layout.addWidget(self.rule_group_input)

        self.add_rule_btn = QPushButton("Добавить правило")
        self.add_rule_btn.clicked.connect(self._add_rule)
        rule_layout.addWidget(self.add_rule_btn)

        rules_layout.addLayout(rule_layout)
        rules_group.setLayout(rules_layout)
        layout.addWidget(rules_group)

        layout.addStretch()

        # Load existing data
        self._load_hosts()

    def _load_hosts(self):
        """Load manual hosts from config."""
        hosts = self.app.config.get("manual_hosts", {})
        self.hosts_table.setRowCount(len(hosts))
        for i, (domain, ips) in enumerate(hosts.items()):
            self.hosts_table.setItem(i, 0, QTableWidgetItem(domain))
            self.hosts_table.setItem(i, 1, QTableWidgetItem(", ".join(ips)))

    def _add_host(self):
        """Add a manual host entry."""
        domain = self.host_domain_input.text().strip().lower()
        ip = self.host_ip_input.text().strip()
        if not domain or not ip:
            return

        hosts = self.app.config.get("manual_hosts", {})
        if domain not in hosts:
            hosts[domain] = [ip]
        elif ip not in hosts[domain]:
            hosts[domain].append(ip)

        self.app.config["manual_hosts"] = hosts
        self.host_domain_input.clear()
        self.host_ip_input.clear()
        self._load_hosts()

    def _add_rule(self):
        """Add a routing rule."""
        domain = self.rule_domain_input.text().strip()
        group = self.rule_group_input.text().strip() or "default"
        if not domain:
            return

        from dns_manager.models import DnsRule
        from dns_manager.utils.domain_matcher import classify_rule

        rule = DnsRule(
            domain=domain,
            rule_type=classify_rule(domain),
            group_id=group,
        )
        self.app.rule_engine.add_rule(rule)

        self.rule_domain_input.clear()
        self.rule_group_input.clear()
        logger.info("Rule added: %s -> %s", domain, group)
