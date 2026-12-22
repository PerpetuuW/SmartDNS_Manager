"""Entry point for DNS Manager Windows application."""

from __future__ import annotations

import asyncio
import logging
import sys
from pathlib import Path

from dns_manager.config import load_config, save_config
from dns_manager.core.cache import DnsCache
from dns_manager.core.health import HealthChecker
from dns_manager.core.resolver import DnsResolver, ResolverConfig
from dns_manager.core.routing import RuleEngine
from dns_manager.models import DnsRule, DnsServer, RuleGroup
from dns_manager.windows.dns_manager import WindowsDnsManager
from dns_manager.windows.service import DnsListener
from dns_manager.gui.main_window import MainWindow

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("dns_manager")


class DnsApplication:
    """Main application orchestrating all components."""

    def __init__(self):
        self.config_path = Path(__file__).parent.parent / "config.json"
        self.config = load_config(self.config_path)
        self.dns_manager = WindowsDnsManager()
        self.cache = DnsCache(self.config.get("cache_size", 4096))
        self.rule_engine = RuleEngine(
            groups=[],
            rules=[],
            manual_hosts=self.config.get("manual_hosts", {}),
        )
        self.resolver_config = ResolverConfig(
            cache_size=self.config.get("cache_size", 4096),
        )

        # Create default upstream servers
        upstreams = []
        for u in self.config.get("upstreams", []):
            upstreams.append(DnsServer(url=u["url"], protocol=u.get("protocol", "dot")))
        for f in self.config.get("fallbacks", []):
            upstreams.append(DnsServer(url=f["url"], protocol=f.get("protocol", "dot")))

        self.health_checker = HealthChecker(upstreams)
        self.resolver = DnsResolver(
            rule_engine=self.rule_engine,
            cache=self.cache,
            health_checker=self.health_checker,
            config=self.resolver_config,
        )
        self.listener = DnsListener(
            resolver=self.resolver,
            bind_address=self.config.get("listen_address", "127.0.0.1"),
            port=self.config.get("listen_port", 53),
        )
        self.window: MainWindow | None = None
        self._active = False

    async def start(self) -> None:
        """Start all components."""
        logger.info("Starting DNS Manager...")

        # 1. Start health checker
        await self.health_checker.start()

        # 2. Start DNS listener
        await self.listener.start()

        # 3. Set system DNS to 127.0.0.1
        backup = self.dns_manager.backup_current_dns()
        if backup:
            self.config["system_dns_backup"] = backup
            save_config(self.config_path, self.config)

        set_ok = self.dns_manager.set_dns()
        if set_ok:
            logger.info("System DNS set to 127.0.0.1")
        else:
            logger.warning("Failed to set system DNS — may need Administrator privileges")

        self._active = True

        # 4. Show GUI
        self.window = MainWindow(self)
        self.window.show()

    async def stop(self) -> None:
        """Stop all components and restore system DNS."""
        logger.info("Stopping DNS Manager...")
        self._active = False

        # Restore system DNS
        if self.config.get("system_dns_backup"):
            restored = self.dns_manager.restore_dns(self.config["system_dns_backup"])
            if restored:
                logger.info("System DNS restored")
            else:
                logger.warning("Failed to restore system DNS")

        # Stop components
        await self.listener.stop()
        await self.health_checker.stop()
        await self.resolver.close()

        logger.info("DNS Manager stopped")

    @property
    def is_active(self) -> bool:
        return self._active


def main() -> None:
    """Entry point."""
    from PySide6.QtWidgets import QApplication
    from PySide6.QtCore import Qt

    # High DPI support
    QApplication.setHighDpiScaleFactorRoundingPolicy(
        Qt.HighDpiScaleFactorRoundingPolicy.PassThrough
    )

    app = QApplication(sys.argv)
    app.setApplicationName("DNS Manager")
    app.setOrganizationName("SmartDNS")

    application = DnsApplication()

    async def start_app():
        await application.start()
        sys.exit(app.exec())

    try:
        asyncio.run(start_app())
    except KeyboardInterrupt:
        asyncio.run(application.stop())


if __name__ == "__main__":
    main()
