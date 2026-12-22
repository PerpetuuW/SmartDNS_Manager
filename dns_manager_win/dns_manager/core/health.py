"""Background health checking for upstream DNS servers."""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timezone

from dns_manager.core.transport import create_transport
from dns_manager.models import DnsServer

logger = logging.getLogger(__name__)


class HealthChecker:
    """Periodically probes all upstream servers, tracks latency and availability."""

    CHECK_INTERVAL = 30  # seconds between probes
    PROBE_TIMEOUT = 5  # seconds per probe
    FAILURE_THRESHOLD = 3  # consecutive failures to mark as down

    def __init__(self, servers: list[DnsServer]):
        self.servers = {s.url: s for s in servers}
        self._running = False
        self._task: asyncio.Task | None = None

    async def start(self) -> None:
        """Start periodic health checks."""
        if self._running:
            return
        self._running = True
        self._task = asyncio.create_task(self._check_loop())
        logger.info("Health checker started for %d servers", len(self.servers))

    async def stop(self) -> None:
        """Stop health checks."""
        self._running = False
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
        logger.info("Health checker stopped")

    async def _check_loop(self) -> None:
        """Main loop: probe all servers, then wait."""
        while self._running:
            try:
                await self._probe_all()
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error("Health check loop error: %s", e)
            await asyncio.sleep(self.CHECK_INTERVAL)

    async def _probe_all(self) -> None:
        """Probe all enabled servers concurrently."""
        tasks = []
        for url, server in self.servers.items():
            if server.enabled:
                tasks.append(self._probe_server(url))

        if not tasks:
            return

        results = await asyncio.gather(*tasks, return_exceptions=True)

        for (url, server), result in zip(
            [(url, s) for url, s in self.servers.items() if s.enabled], results
        ):
            if isinstance(result, Exception):
                server.is_up = False
                server.failures += 1
                server.latency_ms = None
            else:
                latency_ms, success = result
                server.last_check = datetime.now(timezone.utc)
                server.latency_ms = latency_ms
                if success:
                    server.is_up = True
                    server.successes += 1
                    server.failures = 0
                else:
                    server.is_up = False
                    server.failures += 1

    async def _probe_server(self, url: str) -> tuple[float, bool]:
        """Probe a single server. Returns (latency_ms, success)."""
        server = self.servers.get(url)
        if not server:
            raise ValueError(f"Unknown server: {url}")

        start = asyncio.get_event_loop().time()
        try:
            transport = create_transport(url, server.protocol)
            if hasattr(transport, "resolve"):
                result = await asyncio.wait_for(
                    transport.resolve("dns.google", "A", timeout=self.PROBE_TIMEOUT),
                    timeout=self.PROBE_TIMEOUT,
                )
                elapsed = (asyncio.get_event_loop().time() - start) * 1000
                return (elapsed, result is not None)
            else:
                elapsed = (asyncio.get_event_loop().time() - start) * 1000
                return (elapsed, False)
        except (asyncio.TimeoutError, Exception):
            elapsed = (asyncio.get_event_loop().time() - start) * 1000
            return (elapsed, False)

    def get_best_server(
        self, server_ids: list[str], mode: str = "ordered"
    ) -> DnsServer | None:
        """Select best server from a group.

        mode='ordered': return first enabled server.
        mode='fastest': return server with lowest latency.
        """
        candidates = [
            self.servers[sid]
            for sid in server_ids
            if sid in self.servers and self.servers[sid].enabled
        ]
        if not candidates:
            return None

        if mode == "fastest":
            # Prefer up servers with known latency
            up_with_latency = [
                s for s in candidates if s.is_up and s.latency_ms is not None
            ]
            if up_with_latency:
                return min(up_with_latency, key=lambda s: s.latency_ms)

        # Ordered: return first enabled
        return candidates[0]

    def get_server_status(self, url: str) -> dict:
        """Get status dict for a server."""
        server = self.servers.get(url)
        if not server:
            return {}
        return {
            "url": server.url,
            "protocol": server.protocol,
            "enabled": server.enabled,
            "is_up": server.is_up,
            "latency_ms": server.latency_ms,
            "failures": server.failures,
            "successes": server.successes,
            "last_check": server.last_check.isoformat() if server.last_check else None,
        }
