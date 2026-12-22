"""Main DNS resolver — orchestrates cache, routing, transport, and logging."""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass

import dns.message
import dns.rdatatype
import dns.rcode

from dns_manager.core.cache import DnsCache
from dns_manager.core.health import HealthChecker
from dns_manager.core.routing import RuleEngine
from dns_manager.core.transport import BaseTransport, create_transport
from dns_manager.models import DnsServer, QueryLogEntry, ResolveResult

logger = logging.getLogger(__name__)


@dataclass
class ResolverConfig:
    """Configuration for the resolver."""

    cache_size: int = 4096
    max_ttl: int = 86400
    default_timeout: float = 5.0
    max_log_entries: int = 4096


class DnsResolver:
    """Main DNS resolver. Orchestrates cache → routing → transport → response."""

    def __init__(
        self,
        rule_engine: RuleEngine,
        cache: DnsCache,
        health_checker: HealthChecker,
        config: ResolverConfig | None = None,
    ):
        self.rule_engine = rule_engine
        self.cache = cache
        self.health_checker = health_checker
        self.config = config or ResolverConfig()
        self._transports: dict[str, BaseTransport] = {}
        self._log: list[QueryLogEntry] = []
        self._total_queries = 0
        self._total_errors = 0
        self._session: aiohttp.ClientSession | None = None  # type: ignore

    async def resolve(
        self, domain: str, qtype: str = "A"
    ) -> ResolveResult:
        """Resolve a domain name.

        Pipeline: cache → routing → transport → response.
        """
        self._total_queries += 1
        start = time.monotonic()

        try:
            # 1. Check cache
            cached = self.cache.get(domain, qtype)
            if cached:
                elapsed = (time.monotonic() - start) * 1000
                result = self._parse_cached(cached, domain, qtype, elapsed)
                self._log_entry(result)
                return result

            # 2. Route to group/default
            route = self.rule_engine.resolve(domain)
            if route:
                group_id, server_url, source = route
            else:
                group_id = "default"
                server_url = None
                source = "none"

            # 3. Get or create transport
            if server_url:
                transport = self._get_transport(server_url)
            else:
                # Try default upstreams
                default_server = self.health_checker.servers.get(
                    next(iter(self.health_checker.servers), None)
                )
                if default_server:
                    transport = self._get_transport(default_server.url)
                else:
                    return ResolveResult(
                        domain=domain,
                        query_type=qtype,
                        error="no_upstreams",
                        latency=(time.monotonic() - start) * 1000,
                    )

            # 4. Send query
            deadline = time.monotonic() + self.config.default_timeout
            response_msg = await transport.resolve(domain, qtype, timeout=self.config.default_timeout)

            if response_msg is None:
                self._total_errors += 1
                return ResolveResult(
                    domain=domain,
                    query_type=qtype,
                    error="timeout",
                    group=group_id,
                    latency=(time.monotonic() - start) * 1000,
                )

            # 5. Parse response
            result = self._parse_response(
                response_msg, domain, qtype, server_url, group_id, source
            )

            # 6. Cache the response
            ttl = self._get_ttl(response_msg)
            if ttl > 0:
                self.cache.put(
                    domain, qtype, response_msg.to_wire(), ttl, server_url
                )

            # 7. Log
            self._log_entry(result)
            return result

        except Exception as e:
            self._total_errors += 1
            logger.error("Resolve error for %s: %s", domain, e)
            return ResolveResult(
                domain=domain,
                query_type=qtype,
                error=str(e),
                group=group_id if "group_id" in dir() else "",
                latency=(time.monotonic() - start) * 1000,
            )

    def _get_transport(self, url: str) -> BaseTransport:
        """Get or create a transport for a server URL."""
        if url not in self._transports:
            # Infer protocol from URL scheme
            protocol = url.split("://")[0].lower() if "://" in url else "dot"
            self._transports[url] = create_transport(url, protocol)
        return self._transports[url]

    def _parse_cached(
        self, cached, domain: str, qtype: str, elapsed: float
    ) -> ResolveResult:
        """Build ResolveResult from a cached entry."""
        try:
            msg = dns.message.from_wire(cached.response_bytes)
            ips = self._extract_ips(msg)
            rcode = dns.rcode.to_text(msg.rcode())
            return ResolveResult(
                domain=domain,
                query_type=qtype,
                ips=ips,
                response_code=rcode,
                upstream=cached.upstream,
                cache_hit=True,
                latency_ms=elapsed,
                group="",
            )
        except Exception:
            return ResolveResult(
                domain=domain,
                query_type=qtype,
                cache_hit=True,
                latency_ms=elapsed,
            )

    def _parse_response(
        self,
        msg: dns.message.Message,
        domain: str,
        qtype: str,
        upstream: str,
        group_id: str,
        source: str,
    ) -> ResolveResult:
        """Parse a DNS response message into ResolveResult."""
        ips = self._extract_ips(msg)
        rcode = dns.rcode.to_text(msg.rcode())
        ttl = self._get_ttl(msg)
        return ResolveResult(
            domain=domain,
            query_type=qtype,
            ips=ips,
            response_code=rcode,
            upstream=upstream,
            cache_hit=False,
            latency_ms=0.0,
            group=group_id,
        )

    @staticmethod
    def _extract_ips(msg: dns.message.Message) -> list[str]:
        """Extract IP addresses from DNS response answers."""
        ips = []
        for section in (msg.answer, msg.additional):
            if section:
                for rrset in section:
                    for rr in rrset:
                        if hasattr(rr, "address"):
                            ips.append(rr.address)
        return ips

    @staticmethod
    def _get_ttl(msg: dns.message.Message) -> int:
        """Get minimum TTL from response."""
        min_ttl = float("inf")
        found = False
        for section in (msg.answer, msg.authority):
            if section:
                for rrset in section:
                    for rr in rrset:
                        if hasattr(rr, "ttl"):
                            min_ttl = min(min_ttl, rr.ttl)
                            found = True
        if not found:
            return 300  # default 5 minutes
        return min(min_ttl, 86400)

    def _log_entry(self, result: ResolveResult) -> None:
        """Add a query to the log, trimming if needed."""
        from datetime import datetime, timezone

        entry = QueryLogEntry(
            timestamp=datetime.now(timezone.utc),
            domain=result.domain,
            query_type=result.query_type,
            response_ip=result.ips[0] if result.ips else "",
            response_code=result.response_code,
            upstream=result.upstream,
            cache_hit=result.cache_hit,
            latency_ms=result.latency_ms,
            group=result.group,
        )
        self._log.append(entry)
        max_entries = self.config.max_log_entries
        if len(self._log) > max_entries * 2:
            # Trim to 2x max, keep most recent
            self._log = self._log[-max_entries:]

    def get_log(self, limit: int = 200, domain_filter: str = "") -> list[QueryLogEntry]:
        """Get recent log entries, optionally filtered by domain."""
        entries = self._log[-limit:]
        if domain_filter:
            entries = [e for e in entries if domain_filter.lower() in e.domain.lower()]
        return list(reversed(entries))

    def get_stats(self) -> dict:
        """Return resolver statistics."""
        cache_stats = self.cache.stats()
        server_statuses = {}
        for url in self.health_checker.servers:
            server_statuses[url] = self.health_checker.get_server_status(url)
        return {
            "total_queries": self._total_queries,
            "total_errors": self._total_errors,
            "error_rate": (
                round(self._total_errors / max(1, self._total_queries) * 100, 1)
            ),
            "cache": cache_stats,
            "log_size": len(self._log),
            "servers": server_statuses,
        }

    async def close(self) -> None:
        """Close all transports."""
        for transport in self._transports.values():
            if hasattr(transport, "close"):
                await transport.close()
        if self._session:
            await self._session.close()
