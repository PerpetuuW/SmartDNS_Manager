"""UDP DNS listener on 127.0.0.1:53.

Receives DNS queries, forwards to resolver, sends responses back.
"""

from __future__ import annotations

import asyncio
import logging
import socket

import dns.message
import dns.rrset

from dns_manager.core.resolver import DnsResolver

logger = logging.getLogger(__name__)


class DnsListener:
    """UDP listener on 127.0.0.1:53 that forwards queries to the resolver."""

    def __init__(
        self,
        resolver: DnsResolver,
        bind_address: str = "127.0.0.1",
        port: int = 53,
    ):
        self.resolver = resolver
        self.bind_address = bind_address
        self.port = port
        self._running = False
        self._socket: socket.socket | None = None
        self._task: asyncio.Task | None = None
        self._queries_received = 0
        self._queries_served = 0

    async def start(self) -> None:
        """Start the UDP listener."""
        self._socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._socket.setblocking(False)
        self._socket.bind((self.bind_address, self.port))
        self._running = True
        self._task = asyncio.create_task(self._receive_loop())
        logger.info(
            "DNS listener started on %s:%d", self.bind_address, self.port
        )

    async def stop(self) -> None:
        """Stop the listener."""
        self._running = False
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
        if self._socket:
            self._socket.close()
        logger.info("DNS listener stopped")

    async def _receive_loop(self) -> None:
        """Main receive loop."""
        while self._running:
            try:
                data, addr = await self._recvfrom_async()
                self._queries_received += 1
                asyncio.create_task(self._handle_query(data, addr))
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error("Receive error: %s", e)
                await asyncio.sleep(0.1)

    async def _recvfrom_async(self) -> tuple[bytes, tuple[str, int]]:
        """Async-compatible recvfrom."""
        loop = asyncio.get_event_loop()
        return await loop.sock_recvfrom(self._socket, 4096)

    async def _handle_query(self, data: bytes, addr: tuple[str, int]) -> None:
        """Handle a single DNS query."""
        try:
            # Parse incoming query
            query_msg = dns.message.from_wire(data)
            if not query_msg.question:
                logger.warning("Query with no questions from %s", addr)
                return

            question = query_msg.question[0]
            domain = str(question.name).rstrip(".")
            qtype = dns.rdatatype.to_text(question.rdtype)

            # Resolve
            result = await self.resolver.resolve(domain, qtype)

            # Build response
            response = self._build_response(query_msg, result)

            # Send response
            response_wire = response.to_wire()
            await self._socket.sendto(response_wire, addr)  # type: ignore
            self._queries_served += 1

        except dns.message.FormError:
            logger.debug("Invalid DNS packet from %s", addr)
        except Exception as e:
            logger.error("Handle query error for %s: %s", domain if "domain" in dir() else "?", e)

    @staticmethod
    def _build_response(query: dns.message.Message, result) -> dns.message.Message:
        """Build a DNS response message from a ResolveResult."""
        response = dns.message.make_response(query)

        if result.error:
            response.set_rcode(dns.rcode.SERVFAIL)
            return response

        # Add answer section
        if result.ips:
            answer_rrset = dns.rrset.from_text(
                str(query.question[0].name),
                0,  # TTL (0 for cache-hit, real TTL would come from upstream)
                dns.rdatatype.CLASS.IN,
                query.question[0].rdtype,
            )
            for ip in result.ips:
                answer_rrset.add(dns.rdtypes.IN.A.A.from_text(ip) if query.question[0].rdtype == dns.rdatatype.A
                                 else dns.rdtypes.IN.AAAA.AAAA.from_text(ip))
            response.answer.append(answer_rrset)

        response.rcode = (
            dns.rcode.NOERROR if not result.error else dns.rcode.SERVFAIL
        )
        return response

    @property
    def stats(self) -> dict:
        return {
            "queries_received": self._queries_received,
            "queries_served": self._queries_served,
        }
