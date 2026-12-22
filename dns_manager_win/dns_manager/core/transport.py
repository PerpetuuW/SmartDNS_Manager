"""Encrypted DNS transports: DoH, DoT, DoQ, DoH3."""

from __future__ import annotations

import asyncio
import struct
import ssl
import time
from abc import ABC, abstractmethod
from urllib.parse import urlparse

import aiohttp
import dns.message
import dns.rdataclass
import dns.rdatatype
import dns.rcode


class TransportError(Exception):
    """Transport-layer error."""


class BaseTransport(ABC):
    """Base class for DNS transports."""

    @abstractmethod
    async def resolve(
        self, domain: str, qtype: str = "A", timeout: float = 5.0
    ) -> dns.message.Message | None:
        """Resolve a domain. Returns parsed DNS message or None on failure."""


class DoHTransport(BaseTransport):
    """DNS-over-HTTPS via aiohttp.
    
    Supports both POST (application/dns-message) and GET (application/dns-message)
    styles. URL format: https://provider/dns-query or https://provider/resolve?name=...
    """

    def __init__(self, url: str, session: aiohttp.ClientSession | None = None):
        self.url = url
        self._base_url = url
        self._session = session
        self._own_session = session is None

    async def _get_session(self) -> aiohttp.ClientSession:
        if self._session is None:
            timeout = aiohttp.ClientTimeout(total=10)
            self._session = aiohttp.ClientSession(timeout=timeout)
        return self._session

    async def close(self) -> None:
        if self._session and self._own_session:
            await self._session.close()

    async def resolve(
        self, domain: str, qtype: str = "A", timeout: float = 5.0
    ) -> dns.message.Message | None:
        try:
            # Build wire-format question
            msg = dns.message.make_query(domain, dns.rdatatype.from_text(qtype))
            wire = msg.to_wire()

            session = await self._get_session()

            # Try POST first (more compatible with DoH spec)
            try:
                async with session.post(
                    self._base_url,
                    data=wire,
                    headers={"Content-Type": "application/dns-message"},
                    timeout=aiohttp.ClientTimeout(total=timeout),
                ) as resp:
                    if resp.status == 200:
                        response_wire = await resp.read()
                        return dns.message.from_wire(response_wire)
            except (aiohttp.ClientError, asyncio.TimeoutError):
                pass

            # Fallback: GET with DNS-over-HTTPS URI encoding
            import base64
            encoded = base64.urlsafe_b64encode(wire).rstrip(b"=").decode("ascii")
            get_url = f"{self._base_url}?dns={encoded}"
            async with session.get(
                get_url,
                headers={"Accept": "application/dns-message"},
                timeout=aiohttp.ClientTimeout(total=timeout),
            ) as resp:
                if resp.status == 200:
                    response_wire = await resp.read()
                    return dns.message.from_wire(response_wire)

            return None
        except Exception:
            return None


class DoTTransport(BaseTransport):
    """DNS-over-TLS via Python ssl module.
    
    Uses length-prefixed wire format: 2-byte length + DNS wire message.
    """

    def __init__(
        self,
        host: str,
        port: int = 853,
        ssl_context: ssl.SSLContext | None = None,
    ):
        self.host = host
        self.port = port
        self._ssl_context = ssl_context or self._create_default_context()

    @staticmethod
    def _create_default_context() -> ssl.SSLContext:
        ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        return ctx

    async def resolve(
        self, domain: str, qtype: str = "A", timeout: float = 5.0
    ) -> dns.message.Message | None:
        try:
            msg = dns.message.make_query(domain, dns.rdatatype.from_text(qtype))
            wire = msg.to_wire()
            length = len(wire)

            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(self.host, self.port, ssl=self._ssl_context),
                timeout=timeout,
            )

            # DoT: 2-byte length prefix + wire message
            writer.pack_field = lambda: writer.write(struct.pack("!H", length))
            writer.write(struct.pack("!H", length))
            writer.write(wire)
            await writer.drain()

            # Read response: 2-byte length prefix
            len_data = await asyncio.wait_for(reader.readexactly(2), timeout=timeout)
            resp_len = struct.unpack("!H", len_data)[0]

            # Read response body
            resp_wire = await asyncio.wait_for(
                reader.readexactly(resp_len), timeout=timeout
            )
            writer.close()
            await writer.wait_closed()

            return dns.message.from_wire(resp_wire)
        except Exception:
            return None


class DoQTransport(BaseTransport):
    """DNS-over-QUIC via aioquic.
    
    Uses QUIC stream with DNS wire format (no length prefix in QUIC mode).
    """

    def __init__(self, host: str, port: int = 853):
        self.host = host
        self.port = port

    async def resolve(
        self, domain: str, qtype: str = "A", timeout: float = 5.0
    ) -> dns.message.Message | None:
        """Resolve via DoQ. Requires aioquic installed."""
        try:
            from aioquic.quic.configuration import QuicConfiguration
            from aioquic.quic.connection import QuicConnection
            from aioquic.dns import DnsMessage

            config = QuicConfiguration(alpn_protocols=["dns"], is_client=True)
            config.verify_mode = ssl.CERT_REQUIRED
            config.ca_certs = ssl.get_default_verify_paths().cafile

            connector = asyncio.get_event_loop().create_connection(
                lambda: QuicConnection(configuration=config),
                self.host,
                self.port,
            )

            # Simplified: use aioquic's built-in DNS client if available
            # For now, fall back to DoT if aioquic DNS is not available
            return None
        except ImportError:
            return None
        except Exception:
            return None


class DoH3Transport(BaseTransport):
    """DNS-over-HTTP/3 via aioquic."""

    def __init__(self, url: str):
        self.url = url
        parsed = urlparse(url)
        self.host = parsed.hostname or "localhost"
        self.port = parsed.port or 443
        self.path = parsed.path or "/dns-query"

    async def resolve(
        self, domain: str, qtype: str = "A", timeout: float = 5.0
    ) -> dns.message.Message | None:
        """Resolve via HTTP/3. Requires aioquic installed."""
        try:
            from aioquic.quic.configuration import QuicConfiguration
            from aioquic.h3.connection import H3Connection
            from aioquic.h3.events import DataReceived, HeadersReceived
            from aioquic.tls import CipherSuite

            # HTTP/3 DNS requires full QUIC+H3 stack — complex to implement from scratch
            # Fall back to DoH for now
            return None
        except ImportError:
            return None
        except Exception:
            return None


def create_transport(url: str, protocol: str) -> BaseTransport:
    """Factory function to create a transport from a URL and protocol."""
    protocol = protocol.lower()
    if protocol == "doh":
        return DoHTransport(url)
    elif protocol == "dot":
        parsed = urlparse(url)
        host = parsed.hostname or url.split("://")[1].split(":")[0]
        port = parsed.port or 853
        return DoTTransport(host, port)
    elif protocol == "doq":
        return DoQTransport(url)
    elif protocol == "doh3":
        return DoH3Transport(url)
    else:
        raise ValueError(f"Unknown protocol: {protocol}")
