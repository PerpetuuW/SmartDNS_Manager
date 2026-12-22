"""Data models for DNS Manager."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime


@dataclass
class DnsServer:
    """Represents an upstream DNS server."""

    url: str
    protocol: str  # "doh", "dot", "doq", "doh3"
    enabled: bool = True
    # Health tracking
    last_check: datetime | None = None
    latency_ms: float | None = None
    is_up: bool = False
    failures: int = 0
    successes: int = 0
    preferred_reason: str = ""


@dataclass
class DnsRule:
    """A single domain routing rule."""

    domain: str
    rule_type: str  # "exact", "wildcard", "prefix", "suffix", "substring"
    group_id: str
    enabled: bool = True


@dataclass
class RuleGroup:
    """A group of servers for domain routing."""

    id: str
    name: str
    server_ids: list[str] = field(default_factory=list)
    selection_mode: str = "ordered"  # "ordered" or "fastest"
    enabled: bool = True
    rule_ids: list[str] = field(default_factory=list)


@dataclass
class QueryLogEntry:
    """A single DNS query log entry."""

    timestamp: datetime
    domain: str
    query_type: str  # "A", "AAAA", "CNAME", etc.
    response_ip: str = ""
    response_code: str = ""
    upstream: str = ""
    cache_hit: bool = False
    latency_ms: float = 0.0
    group: str = ""


@dataclass
class ResolveResult:
    """Result of a DNS resolution."""

    domain: str
    query_type: str
    ips: list[str] = field(default_factory=list)
    response_code: str = ""
    upstream: str = ""
    cache_hit: bool = False
    latency_ms: float = 0.0
    group: str = ""
    error: str = ""
