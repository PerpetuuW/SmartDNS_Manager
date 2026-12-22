"""Formatting utilities."""

from __future__ import annotations


def format_latency(ms: float | None) -> str:
    """Format latency in milliseconds."""
    if ms is None:
        return "—"
    if ms < 1:
        return f"{ms * 1000:.0f}ms"
    if ms < 100:
        return f"{ms:.1f}ms"
    return f"{ms:.0f}ms"


def format_size(n: int) -> str:
    """Format byte count to human-readable."""
    for unit in ("B", "KiB", "MiB", "GiB"):
        if abs(n) < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TiB"


def format_query_type(qtype: str) -> str:
    """Normalize query type display."""
    mapping = {
        "A": "A",
        "AAAA": "AAAA",
        "CNAME": "CNAME",
        "MX": "MX",
        "NS": "NS",
        "PTR": "PTR",
        "SOA": "SOA",
        "SRV": "SRV",
        "TXT": "TXT",
        "HTTPS": "HTTPS",
        "SVCB": "SVCB",
    }
    return mapping.get(qtype.upper(), qtype.upper())


def format_rcode(code: int) -> str:
    """Format DNS RCODE."""
    codes = {
        0: "NOERROR",
        1: "FORMERR",
        2: "SERVFAIL",
        3: "NXDOMAIN",
        4: "NOTIMP",
        5: "REFUSED",
    }
    return codes.get(code, f"RCODE_{code}")
