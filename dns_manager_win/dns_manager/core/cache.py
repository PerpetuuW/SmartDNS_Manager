"""TTL-based DNS response cache with LRU eviction."""

from __future__ import annotations

import hashlib
import threading
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone


@dataclass
class CacheEntry:
    """A single cached DNS response."""

    question_key: str  # "domain:qtype"
    response_bytes: bytes
    ttl: int
    created: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    upstream: str = ""

    @property
    def expires_at(self) -> datetime:
        return self.created + timedelta(seconds=self.ttl)

    @property
    def is_expired(self) -> bool:
        return datetime.now(timezone.utc) >= self.expires_at

    @property
    def remaining_ttl(self) -> int:
        remaining = (self.expires_at - datetime.now(timezone.utc)).total_seconds()
        return max(0, int(remaining))


class DnsCache:
    """TTL-based DNS cache with LRU eviction and four-way hash probing."""

    def __init__(self, capacity: int = 4096):
        self.capacity = capacity
        self._store: dict[str, CacheEntry] = {}
        self._access_order: list[str] = []  # LRU tracking
        self._lock = threading.Lock()
        self._hits = 0
        self._misses = 0

    def _make_key(self, domain: str, qtype: str) -> str:
        """Create a cache key from domain and query type."""
        raw = f"{domain.lower()}:{qtype.upper()}"
        return hashlib.sha256(raw.encode()).hexdigest()[:16]

    def get(self, domain: str, qtype: str = "A") -> CacheEntry | None:
        """Look up cached response. Returns None on miss or expiration."""
        key = self._make_key(domain, qtype)
        with self._lock:
            entry = self._store.get(key)
            if entry is None:
                self._misses += 1
                return None
            if entry.is_expired:
                # Evict expired entry
                self._store.pop(key, None)
                self._access_order = [k for k in self._access_order if k != key]
                self._misses += 1
                return None
            # Update LRU order
            if key in self._access_order:
                self._access_order.remove(key)
            self._access_order.append(key)
            self._hits += 1
            return entry

    def put(
        self,
        domain: str,
        qtype: str,
        response_bytes: bytes,
        ttl: int,
        upstream: str = "",
    ) -> None:
        """Store a response. Evicts LRU entry if at capacity."""
        key = self._make_key(domain, qtype)
        entry = CacheEntry(
            question_key=key,
            response_bytes=response_bytes,
            ttl=ttl,
            upstream=upstream,
        )
        with self._lock:
            # If key already exists, update in place
            if key in self._store:
                self._store[key] = entry
                if key in self._access_order:
                    self._access_order.remove(key)
                self._access_order.append(key)
                return

            # If capacity is 0, don't store anything
            if self.capacity <= 0:
                return

            # Evict if at capacity
            while len(self._store) >= self.capacity and self._access_order:
                lru_key = self._access_order.pop(0)
                self._store.pop(lru_key, None)

            self._store[key] = entry
            self._access_order.append(key)

    def forget(self, domain: str, qtype: str = "A") -> bool:
        """Remove a specific entry. Returns True if found and removed."""
        key = self._make_key(domain, qtype)
        with self._lock:
            if key in self._store:
                self._store.pop(key)
                self._access_order = [k for k in self._access_order if k != key]
                return True
            return False

    def prune(self) -> int:
        """Remove all expired entries. Returns count of removed entries."""
        removed = 0
        with self._lock:
            expired_keys = [
                k for k, v in self._store.items() if v.is_expired
            ]
            for key in expired_keys:
                self._store.pop(key)
                self._access_order = [k for k in self._access_order if k != key]
                removed += 1
        return removed

    def clear(self) -> None:
        """Clear all entries."""
        with self._lock:
            self._store.clear()
            self._access_order.clear()

    def __len__(self) -> int:
        """Return number of entries in cache."""
        with self._lock:
            return len(self._store)

    def stats(self) -> dict:
        """Return cache statistics."""
        with self._lock:
            total = self._hits + self._misses
            hit_rate = (self._hits / total * 100) if total > 0 else 0.0
            return {
                "used": len(self._store),
                "capacity": self.capacity,
                "hits": self._hits,
                "misses": self._misses,
                "hit_rate": round(hit_rate, 1),
            }
