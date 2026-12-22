"""Unit tests for DNS cache."""

import time
from datetime import datetime, timedelta, timezone

from dns_manager.core.cache import DnsCache


class TestDnsCache:
    def setup_method(self):
        self.cache = DnsCache(capacity=10)

    def test_put_and_get(self):
        self.cache.put("example.com", "A", b"response", 300, "upstream")
        entry = self.cache.get("example.com", "A")
        assert entry is not None
        assert entry.upstream == "upstream"

    def test_miss_returns_none(self):
        assert self.cache.get("nonexistent.com", "A") is None

    def test_different_qtypes(self):
        self.cache.put("example.com", "A", b"response_a", 300)
        self.cache.put("example.com", "AAAA", b"response_aaaa", 300)
        assert self.cache.get("example.com", "A") is not None
        assert self.cache.get("example.com", "AAAA") is not None
        assert self.cache.get("example.com", "MX") is None

    def test_ttl_expiration(self):
        self.cache.put("example.com", "A", b"response", 1, "upstream")
        entry = self.cache.get("example.com", "A")
        assert entry is not None
        # Wait for TTL to expire
        time.sleep(1.1)
        # Prune expired entries
        self.cache.prune()
        assert self.cache.get("example.com", "A") is None

    def test_lru_eviction(self):
        # Fill cache to capacity
        for i in range(10):
            self.cache.put(f"domain{i}.com", "A", b"response", 3600)
        assert len(self.cache) == 10

        # Add one more — should evict LRU (domain0)
        self.cache.put("domain10.com", "A", b"response", 3600)
        assert len(self.cache) == 10
        assert self.cache.get("domain0.com", "A") is None
        assert self.cache.get("domain1.com", "A") is not None

    def test_lru_order_update(self):
        self.cache.put("a.com", "A", b"resp", 3600)
        self.cache.put("b.com", "A", b"resp", 3600)
        self.cache.put("c.com", "A", b"resp", 3600)

        # Access a.com to make it most recently used
        self.cache.get("a.com", "A")
        # Order should be: [b, c, a]

        # Add more to trigger eviction (need to fill to capacity 10)
        for i in range(10, 18):
            self.cache.put(f"domain{i}.com", "A", b"resp", 3600)
        # Total: 3 + 8 = 11, but capacity is 10, so 1 evicted
        # b was LRU, so b.com should be evicted
        assert self.cache.get("b.com", "A") is None
        # c and a should still be there
        assert self.cache.get("c.com", "A") is not None
        assert self.cache.get("a.com", "A") is not None

    def test_forget(self):
        self.cache.put("example.com", "A", b"response", 300)
        assert self.cache.get("example.com", "A") is not None
        self.cache.forget("example.com", "A")
        assert self.cache.get("example.com", "A") is None

    def test_clear(self):
        self.cache.put("a.com", "A", b"r", 300)
        self.cache.put("b.com", "A", b"r", 300)
        self.cache.clear()
        assert self.cache.get("a.com", "A") is None
        assert self.cache.get("b.com", "A") is None

    def test_stats(self):
        self.cache.put("example.com", "A", b"response", 300)
        self.cache.get("example.com", "A")  # hit
        self.cache.get("other.com", "A")  # miss
        stats = self.cache.stats()
        assert stats["used"] == 1
        assert stats["hits"] == 1
        assert stats["misses"] == 1
        assert stats["hit_rate"] == 50.0

    def test_case_insensitive_domain(self):
        self.cache.put("Example.COM", "A", b"response", 300)
        assert self.cache.get("example.com", "A") is not None
        assert self.cache.get("EXAMPLE.COM", "A") is not None

    def test_capacity_zero(self):
        cache = DnsCache(capacity=0)
        cache.put("example.com", "A", b"response", 300)
        # With capacity 0, entries are stored but immediately evicted on next put
        # The entry itself is stored, but any subsequent put will evict it
        assert len(cache) == 0  # capacity 0 means nothing stays

    def test_update_existing(self):
        self.cache.put("example.com", "A", b"v1", 300)
        self.cache.put("example.com", "A", b"v2", 600)
        entry = self.cache.get("example.com", "A")
        assert entry is not None
        # Should have the new value
        assert entry.response_bytes == b"v2"
