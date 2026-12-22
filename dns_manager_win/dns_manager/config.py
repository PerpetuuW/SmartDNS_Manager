"""Configuration loading and saving."""

from __future__ import annotations

import json
from pathlib import Path


DEFAULT_CONFIG = {
    "listen_address": "127.0.0.1",
    "listen_port": 53,
    "cache_size": 4096,
    "max_ttl": 86400,
    "upstreams": [
        {"url": "tls://dns.google", "protocol": "dot"},
        {"url": "https://dns.cloudflare.com/dns-query", "protocol": "doh"},
        {"url": "https://dns.google/resolve", "protocol": "doh"},
    ],
    "fallbacks": [
        {"url": "tls://one.one.one.one", "protocol": "dot"},
        {"url": "tls://dns.quad9.net", "protocol": "dot"},
        {"url": "https://dns.adguard.com/dns-query", "protocol": "doh"},
    ],
    "groups": [],
    "rules": [],
    "manual_hosts": {},
    "server_selection": "ordered",
    "system_dns_backup": None,
}


def load_config(path: str | Path) -> dict:
    """Load JSON config from file, returning defaults if missing."""
    p = Path(path)
    if not p.exists():
        return dict(DEFAULT_CONFIG)
    with p.open("r", encoding="utf-8") as f:
        data = json.load(f)
    # Merge with defaults for missing keys
    config = dict(DEFAULT_CONFIG)
    config.update(data)
    return config


def save_config(path: str | Path, config: dict) -> None:
    """Save config dict to JSON file."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("w", encoding="utf-8") as f:
        json.dump(config, f, indent=2, ensure_ascii=False)


def get_default_config() -> dict:
    """Return a fresh default config."""
    return dict(DEFAULT_CONFIG)
