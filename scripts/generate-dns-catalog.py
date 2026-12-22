#!/usr/bin/env python3
"""Publish deterministic Smart DNS exports and preserve the last reachable catalog on check failure."""
import argparse
import base64
import concurrent.futures
import datetime
import ipaddress
import json
from pathlib import Path
import re
import subprocess
from urllib.parse import urlsplit


CATALOG = Path(__file__).resolve().parents[1] / "manager" / "dns-ai"
PROTOCOLS = {"https": ("doh", 443), "h3": ("doh3", 443), "quic": ("doq", 853), "tls": ("dot", 853)}
# Exclude by hostname across transports, ports and paths, including cached feeds.
EXCLUDED_HOSTS = {"dns.comss.one"}
STATES = {"experimental", "confirmed", "unavailable", "retired"}
SERVICES = {"chatgpt", "claude", "gemini", "grok", "openrouter"}


def parse_endpoint(url):
    if (not isinstance(url, str) or not url.isascii() or len(url) > 250
            or re.search(r"[^!-~]|[@#?\\]", url)):
        raise ValueError(f"Invalid URL: {url}")
    parsed = urlsplit(url)
    if parsed.scheme not in PROTOCOLS or not url.startswith(parsed.scheme + "://"):
        raise ValueError(f"Unsupported protocol: {url}")
    protocol, default_port = PROTOCOLS[parsed.scheme]
    host = parsed.hostname or ""
    if ("." not in host or parsed.netloc.endswith(":") or
            any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                for label in host.split("."))):
        raise ValueError(f"Public DNS hostname required: {url}")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ValueError(f"IP literals aren't allowed in the catalog: {url}")
    if not 0 < (parsed.port if parsed.port is not None else default_port) < 65536:
        raise ValueError(f"Invalid port: {url}")
    if (protocol in {"doh", "doh3"}) != bool(parsed.path and parsed.path != "/"):
        raise ValueError(f"Invalid path: {url}")
    if protocol in {"doq", "dot"} and parsed.path:
        raise ValueError(f"Unexpected path: {url}")
    return parsed, protocol, default_port


def endpoints(catalog):
    if catalog["schema"] != 2 or not 1 <= len(catalog["providers"]) <= 32:
        raise ValueError("Invalid catalog schema or provider count")
    ids, seen = set(), set()
    rows = []
    for provider in catalog["providers"]:
        name = provider["name"]
        identifier = provider["id"]
        if (not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,47}", identifier) or identifier in ids
                or not isinstance(provider["enabled"], bool) or not name or len(name.encode()) > 80
                or not 1 <= len(provider["endpoints"]) <= 8):
            raise ValueError(f"Invalid provider: {identifier}")
        ids.add(identifier)
        for endpoint in provider["endpoints"]:
            parsed, protocol, port = parse_endpoint(endpoint["url"])
            key = protocol, parsed.hostname, parsed.port or port, parsed.path
            if (key in seen or endpoint["protocol"] != protocol or endpoint["status"] not in STATES
                    or set(endpoint.get("services", [])) - SERVICES):
                raise ValueError(f"Invalid or duplicate endpoint: {endpoint['url']}")
            seen.add(key)
            rows.append((provider, endpoint))
    if len(rows) > 128:
        raise ValueError("Catalog exceeds 128 addresses")
    return rows


def dns_stamp(url):
    parsed, protocol, default_port = parse_endpoint(url)
    if protocol not in {"doh", "dot"}:
        return None

    def lp(value):
        data = value.encode("ascii")
        return bytes([len(data)]) + data

    port = parsed.port or default_port
    hostname = parsed.hostname
    if port != 443:
        hostname += f":{port}"
    # Empty address and certificate hash list. PKI verifies the published hostname.
    data = bytes([2 if protocol == "doh" else 3]) + bytes(10) + lp(hostname)
    if protocol == "doh":
        data += lp(parsed.path)
    return "sdns://" + base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def probe(binary, url):
    try:
        result = subprocess.run([binary, "dns-catalog-probe", url], timeout=7,
                                check=False, capture_output=True)
        return result.returncode == 0
    except subprocess.TimeoutExpired:
        return False


def write(path, text):
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(text, encoding="utf-8", newline="\n")
    temporary.replace(path)


def as_json(value):
    return json.dumps(value, ensure_ascii=False, indent=2) + "\n"


def read_feed(path, source):
    if path.stat().st_size > 128 * 1024:
        raise ValueError("Candidate feed too large")
    feed = json.loads(path.read_text(encoding="utf-8-sig"))
    if source == "mahiron" and isinstance(feed, dict) and feed.get("schemaVersion") == 1:
        providers = feed["providers"]
    elif source == "russiafancylists" and isinstance(feed, list):
        providers = feed
    else:
        raise ValueError("Unknown candidate feed schema")
    candidates = []
    for provider in providers:
        if source == "mahiron":
            identifier, urls = provider["id"], provider.get("doh", [])
        else:
            identifier = provider["key"]
            urls = list(provider["doh_endpoints"].values())
        if not isinstance(urls, list):
            raise ValueError("Invalid DoH list")
        for url in urls:
            _, protocol, _ = parse_endpoint(url)
            if protocol != "doh":
                raise ValueError("Expected DoH in candidate feed")
            candidates.append({"id": identifier, "name": provider["name"], "url": url})
    if not candidates:
        raise ValueError("Empty candidate feed")
    return candidates


def merge_candidates(catalog, candidates):
    rows = endpoints(catalog)
    providers = {p["id"]: p for p in catalog["providers"]}

    def key(url):
        parsed, protocol, port = parse_endpoint(url)
        return protocol, parsed.hostname, parsed.port or port, parsed.path

    seen = {key(e["url"]) for _, e in rows}
    imported = set()
    for item in candidates:
        url, identifier, name = item["url"], item["id"], item["name"]
        address = key(url)
        if address in seen or identifier == "malw" or address[1] == "dns.malw.link":
            continue
        if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,47}", identifier) or not name or len(name.encode()) > 80:
            raise ValueError("Invalid candidate provider")
        provider = providers.get(identifier)
        if (len(seen) >= 128 or (provider is None and len(providers) >= 32) or
                (provider and (not provider["enabled"] or len(provider["endpoints"]) >= 8))):
            continue
        if provider is None:
            provider = {"id": identifier, "name": name, "enabled": True, "endpoints": []}
            catalog["providers"].append(provider)
            providers[identifier] = provider
        provider["endpoints"].append({"url": url, "protocol": address[0], "status": "experimental"})
        seen.add(address)
        imported.add(url)
    return imported


def generate(directory, binary=None, feeds=None):
    catalog = json.loads((directory / "seed.json").read_text(encoding="utf-8"))
    status_path = directory / "status.json"
    previous = json.loads(status_path.read_text(encoding="utf-8")) if status_path.exists() else {}
    historical = previous.get("endpoints", {})
    discovered = previous.get("discovery", {})
    for source, path in (feeds or {}).items():
        discovered[source] = read_feed(path, source)
    for source, items in discovered.items():
        discovered[source] = [item for item in items
                              if parse_endpoint(item["url"])[0].hostname not in EXCLUDED_HOSTS]
    imported = merge_candidates(catalog, [item for key in sorted(discovered) for item in discovered[key]])
    # Keep retired seed entries in the deduplication pass only.
    for provider in catalog["providers"]:
        provider["endpoints"] = [e for e in provider["endpoints"]
                                 if e["status"] != "retired" and parse_endpoint(e["url"])[0].hostname not in EXCLUDED_HOSTS]
    catalog["providers"] = [p for p in catalog["providers"] if p["endpoints"]]
    rows = endpoints(catalog)
    active = [e["url"] for p, e in rows if p["enabled"]]
    results = {}
    if binary and active:
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as executor:
            binary = str(binary.resolve(strict=True))
            results = dict(zip(active, executor.map(lambda url: probe(binary, url), active)))
        if not any(results.values()):
            raise RuntimeError("No endpoint responded. Keeping the last published catalog.")
    now = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
    status = {}
    lists = {protocol: [] for protocol, _ in PROTOCOLS.values()}
    for provider, endpoint in rows:
        url = endpoint["url"]
        if not provider["enabled"]:
            continue
        record = historical.get(url, {}).copy()
        if url in results:
            if results[url]:
                record.update(failures=0, reachable=True, last_success=now,
                              successes=min(2, record.get("successes", 0) + 1))
                if url in imported and record["successes"] >= 2:
                    record["admitted"] = True
            else:
                record["failures"] = min(3, record.get("failures", 0) + 1)
                record["successes"] = 0
                if record["failures"] >= 2 or not record.get("last_success"):
                    record["reachable"] = False
        reachability = "untested" if not record else "reachable" if record["reachable"] else "unreachable"
        if record:
            status[url] = record
            endpoint["reachability"] = reachability
            if record.get("failures", 0) >= 2:
                endpoint["status"] = "unavailable"
            elif record["reachable"] and endpoint["status"] == "unavailable":
                endpoint["status"] = "confirmed" if endpoint.get("services") else "experimental"
        if url in imported and not record.get("admitted"):
            provider["endpoints"].remove(endpoint)
            continue
        if reachability == "reachable" or (reachability == "untested" and
                (endpoint["status"] == "confirmed" or endpoint.get("local_transport_ok") is True)):
            lists[endpoint["protocol"]].append(url)
    catalog["providers"] = [p for p in catalog["providers"] if p["endpoints"]]
    endpoints(catalog)
    snapshot = as_json(catalog)
    if len(snapshot.encode("utf-8")) > 48 * 1024:
        raise ValueError("Catalog exceeds 48 KiB")
    catalog_path = directory / "providers.json"
    if catalog_path.exists():
        old = json.loads(catalog_path.read_text(encoding="utf-8"))
        old_states = {e["url"]: e["status"] for _, e in endpoints(old)}
        new_states = {e["url"]: e["status"] for _, e in endpoints(catalog)}
        for url in sorted(old_states.keys() | new_states.keys()):
            before, after = old_states.get(url, "absent"), new_states.get(url, "absent")
            if before != after:
                print(f"- {url} ({before} → {after})")
    write(catalog_path, snapshot)
    for protocol, urls in lists.items():
        write(directory / f"{protocol}.txt", "".join(url + "\n" for url in urls))
    write(directory / "all.txt", "".join(url + "\n" for urls in lists.values() for url in urls))
    stamps = [dns_stamp(url) for protocol in ("doh", "dot") for url in lists[protocol]]
    write(directory / "sdns.txt", "".join(stamp + "\n" for stamp in stamps if stamp))
    write(status_path, as_json({"schema": 1, "origin": "github-actions", "discovery": discovered,
                                "checked_at": now if results else previous.get("checked_at"),
                                "endpoints": status}))
    print(f"Active: {len(active)}, successful probes: {sum(results.values())}, "
          f"imported: {len(imported)}, admitted: {sum(bool(status[u].get('admitted')) for u in imported if u in status)}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--probe", type=Path, help="Native SmartDNS binary to run on the runner")
    parser.add_argument("--directory", type=Path, default=CATALOG)
    parser.add_argument("--mahiron", type=Path, help="Mahiron ai-dns providers.json")
    parser.add_argument("--russiafancylists", type=Path, help="RussiaFancyLists providers.json")
    args = parser.parse_args()
    generate(args.directory, args.probe, {key: getattr(args, key) for key in ("mahiron", "russiafancylists")
                                          if getattr(args, key)})


if __name__ == "__main__":
    main()
