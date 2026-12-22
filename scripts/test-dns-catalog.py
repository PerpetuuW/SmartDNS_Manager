#!/usr/bin/env python3
"""Offline regressions for discovery, admission and published resolver lists."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location("catalog", Path(__file__).with_name("generate-dns-catalog.py"))
catalog = importlib.util.module_from_spec(spec)
spec.loader.exec_module(catalog)


class CatalogTests(unittest.TestCase):
    known = "https://known.example/dns-query"
    new = "https://new.example/dns-query"
    retired = "https://old.example/dns-query"

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        self.seed = self.directory / "seed.json"
        self.seed.write_text(json.dumps({"schema": 2, "providers": [{
            "id": "known", "name": "Known", "enabled": True, "endpoints": [
                {"url": self.known, "protocol": "doh", "status": "confirmed", "services": ["claude"]},
                {"url": self.retired, "protocol": "doh", "status": "retired"}]}]}))
        self.rfl = self.directory / "rfl.json"
        self.rfl.write_text(json.dumps([{"key": "other", "name": "Other", "doh_endpoints": {
            "new": self.new, "duplicate": self.known.replace(".example/", ".example:443/"),
            "excluded": self.retired}}]))
        self.mahiron = self.directory / "ai.json"
        self.mahiron.write_text(json.dumps({"schemaVersion": 1, "providers": [
            {"id": "other", "name": "Other", "doh": [self.new]},
            {"id": "malw", "name": "Malw", "doh": ["https://dns.malw.link/dns-query"]}]}))
        self.results = {self.known: True, self.new: True}

    def check(self, feeds=None):
        with patch.object(catalog, "probe", side_effect=lambda _, url: self.results[url]) as probe:
            catalog.generate(self.directory, self.seed, feeds)
            self.assertCountEqual([args.args[1] for args in probe.call_args_list], self.results)
        data = json.loads((self.directory / "providers.json").read_text())
        return {e["url"]: e for _, e in catalog.endpoints(data)}

    def test_discovery_recovery_and_last_good(self):
        feeds = {"mahiron": self.mahiron, "russiafancylists": self.rfl}
        self.assertNotIn(self.new, self.check(feeds))
        self.results[self.new] = False
        self.assertNotIn(self.new, self.check())
        self.results[self.new] = True
        self.assertNotIn(self.new, self.check())
        endpoints = self.check()
        self.assertEqual(endpoints[self.new]["status"], "experimental")
        self.assertNotIn("services", endpoints[self.new])
        self.assertNotIn(self.retired, endpoints)
        self.results[self.known] = False
        self.assertEqual(self.check()[self.known]["status"], "confirmed")
        self.assertEqual(self.check()[self.known]["status"], "unavailable")
        self.assertNotIn(self.known, (self.directory / "all.txt").read_text())
        snapshot = {p: p.read_bytes() for p in self.directory.iterdir()}
        self.results[self.new] = False
        with self.assertRaisesRegex(RuntimeError, "No endpoint"):
            self.check()
        self.assertTrue(all(p.read_bytes() == content for p, content in snapshot.items()))
        self.results[self.known] = True
        self.assertEqual(self.check()[self.known]["status"], "confirmed")
        self.assertEqual(self.check()[self.new]["status"], "unavailable")
        self.results[self.new] = True
        self.assertEqual(self.check()[self.new]["status"], "experimental")
        snapshot = {p: p.read_bytes() for p in self.directory.iterdir()}
        catalog.generate(self.directory)
        self.assertTrue(all(p.read_bytes() == content for p, content in snapshot.items()))

    def test_excluded_hosts_never_return(self):
        old = "https://dns.comss.one/dns-query"
        live = "https://router.comss.one/dns-query"
        seed = json.loads(self.seed.read_text())
        seed["providers"].append({"id": "comss", "name": "Comss", "enabled": True,
                                  "endpoints": [{"url": live, "protocol": "doh", "status": "experimental"}]})
        for protocol, url in [("dot", "tls://dns.comss.one:853"), ("doq", "quic://dns.comss.one")]:
            seed["providers"][0]["endpoints"].append({"url": url, "protocol": protocol, "status": "confirmed"})
        self.seed.write_text(json.dumps(seed))
        self.results = {self.known: True, live: True}
        self.rfl.write_text(json.dumps([{"key": "other", "name": "Other", "doh_endpoints": {"old": old}}]))
        self.mahiron.write_text(json.dumps({"schemaVersion": 1, "providers": [
            {"id": "other", "name": "Other", "doh": ["https://DNS.COMSS.ONE:443/dns-query"]}]}))
        (self.directory / "status.json").write_text(json.dumps({
            "discovery": {"mahiron": [{"id": "other", "name": "Other", "url": old}]},
            "endpoints": {old: {"reachable": True, "successes": 2, "admitted": True}}}))
        feeds = {"mahiron": self.mahiron, "russiafancylists": self.rfl}
        for source in (None, feeds, feeds, None):
            self.assertEqual(set(self.check(source)), set(self.results))
            for path in self.directory.iterdir():
                if path not in (self.seed, self.rfl, self.mahiron):
                    self.assertNotIn("dns.comss.one", path.read_text().lower())
            self.assertIn(live, (self.directory / "doh.txt").read_text())

    def test_invalid_feed_preserves_exports(self):
        self.check({"russiafancylists": self.rfl})
        snapshot = (self.directory / "status.json").read_bytes()
        self.mahiron.write_text('{"schemaVersion":2}')
        with self.assertRaises(ValueError):
            self.check({"mahiron": self.mahiron})
        self.assertEqual(snapshot, (self.directory / "status.json").read_bytes())


if __name__ == "__main__":
    unittest.main()
