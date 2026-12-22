"""Unit tests for rule engine."""

import pytest
from dns_manager.core.routing import RuleEngine
from dns_manager.models import DnsRule, DnsServer, RuleGroup


class TestRuleEngine:
    def setup_method(self):
        self.groups = {
            "ai": RuleGroup(id="ai", name="AI Services"),
            "default": RuleGroup(id="default", name="Default"),
        }
        self.upstreams = [
            DnsServer(url="tls://dns.google", protocol="dot"),
            DnsServer(url="https://cloudflare-dns.com/dns-query", protocol="doh"),
        ]
        self.engine = RuleEngine(
            groups=list(self.groups.values()),
            rules=[],
            default_upstreams=self.upstreams,
        )

    def test_default_route(self):
        """Domain with no rules should return default upstream."""
        result = self.engine.resolve("google.com")
        assert result is not None
        group_id, server_url, source = result
        assert group_id == "default"
        assert source == "default"

    def test_exact_rule(self):
        """Exact domain rule should match."""
        rule = DnsRule(domain="chatgpt.com", rule_type="exact", group_id="ai")
        self.engine.add_rule(rule)
        result = self.engine.resolve("chatgpt.com")
        assert result is not None
        assert result[0] == "ai"

    def test_wildcard_rule(self):
        """Wildcard rule should match subdomains."""
        rule = DnsRule(domain="*.ru", rule_type="wildcard", group_id="ru_group")
        self.engine.groups["ru_group"] = RuleGroup(id="ru_group", name="RU")
        self.engine.add_rule(rule)
        result = self.engine.resolve("example.ru")
        assert result is not None
        assert result[0] == "ru_group"

    def test_prefix_rule(self):
        """Prefix rule should match domain prefix."""
        rule = DnsRule(domain="api*", rule_type="prefix", group_id="api_group")
        self.engine.groups["api_group"] = RuleGroup(id="api_group", name="API")
        self.engine.add_rule(rule)
        result = self.engine.resolve("api.service.com")
        assert result is not None
        assert result[0] == "api_group"

    def test_suffix_rule(self):
        """Suffix rule should match domain suffix."""
        rule = DnsRule(domain="*cloudflare.com", rule_type="suffix", group_id="cf_group")
        self.engine.groups["cf_group"] = RuleGroup(id="cf_group", name="Cloudflare")
        self.engine.add_rule(rule)
        result = self.engine.resolve("www.cloudflare.com")
        assert result is not None
        assert result[0] == "cf_group"

    def test_substring_rule(self):
        """Substring rule should match domain containing fragment."""
        rule = DnsRule(domain="*openai*", rule_type="substring", group_id="openai_group")
        self.engine.groups["openai_group"] = RuleGroup(id="openai_group", name="OpenAI")
        self.engine.add_rule(rule)
        result = self.engine.resolve("chatgpt.openai.com")
        assert result is not None
        assert result[0] == "openai_group"

    def test_manual_hosts_priority(self):
        """Manual hosts should have highest priority."""
        self.engine.manual_hosts = {"nas.local": ["192.168.1.100"]}
        result = self.engine.resolve("nas.local")
        assert result is not None
        assert result[0] == "manual"
        assert result[1] == "192.168.1.100"

    def test_exact_over_wildcard(self):
        """Exact rule should match before wildcard."""
        self.engine.groups["exact_group"] = RuleGroup(id="exact_group", name="Exact")
        self.engine.groups["wild_group"] = RuleGroup(id="wild_group", name="Wildcard")

        exact_rule = DnsRule(domain="sub.example.com", rule_type="exact", group_id="exact_group")
        wildcard_rule = DnsRule(domain="*.example.com", rule_type="wildcard", group_id="wild_group")

        self.engine.add_rule(exact_rule)
        self.engine.add_rule(wildcard_rule)

        result = self.engine.resolve("sub.example.com")
        assert result is not None
        assert result[0] == "exact_group"

    def test_disabled_rule_skipped(self):
        """Disabled rules should be skipped."""
        rule = DnsRule(domain="chatgpt.com", rule_type="exact", group_id="ai", enabled=False)
        self.engine.add_rule(rule)
        result = self.engine.resolve("chatgpt.com")
        assert result is not None
        assert result[0] == "default"  # Falls to default

    def test_disabled_group_skipped(self):
        """Disabled groups should be skipped."""
        self.engine.groups["ai"].enabled = False
        rule = DnsRule(domain="chatgpt.com", rule_type="exact", group_id="ai")
        self.engine.add_rule(rule)
        result = self.engine.resolve("chatgpt.com")
        assert result is not None
        assert result[0] == "default"

    def test_add_and_remove_group(self):
        self.engine.add_group(RuleGroup(id="new", name="New"))
        assert "new" in self.engine.groups
        self.engine.remove_group("new")
        assert "new" not in self.engine.groups

    def test_add_and_remove_rule(self):
        rule = DnsRule(domain="test.com", rule_type="exact", group_id="default")
        self.engine.add_rule(rule)
        assert len(self.engine.rules) == 1
        self.engine.remove_rule("test.com")
        assert len(self.engine.rules) == 0

    def test_get_matching_rules(self):
        rule1 = DnsRule(domain="*.com", rule_type="wildcard", group_id="default")
        rule2 = DnsRule(domain="example.com", rule_type="exact", group_id="default")
        self.engine.add_rule(rule1)
        self.engine.add_rule(rule2)
        matching = self.engine.get_matching_rules("example.com")
        assert len(matching) == 2
        # Exact should come first (more specific)
        assert matching[0].domain == "example.com"
