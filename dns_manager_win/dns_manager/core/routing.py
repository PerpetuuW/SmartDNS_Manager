"""Domain routing engine with group-based server selection."""

from __future__ import annotations

from dns_manager.models import DnsRule, DnsServer, RuleGroup
from dns_manager.utils.domain_matcher import match_rule, rule_specificity


class RuleEngine:
    """Routes DNS queries to groups based on domain matching rules."""

    def __init__(
        self,
        groups: list[RuleGroup],
        rules: list[DnsRule],
        manual_hosts: dict[str, list[str]] | None = None,
        default_upstreams: list[DnsServer] | None = None,
    ):
        self.groups = {g.id: g for g in groups}
        self.rules = sorted(rules, key=lambda r: rule_specificity(r.domain), reverse=True)
        self.manual_hosts = manual_hosts or {}
        self.default_upstreams = default_upstreams or []

    def resolve(
        self, domain: str
    ) -> tuple[str, str, str] | None:
        """Resolve a domain to (group_id, server_url, source).

        Priority: manual_hosts > rule group > default upstream.
        Returns None if no route found (use system DNS).
        """
        domain_lower = domain.lower()

        # 1. Check manual hosts (highest priority)
        if domain_lower in self.manual_hosts:
            ips = self.manual_hosts[domain_lower]
            if ips:
                return ("manual", ips[0], "manual_hosts")

        # 2. Check rules by specificity (most specific first)
        for rule in self.rules:
            if not rule.enabled:
                continue
            if match_rule(rule.domain, domain):
                group = self.groups.get(rule.group_id)
                if group and group.enabled:
                    server = self._select_server(group)
                    if server:
                        return (rule.group_id, server.url, "rule")

        # 3. Fall back to default upstream
        if self.default_upstreams:
            server = self._select_best_default()
            if server:
                return ("default", server.url, "default")

        return None

    def _select_server(self, group: RuleGroup) -> DnsServer | None:
        """Select a server from a group based on selection mode."""
        # In a full implementation, this would use health checker data
        # For now, return the first default upstream as fallback
        if self.default_upstreams:
            return self.default_upstreams[0]
        return None

    def _select_best_default(self) -> DnsServer | None:
        """Select the best default upstream server."""
        if not self.default_upstreams:
            return None
        return self.default_upstreams[0]

    def add_group(self, group: RuleGroup) -> None:
        self.groups[group.id] = group

    def remove_group(self, group_id: str) -> bool:
        return self.groups.pop(group_id, None) is not None

    def add_rule(self, rule: DnsRule) -> None:
        self.rules.append(rule)
        # Keep sorted by specificity
        self.rules.sort(key=lambda r: rule_specificity(r.domain), reverse=True)

    def remove_rule(self, domain: str) -> bool:
        for i, r in enumerate(self.rules):
            if r.domain == domain:
                self.rules.pop(i)
                return True
        return False

    def get_matching_rules(self, domain: str) -> list[DnsRule]:
        """Return all rules matching a domain, sorted by specificity."""
        matching = [r for r in self.rules if r.enabled and match_rule(r.domain, domain)]
        return matching
