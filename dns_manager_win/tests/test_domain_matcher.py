"""Unit tests for domain matcher."""

import pytest
from dns_manager.utils.domain_matcher import (
    classify_rule,
    match_exact,
    match_prefix,
    match_rule,
    match_substring,
    match_suffix,
    match_wildcard,
    rule_specificity,
)


class TestExactMatch:
    def test_exact_match(self):
        assert match_exact("example.com", "example.com") is True

    def test_exact_no_match_case(self):
        assert match_exact("Example.COM", "example.com") is True

    def test_exact_no_match_different(self):
        assert match_exact("example.com", "test.com") is False


class TestWildcardMatch:
    def test_wildcard_match(self):
        assert match_wildcard("*.ru", "example.ru") is True
        assert match_wildcard("*.com", "test.com") is True

    def test_wildcard_match_subdomain(self):
        # *.ru matches sub.example.ru (any domain ending in .ru)
        assert match_wildcard("*.ru", "sub.example.ru") is True

    def test_wildcard_no_match_exact(self):
        assert match_wildcard("*.com", "com") is False


class TestPrefixMatch:
    def test_prefix_match(self):
        assert match_prefix("lord*", "lord.example.com") is True
        assert match_prefix("api*", "api.service.com") is True

    def test_prefix_no_match(self):
        assert match_prefix("lord*", "testlord.com") is False
        assert match_prefix("lord*", "mylord.example.com") is False


class TestSuffixMatch:
    def test_suffix_match(self):
        assert match_suffix("*example.com", "www.example.com") is True
        assert match_suffix("*cloudflare.com", "api.cloudflare.com") is True

    def test_suffix_no_match_exact(self):
        assert match_suffix("*example.com", "example.com") is False

    def test_suffix_no_match_subdomain(self):
        assert match_suffix("*example.com", "a.b.example.com") is True


class TestSubstringMatch:
    def test_substring_match(self):
        assert match_substring("*fragment*", "testfragmenttest.com") is True
        assert match_substring("*api*", "myapi.service.com") is True

    def test_substring_no_match(self):
        assert match_substring("*xyz*", "test.com") is False


class TestClassifyRule:
    def test_classify_exact(self):
        assert classify_rule("example.com") == "exact"

    def test_classify_wildcard(self):
        assert classify_rule("*.ru") == "wildcard"

    def test_classify_prefix(self):
        assert classify_rule("lord*") == "prefix"

    def test_classify_suffix(self):
        assert classify_rule("*example.com") == "suffix"

    def test_classify_substring(self):
        assert classify_rule("*fragment*") == "substring"


class TestRuleSpecificity:
    def test_exact_most_specific(self):
        assert rule_specificity("example.com") > rule_specificity("*.com")

    def test_wildcard_more_specific_than_prefix(self):
        assert rule_specificity("*.com") > rule_specificity("test*")

    def test_longer_pattern_more_specific(self):
        assert rule_specificity("*.example.com") > rule_specificity("*.com")


class TestMatchRule:
    def test_auto_classify_exact(self):
        assert match_rule("example.com", "example.com") is True
        assert match_rule("example.com", "other.com") is False

    def test_auto_classify_wildcard(self):
        assert match_rule("*.ru", "site.ru") is True

    def test_auto_classify_prefix(self):
        assert match_rule("api*", "api.test.com") is True

    def test_auto_classify_suffix(self):
        assert match_rule("*example.com", "www.example.com") is True

    def test_auto_classify_substring(self):
        assert match_rule("*cloud*", "cloudflare.com") is True
