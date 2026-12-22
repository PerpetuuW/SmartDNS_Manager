"""Domain pattern matching utilities."""

from __future__ import annotations


def match_exact(pattern: str, domain: str) -> bool:
    """Exact domain match."""
    return pattern.lower() == domain.lower()


def match_wildcard(pattern: str, domain: str) -> bool:
    """Wildcard match: *.ru matches example.ru and sub.example.ru."""
    if not pattern.startswith("*."):
        return False
    suffix = pattern[1:]  # e.g. ".ru"
    return domain.endswith(suffix)


def match_prefix(pattern: str, domain: str) -> bool:
    """Prefix match: lord* matches lord.example.com."""
    if pattern.endswith("*"):
        prefix = pattern[:-1]
        return domain.lower().startswith(prefix.lower())
    return False


def match_suffix(pattern: str, domain: str) -> bool:
    """Suffix match: *example.com matches www.example.com but not example.com itself."""
    if pattern.startswith("*") and not pattern.startswith("*."):
        suffix = pattern[1:]  # e.g. "example.com"
        if domain.lower() == suffix.lower():
            return False
        return domain.lower().endswith("." + suffix.lower())
    return False


def match_substring(pattern: str, domain: str) -> bool:
    """Substring match: *fragment* matches any domain containing fragment."""
    if pattern.startswith("*") and pattern.endswith("*") and len(pattern) > 2:
        fragment = pattern[1:-1]
        return fragment.lower() in domain.lower()
    return False


def classify_rule(domain: str) -> str:
    """Classify a rule pattern into its type."""
    if domain.startswith("*."):
        return "wildcard"
    if domain.startswith("*") and domain.endswith("*") and len(domain) > 2:
        return "substring"
    if domain.startswith("*"):
        return "suffix"
    if domain.endswith("*"):
        return "prefix"
    return "exact"


def match_rule(pattern: str, domain: str) -> bool:
    """Match a domain against a rule pattern, auto-classifying the pattern."""
    rule_type = classify_rule(pattern)
    matchers = {
        "exact": match_exact,
        "wildcard": match_wildcard,
        "prefix": match_prefix,
        "suffix": match_suffix,
        "substring": match_substring,
    }
    return matchers[rule_type](pattern, domain)


def rule_specificity(pattern: str) -> int:
    """Return specificity score for sorting rules (higher = more specific).
    
    Priority: exact > wildcard > prefix/suffix > substring
    Within same type: longer pattern = more specific
    """
    rule_type = classify_rule(pattern)
    type_weight = {
        "exact": 1000,
        "wildcard": 800,
        "prefix": 600,
        "suffix": 600,
        "substring": 400,
    }
    base = type_weight.get(rule_type, 0)
    # Longer patterns are more specific
    base += len(pattern)
    return base
