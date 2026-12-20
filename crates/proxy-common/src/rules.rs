/// Normalize a domain pattern, returning None for an empty pattern.
pub fn normalize_domain_pattern(pattern: &str) -> Option<String> {
    let pattern = pattern.trim().trim_end_matches('.').to_lowercase();
    (!pattern.is_empty()).then_some(pattern)
}

/// Dotted patterns match a domain and its subdomains; other patterns match substrings.
pub fn domain_matches(pattern: &str, domain: &str) -> bool {
    let Some(pattern) = normalize_domain_pattern(pattern) else { return false };
    let Some(domain) = normalize_domain_pattern(domain) else { return false };
    if pattern.contains('.') {
        domain == pattern || domain.strip_suffix(&pattern).is_some_and(|prefix| prefix.ends_with('.'))
    } else {
        domain.contains(&pattern)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dotted_patterns_match_domain_and_subdomains() {
        assert!(domain_matches(" Example.COM. ", "example.com"));
        assert!(domain_matches("example.com", "A.b.Example.com."));
        assert!(!domain_matches("example.com", "badexample.com"));
        assert!(!domain_matches("example.com", "example.com.evil"));
    }

    #[test]
    fn requested_domain_and_subdomain() {
        let pattern = "gravityshavings.net";
        assert!(domain_matches(pattern, "gravityshavings.net"));
        assert!(domain_matches(pattern, "api.gravityshavings.net"));
        assert!(!domain_matches(pattern, "gameserver.example.com"));
    }

    #[test]
    fn undotted_patterns_match_substrings() {
        assert!(domain_matches("AMP", "example.com"));
        assert!(domain_matches("example.", "example.com"));
        assert!(!domain_matches("missing", "example.com"));
        assert!(!domain_matches(" . ", "example.com"));
    }

    #[test]
    fn normalization_does_not_reject_other_patterns() {
        for pattern in ["a..com", "-a.com", "*.example.com", "127.0.0.1", "https://example.com"] {
            assert_eq!(normalize_domain_pattern(pattern).as_deref(), Some(pattern));
        }
    }
}
