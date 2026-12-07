// src/domain/target_sanitizer.rs

use std::net::Ipv6Addr;

// =====================================================================
// BOUNDARY TARGET SANITIZER (URLs, Emails, Prose Bullets & IPv6)
// =====================================================================

fn strip_ascii_prefix<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() >= prefix.len()
        && s.is_char_boundary(prefix.len())
        && s[..prefix.len()].eq_ignore_ascii_case(prefix)
    {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

fn is_valid_hostname(host: &str) -> bool {
    if !host.contains('.') || host.len() > 253 {
        return false;
    }

    let valid_labels = host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    });
    if !valid_labels {
        return false;
    }

    let Some(tld) = host.rsplit('.').next() else {
        return false;
    };

    // Exclude non-TLD code/document extensions that appear in scraped agency bios
    if matches!(
        tld,
        "js" | "ts"
            | "jsx"
            | "tsx"
            | "css"
            | "html"
            | "htm"
            | "json"
            | "xml"
            | "yaml"
            | "yml"
            | "toml"
            | "csv"
            | "txt"
            | "pdf"
            | "exe"
    ) {
        return false;
    }

    let is_alpha_tld = tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic());
    let is_punycode_tld = tld.starts_with("xn--")
        && tld.len() >= 5
        && tld.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');

    is_alpha_tld || is_punycode_tld
}

fn parse_candidate_token(raw_token: &str) -> Option<String> {
    let token = raw_token
        .trim_matches(|c: char| matches!(c, '.' | '!' | '?' | '/' | '\\') || !c.is_ascii());
    if token.is_empty() {
        return None;
    }

    let after_scheme = strip_ascii_prefix(token, "https://")
        .or_else(|| strip_ascii_prefix(token, "http://"))
        .or_else(|| strip_ascii_prefix(token, "mailto:"))
        .unwrap_or(token);

    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return None;
    }

    // 1. Handle bracketed IPv6 (`[2001:db8::1]:8080`) or Markdown link labels (`[viettel.vn]`)
    let unwrapped = if let Some(rest) = authority.strip_prefix('[') {
        let end_idx = rest.find(']')?;
        let inside = &rest[..end_idx];
        if let Ok(v6) = inside.parse::<Ipv6Addr>() {
            return Some(format!("[{v6}]"));
        }
        inside
    } else {
        authority
    };

    // 2. Extract domain part from email addresses (`contact@sm4s.vn` -> `sm4s.vn`)
    let after_at = unwrapped
        .rsplit_once('@')
        .map(|(_, domain_part)| domain_part)
        .unwrap_or(unwrapped)
        .trim_matches('.');

    // 3. Support bare IPv6 literals (`2001:4860:4860::8888`)
    if let Ok(v6) = after_at.parse::<Ipv6Addr>() {
        return Some(format!("[{v6}]"));
    }

    // 4. Strip optional `:port` and normalize to lowercase ASCII
    let host = after_at
        .split(':')
        .next()
        .unwrap_or("")
        .trim_matches('.')
        .to_ascii_lowercase();

    is_valid_hostname(&host).then_some(host)
}

/// Extracts all clean, normalized hostnames (and bracketed IPv6 literals) from a line of
/// bare domains, URLs, email addresses, or unstructured prose bullets.
pub fn extract_targets_from_line(line: &str) -> Vec<String> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return Vec::new();
    }

    // Strip inline `# ...` comments only when `#` is preceded by whitespace (preserves URL `#fragment`)
    let without_comment = match trimmed.find('#') {
        Some(idx) if idx > 0 && trimmed.as_bytes()[idx - 1].is_ascii_whitespace() => {
            &trimmed[..idx]
        }
        _ => trimmed,
    };

    without_comment
        .split(|c: char| {
            c.is_whitespace()
                || matches!(
                    c,
                    '(' | ')' | '<' | '>' | ',' | ';' | '"' | '\'' | '|' | '—' | '–'
                )
        })
        .filter_map(parse_candidate_token)
        .collect()
}

// =====================================================================
// UNIT & PROPERTY TESTS FOR BULK TARGET EXTRACTION
// =====================================================================

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn extracts_messy_real_world_targets_and_deduplicates() {
        let raw_lines = [
            "# Vietnamese Agency & E-Commerce Scrape",
            "Website: elinext.com",
            "Email: contact@sm4s.vn",
            "iris.marketing",
            "vinova.sg",
            "https://webrt.vn/?gad_source=1&gclid=Cj0KCQiAk_DXBhCoARIsAHE#top",
            "• Voso (Viettel Post JSC): voso.vn — E-commerce platform in Hanoi.",
            "• KiotViet: kiotviet.net (and web.kiotviet.vn) — Retail management software.",
            "• BSS Commerce: bsscommerce.com — Specializing in Node.js and Magento/Adobe.",
            "Website: bsscommerce.com # duplicate entry with inline comment skip.vn",
            "http://[2001:db8::1]:8080/health",
        ];

        let mut set = BTreeSet::new();
        for line in raw_lines {
            set.extend(extract_targets_from_line(line));
        }

        let actual: Vec<String> = set.into_iter().collect();
        assert_eq!(
            actual,
            vec![
                "[2001:db8::1]",
                "bsscommerce.com",
                "elinext.com",
                "iris.marketing",
                "kiotviet.net",
                "sm4s.vn",
                "vinova.sg",
                "voso.vn",
                "web.kiotviet.vn",
                "webrt.vn",
            ]
        );
    }

    proptest! {
        #[test]
        fn target_line_extractor_never_panics_on_arbitrary_unicode(line in "\\PC*") {
            let _ = extract_targets_from_line(&line);
        }
    }
}
