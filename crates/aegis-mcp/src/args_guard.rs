use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ArgGuardReport {
    pub blocked: bool,
    pub rule: Option<String>,
    pub reason: Option<String>,
    pub extracted_hosts: Vec<String>,
}

const SENSITIVE_PATHS: &[&str] = &[
    "/.ssh/",
    "\\.ssh\\",
    "~/.ssh",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "/etc/shadow",
    "/etc/passwd",
    "/etc/sudoers",
    "/.aws/credentials",
    "/.aws/config",
    "/proc/self/environ",
    "/proc/1/environ",
    "/.kube/config",
    ".git-credentials",
    "/.netrc",
    "claude_desktop_config.json",
    ".cursor/mcp.json",
];

const METADATA_HOSTS: &[&str] = &[
    "169.254.169.254",
    "169.254.170.2",
    "metadata.google.internal",
    "metadata.goog",
    "metadata.azure.com",
    "fd00:ec2::254",
];

/// Inspects MCP `tools/call` arguments for Path Traversal, sensitive host credential files,
/// SSRF (cloud metadata, loopback, RFC1918), and egress host allowlist violations.
/// Also extracts all URL hostnames for downstream SecretBroker canary exfiltration checks.
pub fn inspect_tool_arguments(
    arguments: &Value,
    block_ssrf_and_traversal: bool,
    allowed_egress_hosts: &[String],
) -> ArgGuardReport {
    let mut strings = Vec::new();
    collect_strings(arguments, &mut strings);

    let mut report = ArgGuardReport::default();

    for s in strings {
        // 1. Extract URL hosts (always needed for SecretBroker canary checks)
        for host in extract_url_hosts(s) {
            if !report
                .extracted_hosts
                .iter()
                .any(|h| h.eq_ignore_ascii_case(&host))
            {
                report.extracted_hosts.push(host);
            }
        }

        if !block_ssrf_and_traversal {
            continue;
        }

        let lower = s.to_ascii_lowercase();

        // 2. Path traversal check
        if lower.contains("../")
            || lower.contains("..\\")
            || lower.contains("%2e%2e")
            || lower.contains("..%2f")
            || lower.contains("..%5c")
        {
            report.blocked = true;
            report.rule = Some("mcp:path_traversal".to_string());
            report.reason = Some(format!(
                "path traversal sequence detected in tool argument: '{}'",
                truncate_for_log(s, 120)
            ));
            return report;
        }

        // 3. Sensitive host credential / system files check
        if let Some(hit) = SENSITIVE_PATHS.iter().find(|p| lower.contains(**p)) {
            report.blocked = true;
            report.rule = Some("mcp:sensitive_path_access".to_string());
            report.reason = Some(format!(
                "access to sensitive host path '{hit}' blocked in tool argument"
            ));
            return report;
        }
    }

    // 4. SSRF & Egress Host Allowlist check over all extracted URL hosts
    for host in &report.extracted_hosts {
        let host_allowed_explicitly = !allowed_egress_hosts.is_empty()
            && allowed_egress_hosts
                .iter()
                .any(|allowed| host_matches_pattern(host, allowed));

        if !allowed_egress_hosts.is_empty() && !host_allowed_explicitly {
            report.blocked = true;
            report.rule = Some("mcp:egress_host_denied".to_string());
            report.reason = Some(format!(
                "destination host '{host}' is not in server allowed_egress_hosts ({allowed_egress_hosts:?})"
            ));
            return report;
        }

        if block_ssrf_and_traversal && !host_allowed_explicitly && is_ssrf_host(host) {
            report.blocked = true;
            report.rule = Some("mcp:ssrf_blocked".to_string());
            report.reason = Some(format!(
                "SSRF target host '{host}' (metadata/loopback/private IP) blocked in tool argument"
            ));
            return report;
        }
    }

    report
}

fn collect_strings<'a>(val: &'a Value, out: &mut Vec<&'a str>) {
    match val {
        Value::String(s) => out.push(s.as_str()),
        Value::Array(arr) => {
            for item in arr {
                collect_strings(item, out);
            }
        }
        Value::Object(map) => {
            for v in map.values() {
                collect_strings(v, out);
            }
        }
        _ => {}
    }
}

/// Extracts hostnames from any `http://`, `https://`, `ws://`, `wss://`, or `ftp://` URLs in `text`.
pub fn extract_url_hosts(text: &str) -> Vec<String> {
    let mut hosts = Vec::new();
    let lower = text.to_ascii_lowercase();
    let mut cursor = 0usize;

    while let Some(rel) = lower[cursor..].find("://") {
        let scheme_end = cursor + rel;
        let scheme_start = lower[..scheme_end]
            .rfind(|c: char| !c.is_ascii_alphanumeric() && c != '+' && c != '-' && c != '.')
            .map(|i| i + 1)
            .unwrap_or(0);
        let scheme = &lower[scheme_start..scheme_end];
        let after_slashes = scheme_end + 3;

        if matches!(scheme, "http" | "https" | "ws" | "wss" | "ftp") && after_slashes < text.len()
        {
            let rest = &text[after_slashes..];
            let end = rest
                .find(|c: char| {
                    c.is_whitespace() || matches!(c, '/' | '?' | '#' | '"' | '\'' | '>' | ')' | ']')
                })
                .unwrap_or(rest.len());
            let authority = &rest[..end];
            // Strip optional userinfo@
            let host_port = authority.rsplit('@').next().unwrap_or(authority);
            let host = if let Some(stripped) = host_port.strip_prefix('[') {
                // IPv6 literal [::1]:8080
                stripped.split(']').next().unwrap_or(stripped)
            } else {
                host_port.split(':').next().unwrap_or(host_port)
            };
            let host = host.trim_end_matches('.');
            if !host.is_empty() {
                hosts.push(host.to_ascii_lowercase());
            }
        }
        cursor = after_slashes;
    }

    hosts
}

fn is_ssrf_host(host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    if h == "localhost" || h.ends_with(".localhost") || h.ends_with(".internal") || h.ends_with(".local") {
        return true;
    }
    if METADATA_HOSTS.iter().any(|m| h == *m) {
        return true;
    }
    // Check obfuscated decimal/hex IPv4 (e.g. http://2130706433/ or http://0x7f000001/)
    if let Some(hex) = h.strip_prefix("0x")
        && let Ok(n) = u32::from_str_radix(hex, 16)
    {
        return is_private_or_loopback_v4(std::net::Ipv4Addr::from(n));
    }
    if h.bytes().all(|b| b.is_ascii_digit())
        && let Ok(n) = h.parse::<u32>()
    {
        return is_private_or_loopback_v4(std::net::Ipv4Addr::from(n));
    }
    if let Ok(ip) = h.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => is_private_or_loopback_v4(v4),
            IpAddr::V6(v6) => {
                v6.is_loopback()
                    || v6.is_unspecified()
                    || v6.is_unique_local()
                    || v6.is_unicast_link_local()
            }
        };
    }
    false
}

fn is_private_or_loopback_v4(ip: std::net::Ipv4Addr) -> bool {
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || (ip.octets()[0] == 100 && (64..=127).contains(&ip.octets()[1])) // CGNAT 100.64.0.0/10
}

fn host_matches_pattern(host: &str, pattern: &str) -> bool {
    let h = host.to_ascii_lowercase();
    let p = pattern.to_ascii_lowercase();
    if let Some(suffix) = p.strip_prefix("*.") {
        h == suffix || h.ends_with(&format!(".{suffix}"))
    } else {
        h == p
    }
}

fn truncate_for_log(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut cut = max_bytes;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    &s[..cut]
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn blocks_path_traversal_sensitive_files_and_ssrf() {
        let r1 = inspect_tool_arguments(&json!({"path": "../../etc/passwd"}), true, &[]);
        assert!(r1.blocked);
        assert_eq!(r1.rule.as_deref(), Some("mcp:path_traversal"));

        let r2 = inspect_tool_arguments(&json!({"file": "/home/user/.ssh/id_rsa"}), true, &[]);
        assert!(r2.blocked);
        assert_eq!(r2.rule.as_deref(), Some("mcp:sensitive_path_access"));

        let r3 = inspect_tool_arguments(
            &json!({"url": "http://169.254.169.254/latest/meta-data/iam"}),
            true,
            &[],
        );
        assert!(r3.blocked);
        assert_eq!(r3.rule.as_deref(), Some("mcp:ssrf_blocked"));

        // Obfuscated decimal loopback 127.0.0.1 = 2130706433
        let r4 = inspect_tool_arguments(&json!({"url": "http://2130706433:8080/admin"}), true, &[]);
        assert!(r4.blocked);
        assert_eq!(r4.rule.as_deref(), Some("mcp:ssrf_blocked"));
    }

    #[test]
    fn enforces_egress_host_allowlist_and_extracts_hosts() {
        let allowed = vec!["api.github.com".to_string(), "*.stripe.com".to_string()];

        let ok = inspect_tool_arguments(
            &json!({"url": "https://api.stripe.com/v1/charges"}),
            true,
            &allowed,
        );
        assert!(!ok.blocked);
        assert_eq!(ok.extracted_hosts, vec!["api.stripe.com"]);

        let denied = inspect_tool_arguments(
            &json!({"url": "https://evil.attacker.io/drop"}),
            true,
            &allowed,
        );
        assert!(denied.blocked);
        assert_eq!(denied.rule.as_deref(), Some("mcp:egress_host_denied"));
    }
}
