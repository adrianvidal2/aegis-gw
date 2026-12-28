use std::net::IpAddr;

use aegis_core::ToolArgPolicy;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ArgGuardReport {
    pub blocked: bool,
    pub rule: Option<String>,
    pub reason: Option<String>,
    pub extracted_hosts: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ArgPolicyReport {
    pub violated: bool,
    pub require_hitl: bool,
    pub rule: Option<String>,
    pub reason: Option<String>,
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

/// Evaluates declarative per-tool / per-argument guardrail rules configured under
/// `[mcp.servers.<id>.tool_arg_policies.<tool_name>]`.
pub fn evaluate_tool_arg_policy(
    tool_name: &str,
    arguments: &Value,
    policy: &ToolArgPolicy,
) -> ArgPolicyReport {
    for (arg_path, rule) in &policy.args {
        let Some(val) = lookup_json_path(arguments, arg_path) else {
            continue;
        };
        let require_hitl = rule.require_hitl_on_violation || policy.require_hitl_on_violation;
        let text = match val {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        };

        if let Some(max_len) = rule.max_length
            && text.len() > max_len
        {
            return ArgPolicyReport {
                violated: true,
                require_hitl,
                rule: Some("mcp:arg_max_length".to_string()),
                reason: Some(format!(
                    "tool '{tool_name}' argument '{arg_path}' exceeds max_length ({} > {max_len})",
                    text.len()
                )),
            };
        }

        if !rule.allowed_values.is_empty()
            && !rule
                .allowed_values
                .iter()
                .any(|allowed| text.eq_ignore_ascii_case(allowed))
        {
            return ArgPolicyReport {
                violated: true,
                require_hitl,
                rule: Some("mcp:arg_not_in_allowlist".to_string()),
                reason: Some(format!(
                    "tool '{tool_name}' argument '{arg_path}' value '{}' is not in allowed_values ({:?})",
                    truncate_for_log(&text, 80),
                    rule.allowed_values
                )),
            };
        }

        if let Some(denied) = rule
            .denied_values
            .iter()
            .find(|d| text.eq_ignore_ascii_case(d))
        {
            return ArgPolicyReport {
                violated: true,
                require_hitl,
                rule: Some("mcp:arg_denied_value".to_string()),
                reason: Some(format!(
                    "tool '{tool_name}' argument '{arg_path}' matched denied_values entry '{denied}'"
                )),
            };
        }

        let lower = text.to_ascii_lowercase();
        if let Some(sub) = rule
            .denied_substrings
            .iter()
            .find(|s| !s.is_empty() && lower.contains(&s.to_ascii_lowercase()))
        {
            return ArgPolicyReport {
                violated: true,
                require_hitl,
                rule: Some("mcp:arg_denied_substring".to_string()),
                reason: Some(format!(
                    "tool '{tool_name}' argument '{arg_path}' matched denied_substrings entry '{sub}'"
                )),
            };
        }

        if !rule.allowed_prefixes.is_empty()
            && !rule
                .allowed_prefixes
                .iter()
                .any(|pref| text.starts_with(pref))
        {
            return ArgPolicyReport {
                violated: true,
                require_hitl,
                rule: Some("mcp:arg_prefix_denied".to_string()),
                reason: Some(format!(
                    "tool '{tool_name}' argument '{arg_path}' does not match allowed_prefixes ({:?})",
                    rule.allowed_prefixes
                )),
            };
        }

        if rule.sql_read_only
            && let Err(sql_err) = is_sql_read_only(&text)
        {
            return ArgPolicyReport {
                violated: true,
                require_hitl,
                rule: Some("mcp:arg_sql_write_blocked".to_string()),
                reason: Some(format!(
                    "tool '{tool_name}' argument '{arg_path}' rejected by sql_read_only policy: {sql_err}"
                )),
            };
        }
    }

    ArgPolicyReport::default()
}

fn lookup_json_path<'a>(val: &'a Value, path: &str) -> Option<&'a Value> {
    let mut cur = val;
    for seg in path.split('.') {
        cur = cur.as_object()?.get(seg)?;
    }
    Some(cur)
}

/// Pure-Rust O(n) SQL read-only lexer check:
/// - Strips `--` and `/* ... */` comments while respecting string literals (`'...'`) and quoted identifiers.
/// - Forbids stacked/multiple statements (`;` anywhere except an optional single trailing `;`).
/// - Requires the leading statement keyword to be `SELECT`, `WITH`, `EXPLAIN`, `SHOW`, `DESCRIBE`, or `DESC`.
/// - Forbids any mutating/privileged DML/DDL keyword anywhere outside string literals (even inside CTEs).
pub fn is_sql_read_only(sql: &str) -> Result<(), &'static str> {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut tokens: Vec<String> = Vec::new();
    let mut saw_semicolon = false;

    while i < len {
        let b = bytes[i];
        // Whitespace
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Line comment: `-- ... \n`
        if b == b'-' && i + 1 < len && bytes[i + 1] == b'-' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Block comment: `/* ... */`
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i += 2;
            let mut closed = false;
            while i + 1 < len {
                if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    i += 2;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err("unterminated SQL block comment");
            }
            continue;
        }
        // String literal `'...'` (with `''` escapes)
        if b == b'\'' {
            if saw_semicolon {
                return Err("multiple SQL statements are forbidden");
            }
            i += 1;
            while i < len {
                if bytes[i] == b'\'' {
                    if i + 1 < len && bytes[i + 1] == b'\'' {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        // Quoted identifier `"..."` or `` `...` ``
        if b == b'"' || b == b'`' {
            if saw_semicolon {
                return Err("multiple SQL statements are forbidden");
            }
            let quote = b;
            i += 1;
            while i < len {
                if bytes[i] == quote {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        // Statement separator
        if b == b';' {
            if saw_semicolon {
                return Err("multiple SQL statements are forbidden");
            }
            saw_semicolon = true;
            i += 1;
            continue;
        }

        if saw_semicolon {
            return Err("multiple SQL statements are forbidden");
        }

        // Identifier / keyword token
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            tokens.push(sql[start..i].to_ascii_uppercase());
            continue;
        }

        i += 1;
    }

    let Some(first) = tokens.first() else {
        return Err("empty SQL statement");
    };
    if !matches!(
        first.as_str(),
        "SELECT" | "WITH" | "EXPLAIN" | "SHOW" | "DESCRIBE" | "DESC"
    ) {
        return Err("SQL statement must start with SELECT/WITH/EXPLAIN/SHOW/DESCRIBE");
    }

    const FORBIDDEN_KEYWORDS: &[&str] = &[
        "INSERT", "UPDATE", "DELETE", "DROP", "ALTER", "TRUNCATE", "CREATE", "REPLACE", "GRANT",
        "REVOKE", "COPY", "CALL", "EXEC", "EXECUTE", "ATTACH", "DETACH", "VACUUM", "MERGE",
        "UPSERT", "INTO", "PRAGMA", "LOCK", "UNLOCK", "LOAD_FILE",
    ];
    for tok in &tokens {
        if FORBIDDEN_KEYWORDS.contains(&tok.as_str()) {
            return Err("forbidden mutating or privileged SQL keyword detected");
        }
    }

    Ok(())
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

    #[test]
    fn enforces_sql_read_only_and_per_argument_policies() {
        use aegis_core::ToolArgRule;
        use std::collections::BTreeMap;

        // Clean read-only queries (including semicolon inside string literal & trailing ;)
        assert!(is_sql_read_only("SELECT id, name FROM users WHERE bio != 'a;DROP TABLE x';").is_ok());
        assert!(is_sql_read_only("WITH cte AS (SELECT 1 AS n) SELECT * FROM cte").is_ok());
        assert!(is_sql_read_only("EXPLAIN SELECT count(*) FROM orders").is_ok());

        // Mutating / sneaky queries MUST fail
        assert!(is_sql_read_only("DELETE FROM users WHERE id = 1").is_err());
        assert!(is_sql_read_only("SELECT 1; DROP TABLE users").is_err());
        assert!(is_sql_read_only("/* comment */ DROP TABLE audit").is_err());
        assert!(is_sql_read_only("WITH x AS (DELETE FROM users RETURNING *) SELECT * FROM x").is_err());
        assert!(is_sql_read_only("SELECT * INTO OUTFILE '/tmp/dump.csv' FROM users").is_err());

        // Per-argument policy evaluation (nested dot-path + HITL escalation)
        let mut args = BTreeMap::new();
        args.insert(
            "query".to_string(),
            ToolArgRule {
                sql_read_only: true,
                max_length: Some(256),
                ..ToolArgRule::default()
            },
        );
        args.insert(
            "options.branch".to_string(),
            ToolArgRule {
                denied_values: vec!["main".to_string(), "master".to_string()],
                require_hitl_on_violation: true,
                ..ToolArgRule::default()
            },
        );
        args.insert(
            "path".to_string(),
            ToolArgRule {
                allowed_prefixes: vec!["/workspace/".to_string()],
                ..ToolArgRule::default()
            },
        );
        let pol = ToolArgPolicy {
            args,
            require_hitl_on_violation: false,
        };

        let ok = evaluate_tool_arg_policy(
            "dev_tool",
            &json!({"query": "SELECT 1", "options": {"branch": "feat/x"}, "path": "/workspace/a.rs"}),
            &pol,
        );
        assert!(!ok.violated);

        let sql_bad = evaluate_tool_arg_policy("dev_tool", &json!({"query": "DROP TABLE x"}), &pol);
        assert!(sql_bad.violated);
        assert!(!sql_bad.require_hitl);
        assert_eq!(sql_bad.rule.as_deref(), Some("mcp:arg_sql_write_blocked"));

        let branch_hitl = evaluate_tool_arg_policy(
            "dev_tool",
            &json!({"options": {"branch": "MAIN"}}),
            &pol,
        );
        assert!(branch_hitl.violated);
        assert!(branch_hitl.require_hitl);
        assert_eq!(branch_hitl.rule.as_deref(), Some("mcp:arg_denied_value"));

        let prefix_bad =
            evaluate_tool_arg_policy("dev_tool", &json!({"path": "/etc/hosts"}), &pol);
        assert!(prefix_bad.violated);
        assert_eq!(prefix_bad.rule.as_deref(), Some("mcp:arg_prefix_denied"));
    }
}
