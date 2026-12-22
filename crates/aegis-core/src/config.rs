use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::detector::EntityKind;
use crate::identity::Priority;
use crate::policy::{PolicyProfile, ToolPolicyRule, TrifectaAction};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum ServerProfile {
    #[default]
    Dev,
    Production,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum GatewayMode {
    #[default]
    Passthrough,
    Anonymize,
    Hybrid,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AegisConfig {
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub telemetry: TelemetryConfig,
    #[serde(default)]
    pub routing: RoutingConfig,
    #[serde(default)]
    pub anonymizer: AnonymizerConfig,
    #[serde(default)]
    pub policy: PolicyConfig,
    #[serde(default)]
    pub upstreams: BTreeMap<String, UpstreamConfig>,
    #[serde(default)]
    pub auth: AuthConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyConfig {
    #[serde(default)]
    pub profile: PolicyProfile,
    /// Deterministic Lethal Trifecta breaker: Confidential + Untrusted + High-Risk Sink.
    #[serde(default = "default_true")]
    pub enforce_lethal_trifecta: bool,
    #[serde(default)]
    pub trifecta_action: TrifectaAction,
    /// Block invisible Unicode Tag smuggling (U+E0000..=U+E007F) and BiDi Trojan Source controls.
    #[serde(default = "default_true")]
    pub block_invisible_unicode: bool,
    #[serde(default = "default_injection_threshold")]
    pub injection_block_threshold: f32,
    #[serde(default = "default_tool_poisoning_threshold")]
    pub tool_poisoning_block_threshold: f32,
    #[serde(default = "default_vault_ttl_secs")]
    pub session_ttl_secs: u64,
    #[serde(default = "default_max_policy_sessions")]
    pub max_sessions: usize,
    /// Explicit per-tool trust levels & capabilities (overrides heuristic classifier).
    #[serde(default)]
    pub tools: BTreeMap<String, ToolPolicyRule>,
}

fn default_injection_threshold() -> f32 {
    0.85
}

fn default_tool_poisoning_threshold() -> f32 {
    0.80
}

fn default_max_policy_sessions() -> usize {
    4096
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            profile: PolicyProfile::default(),
            enforce_lethal_trifecta: true,
            trifecta_action: TrifectaAction::default(),
            block_invisible_unicode: true,
            injection_block_threshold: default_injection_threshold(),
            tool_poisoning_block_threshold: default_tool_poisoning_threshold(),
            session_ttl_secs: default_vault_ttl_secs(),
            max_sessions: default_max_policy_sessions(),
            tools: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnonymizerConfig {
    #[serde(default = "default_true")]
    pub format_preserving_ips: bool,
    #[serde(default = "default_true")]
    pub format_preserving_emails: bool,
    #[serde(default = "default_vault_ttl_secs")]
    pub vault_ttl_secs: u64,
    #[serde(default = "default_internal_domains")]
    pub internal_domains: Vec<String>,
    #[serde(default)]
    pub custom_terms: Vec<String>,
}

fn default_vault_ttl_secs() -> u64 {
    1800
}

fn default_internal_domains() -> Vec<String> {
    vec![
        ".local".to_string(),
        ".corp".to_string(),
        ".internal".to_string(),
        ".lan".to_string(),
    ]
}

impl Default for AnonymizerConfig {
    fn default() -> Self {
        Self {
            format_preserving_ips: true,
            format_preserving_emails: true,
            vault_ttl_secs: default_vault_ttl_secs(),
            internal_domains: default_internal_domains(),
            custom_terms: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    #[serde(default)]
    pub profile: ServerProfile,
    #[serde(default = "default_data_bind")]
    pub data_bind: SocketAddr,
    #[serde(default = "default_admin_bind")]
    pub admin_bind: SocketAddr,
    #[serde(default = "default_worker_threads")]
    pub worker_threads: usize,
    #[serde(default = "default_true")]
    pub resolve_local_peer: bool,
    #[serde(default)]
    pub trusted_proxies: Vec<IpAddr>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetryConfig {
    #[serde(default = "default_audit_path")]
    pub audit_jsonl_path: Option<String>,
    /// Enable BLAKE3 tamper-evident hash-chain linking every audit record sequentially.
    #[serde(default = "default_true")]
    pub audit_hash_chain: bool,
    #[serde(default = "default_recent_capacity")]
    pub recent_requests_capacity: usize,
    #[serde(default = "default_recent_capacity")]
    pub recent_events_capacity: usize,
    #[serde(default = "default_true")]
    pub inject_stream_usage: bool,
    /// Keeps a bounded in-RAM diff trace ring buffer for the local Control Plane Web UI Inspector.
    /// Automatically wiped via zeroize on eviction. Disable in strict production environments.
    #[serde(default = "default_true")]
    pub inspect_local: bool,
    #[serde(default = "default_trace_capacity")]
    pub inspect_trace_capacity: usize,
}

fn default_trace_capacity() -> usize {
    50
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoutingConfig {
    #[serde(default = "default_upstream_name")]
    pub default_upstream: String,
    #[serde(default)]
    pub default_mode: GatewayMode,
    /// Local sovereign upstream used when `hybrid` mode diverts sensitive requests away from cloud.
    #[serde(default = "default_upstream_name")]
    pub local_upstream: String,
    /// Entity kinds that force diversion to `local_upstream` in `hybrid` mode.
    #[serde(default = "default_local_only_entities")]
    pub local_only_entities: Vec<EntityKind>,
}

fn default_local_only_entities() -> Vec<EntityKind> {
    vec![EntityKind::SecretKey, EntityKind::PrivateIp]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpstreamConfig {
    pub base_url: String,
    #[serde(default = "default_max_in_flight")]
    pub max_in_flight: usize,
    #[serde(default = "default_max_queue_depth")]
    pub max_queue_depth: usize,
    #[serde(default = "default_queue_timeout_ms")]
    pub queue_timeout_ms: u64,
    #[serde(default = "default_request_timeout_ms")]
    pub request_timeout_ms: u64,
    #[serde(default)]
    pub models: Vec<String>,
    #[serde(default)]
    pub api_key: Option<String>,
    #[serde(default)]
    pub api_key_env: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AuthConfig {
    #[serde(default)]
    pub require_auth: bool,
    #[serde(default)]
    pub keys: Vec<AuthKeyConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthKeyConfig {
    pub key: String,
    pub user: String,
    #[serde(default)]
    pub team: Option<String>,
    #[serde(default = "default_role")]
    pub role: String,
    #[serde(default)]
    pub default_priority: Priority,
    #[serde(default)]
    pub max_tokens_cap: Option<u32>,
    #[serde(default)]
    pub rpm_limit: Option<u32>,
}

fn default_data_bind() -> SocketAddr {
    "127.0.0.1:8090".parse().expect("valid default data_bind")
}

fn default_admin_bind() -> SocketAddr {
    "127.0.0.1:61890".parse().expect("valid default admin_bind")
}

fn default_worker_threads() -> usize {
    2
}

fn default_true() -> bool {
    true
}

fn default_audit_path() -> Option<String> {
    Some("aegis-audit.jsonl".to_string())
}

fn default_recent_capacity() -> usize {
    200
}

fn default_upstream_name() -> String {
    "basalt-local".to_string()
}

fn default_max_in_flight() -> usize {
    2
}

fn default_max_queue_depth() -> usize {
    32
}

fn default_queue_timeout_ms() -> u64 {
    60_000
}

fn default_request_timeout_ms() -> u64 {
    600_000
}

fn default_role() -> String {
    "user".to_string()
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            profile: ServerProfile::Dev,
            data_bind: default_data_bind(),
            admin_bind: default_admin_bind(),
            worker_threads: default_worker_threads(),
            resolve_local_peer: true,
            trusted_proxies: Vec::new(),
        }
    }
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            audit_jsonl_path: default_audit_path(),
            audit_hash_chain: true,
            recent_requests_capacity: default_recent_capacity(),
            recent_events_capacity: default_recent_capacity(),
            inject_stream_usage: true,
            inspect_local: true,
            inspect_trace_capacity: default_trace_capacity(),
        }
    }
}

impl Default for RoutingConfig {
    fn default() -> Self {
        Self {
            default_upstream: default_upstream_name(),
            default_mode: GatewayMode::Passthrough,
            local_upstream: default_upstream_name(),
            local_only_entities: default_local_only_entities(),
        }
    }
}

impl Default for AegisConfig {
    fn default() -> Self {
        let mut upstreams = BTreeMap::new();
        upstreams.insert(
            "basalt-local".to_string(),
            UpstreamConfig {
                base_url: "http://127.0.0.1:8080".to_string(),
                max_in_flight: 2,
                max_queue_depth: 32,
                queue_timeout_ms: 60_000,
                request_timeout_ms: 600_000,
                models: vec!["qwen4".to_string()],
                api_key: None,
                api_key_env: None,
            },
        );
        Self {
            server: ServerConfig::default(),
            telemetry: TelemetryConfig::default(),
            routing: RoutingConfig::default(),
            anonymizer: AnonymizerConfig::default(),
            policy: PolicyConfig::default(),
            upstreams,
            auth: AuthConfig::default(),
        }
    }
}

impl UpstreamConfig {
    pub fn resolved_api_key(&self) -> Option<String> {
        if let Some(ref k) = self.api_key
            && !k.is_empty()
        {
            return Some(k.clone());
        }
        if let Some(ref env_name) = self.api_key_env
            && let Ok(val) = std::env::var(env_name)
            && !val.is_empty()
        {
            return Some(val);
        }
        None
    }
}

impl AegisConfig {
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self> {
        let path_ref = path.as_ref();
        let raw = std::fs::read_to_string(path_ref)
            .with_context(|| format!("failed to read config file {}", path_ref.display()))?;
        let cfg: Self = toml::from_str(&raw)
            .with_context(|| format!("failed to parse TOML config {}", path_ref.display()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        if self.server.data_bind == self.server.admin_bind {
            bail!(
                "data_bind ({}) and admin_bind ({}) must be different ports",
                self.server.data_bind,
                self.server.admin_bind
            );
        }
        if self.server.worker_threads == 0 {
            bail!("server.worker_threads must be >= 1");
        }
        if self.upstreams.is_empty() {
            bail!("at least one upstream must be configured");
        }
        if !self.upstreams.contains_key(&self.routing.default_upstream) {
            bail!(
                "routing.default_upstream '{}' does not exist in [upstreams]",
                self.routing.default_upstream
            );
        }
        if self.server.profile == ServerProfile::Production {
            if !self.auth.require_auth {
                bail!(
                    "server.profile = 'production' requires auth.require_auth = true (fail-closed)"
                );
            }
            if self.telemetry.inspect_local {
                bail!(
                    "server.profile = 'production' requires telemetry.inspect_local = false (zero plaintext prompt retention)"
                );
            }
        }
        for (name, up) in &self.upstreams {
            if up.max_in_flight == 0 {
                bail!("upstream '{name}': max_in_flight must be >= 1");
            }
            if !(up.base_url.starts_with("http://") || up.base_url.starts_with("https://")) {
                bail!("upstream '{name}': base_url must start with http:// or https://");
            }
        }
        Ok(())
    }

    pub fn resolve_upstream(&self, model: &str) -> (&str, &UpstreamConfig) {
        for (name, up) in &self.upstreams {
            if up.models.iter().any(|m| m == model) {
                return (name.as_str(), up);
            }
        }
        let default_name = self.routing.default_upstream.as_str();
        let default_up = self
            .upstreams
            .get(default_name)
            .expect("validated default_upstream exists");
        (default_name, default_up)
    }

    pub fn find_auth_key(&self, token: &str) -> Option<&AuthKeyConfig> {
        self.auth.keys.iter().find(|k| k.key == token)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_valid_and_separates_planes() {
        let cfg = AegisConfig::default();
        assert!(cfg.validate().is_ok());
        assert_eq!(cfg.server.data_bind.port(), 8090);
        assert_eq!(cfg.server.admin_bind.port(), 61890);
        let (name, up) = cfg.resolve_upstream("qwen4");
        assert_eq!(name, "basalt-local");
        assert_eq!(up.max_in_flight, 2);
    }

    #[test]
    fn rejects_identical_data_and_admin_ports() {
        let mut cfg = AegisConfig::default();
        cfg.server.admin_bind = cfg.server.data_bind;
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn production_profile_enforces_auth_and_disables_inspect_local() {
        let mut cfg = AegisConfig::default();
        cfg.server.profile = ServerProfile::Production;
        // Fails when require_auth is false
        assert!(cfg.validate().is_err());

        cfg.auth.require_auth = true;
        // Still fails while inspect_local is true
        assert!(cfg.validate().is_err());

        cfg.telemetry.inspect_local = false;
        assert!(cfg.validate().is_ok());
    }
}
