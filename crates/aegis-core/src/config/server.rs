use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

use super::{GatewayMode, ServerProfile, default_true};
use crate::detector::EntityKind;
use crate::identity::{AdminIdentity, AdminRole, Priority};

/// Native pure-Rust TLS / mTLS listener configuration (`rustls`, zero OpenSSL).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TlsConfig {
    #[serde(default)]
    pub enabled: bool,
    /// PEM-encoded server certificate chain path.
    #[serde(default)]
    pub cert_path: Option<String>,
    /// PEM-encoded PKCS#8 / RSA / EC private key path.
    #[serde(default)]
    pub key_path: Option<String>,
    /// Optional PEM-encoded CA bundle path to enforce mutual TLS (mTLS) client certificates.
    #[serde(default)]
    pub client_ca_path: Option<String>,
}

impl TlsConfig {
    pub fn validate(&self, label: &str) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        let cert = self
            .cert_path
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| anyhow::anyhow!("{label}.enabled = true requires cert_path"))?;
        let key = self
            .key_path
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| anyhow::anyhow!("{label}.enabled = true requires key_path"))?;
        if !Path::new(cert).exists() {
            bail!("{label}.cert_path does not exist: {cert}");
        }
        if !Path::new(key).exists() {
            bail!("{label}.key_path does not exist: {key}");
        }
        if let Some(ca) = self.client_ca_path.as_deref().filter(|s| !s.trim().is_empty())
            && !Path::new(ca).exists()
        {
            bail!("{label}.client_ca_path does not exist: {ca}");
        }
        Ok(())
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
    /// Graceful drain window (seconds) upon SIGTERM/SIGINT before forcefully closing streams.
    #[serde(default = "default_shutdown_grace_secs")]
    pub shutdown_grace_secs: u64,
    /// Optional native rustls TLS/mTLS configuration for Data Plane (:8090).
    #[serde(default)]
    pub data_tls: TlsConfig,
    /// Optional native rustls TLS/mTLS configuration for Control Plane (:61890).
    #[serde(default)]
    pub admin_tls: TlsConfig,
}

fn default_shutdown_grace_secs() -> u64 {
    30
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum SiemFormat {
    #[default]
    Json,
    Cef,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum SiemSink {
    #[default]
    HttpHec,
    SyslogUdp,
    SyslogTcp,
}

/// Optional non-blocking SIEM forwarder (Splunk HEC / Sentinel / Elastic / Wazuh Syslog CEF).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SiemConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub format: SiemFormat,
    #[serde(default)]
    pub sink: SiemSink,
    /// HTTP URL (for `http_hec`) or `host:port` (for `syslog_udp` / `syslog_tcp`).
    #[serde(default)]
    pub endpoint: String,
    #[serde(default)]
    pub auth_token: Option<String>,
    #[serde(default)]
    pub auth_token_env: Option<String>,
    #[serde(default = "default_siem_timeout_ms")]
    pub timeout_ms: u64,
}

fn default_siem_timeout_ms() -> u64 {
    5000
}

impl Default for SiemConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            format: SiemFormat::Json,
            sink: SiemSink::HttpHec,
            endpoint: String::new(),
            auth_token: None,
            auth_token_env: None,
            timeout_ms: default_siem_timeout_ms(),
        }
    }
}

impl SiemConfig {
    pub fn resolved_token(&self) -> Option<String> {
        if let Some(ref t) = self.auth_token
            && !t.is_empty()
        {
            return Some(t.clone());
        }
        if let Some(ref env_name) = self.auth_token_env
            && let Ok(val) = std::env::var(env_name)
            && !val.is_empty()
        {
            return Some(val);
        }
        None
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum AlertSinkKind {
    #[default]
    Webhook,
    Slack,
    Teams,
}

/// Optional High-Availability multi-replica state backend (Redis / Valkey with
/// client-side XChaCha20-Poly1305 encryption so Redis NEVER sees plaintext PII).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HaConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Redis/Valkey TCP address (`host:port`, e.g. `127.0.0.1:6379` or `redis.aegis.svc:6379`).
    #[serde(default)]
    pub redis_addr: String,
    #[serde(default)]
    pub redis_password: Option<String>,
    #[serde(default)]
    pub redis_password_env: Option<String>,
    /// Shared cluster master secret used to derive per-session XChaCha20-Poly1305 keys (prefer `master_key_env`).
    #[serde(default)]
    pub master_key: Option<String>,
    #[serde(default)]
    pub master_key_env: Option<String>,
    #[serde(default = "default_ha_prefix")]
    pub key_prefix: String,
    #[serde(default = "default_ha_timeout_ms")]
    pub timeout_ms: u64,
}

fn default_ha_prefix() -> String {
    "aegis:v1".to_string()
}

fn default_ha_timeout_ms() -> u64 {
    250
}

impl Default for HaConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            redis_addr: String::new(),
            redis_password: None,
            redis_password_env: None,
            master_key: None,
            master_key_env: None,
            key_prefix: default_ha_prefix(),
            timeout_ms: default_ha_timeout_ms(),
        }
    }
}

impl HaConfig {
    pub fn resolved_password(&self) -> Option<String> {
        if let Some(ref p) = self.redis_password
            && !p.is_empty()
        {
            return Some(p.clone());
        }
        if let Some(ref env_name) = self.redis_password_env
            && let Ok(val) = std::env::var(env_name)
            && !val.is_empty()
        {
            return Some(val);
        }
        None
    }

    pub fn resolved_master_key(&self) -> Option<String> {
        if let Some(ref k) = self.master_key
            && !k.is_empty()
        {
            return Some(k.clone());
        }
        if let Some(ref env_name) = self.master_key_env
            && let Ok(val) = std::env::var(env_name)
            && !val.is_empty()
        {
            return Some(val);
        }
        None
    }
}

/// Real-time SOC alerting configuration (HMAC-SHA256 webhooks, Slack Block Kit, MS Teams).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AlertsConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Optional Control Plane URL included in Slack/Teams HITL cards (e.g. `https://aegis.corp:61890/_ui`).
    #[serde(default)]
    pub control_plane_public_url: Option<String>,
    #[serde(default)]
    pub sinks: Vec<AlertSinkConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertSinkConfig {
    pub name: String,
    #[serde(default)]
    pub kind: AlertSinkKind,
    pub url: String,
    /// Optional HMAC-SHA256 signing secret (`X-Aegis-Signature-256: sha256=...`) for generic webhooks.
    #[serde(default)]
    pub hmac_secret: Option<String>,
    #[serde(default)]
    pub hmac_secret_env: Option<String>,
    /// Event filter (`hitl_pending`, `lethal_trifecta`, `mcp_rug_pull`, `tier1_attack_blocked`, `admin_auth_failed`). Empty = all.
    #[serde(default)]
    pub events: Vec<String>,
    #[serde(default = "default_alert_retries")]
    pub max_retries: u32,
}

fn default_alert_retries() -> u32 {
    3
}

impl AlertSinkConfig {
    pub fn resolved_hmac_secret(&self) -> Option<String> {
        if let Some(ref s) = self.hmac_secret
            && !s.is_empty()
        {
            return Some(s.clone());
        }
        if let Some(ref env_name) = self.hmac_secret_env
            && let Ok(val) = std::env::var(env_name)
            && !val.is_empty()
        {
            return Some(val);
        }
        None
    }

    pub fn matches_event(&self, event_kind: &str) -> bool {
        self.events.is_empty() || self.events.iter().any(|e| e == event_kind || e == "*")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetryConfig {
    #[serde(default = "default_audit_path")]
    pub audit_jsonl_path: Option<String>,
    /// Enable BLAKE3 tamper-evident hash-chain linking every audit record sequentially.
    #[serde(default = "default_true")]
    pub audit_hash_chain: bool,
    /// Max bytes per audit JSONL segment before BLAKE3-chained rotation (default 50 MiB; 0 = disabled).
    #[serde(default = "default_audit_max_bytes")]
    pub audit_max_bytes: u64,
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
    /// Optional non-blocking SIEM forwarder (Splunk HEC / Sentinel / Wazuh Syslog CEF).
    #[serde(default)]
    pub siem: SiemConfig,
}

fn default_audit_max_bytes() -> u64 {
    50 * 1024 * 1024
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

/// Protocol dialect spoken by a configured upstream LLM endpoint.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamProvider {
    /// Standard OpenAI-compatible HTTP API (`/v1/chat/completions`, `/v1/responses`, Basalt, vLLM).
    #[default]
    OpenAiCompat,
    /// Anthropic Messages API (`/v1/messages`, `x-api-key`).
    Anthropic,
    /// Microsoft Azure OpenAI (`/openai/deployments/{deployment}/...`, `api-key` + `api-version`).
    AzureOpenAi,
    /// Google Gemini / AI Studio (`x-goog-api-key`) or Vertex AI (`Authorization: Bearer`).
    Gemini,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpstreamConfig {
    pub base_url: String,
    #[serde(default)]
    pub provider: UpstreamProvider,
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
    /// Default Azure OpenAI `api-version` query parameter (e.g. `"2025-03-01-preview"`).
    #[serde(default)]
    pub api_version: Option<String>,
    /// Optional logical-model -> Azure deployment name alias mapping.
    #[serde(default)]
    pub deployment_map: BTreeMap<String, String>,
}

impl Default for UpstreamConfig {
    fn default() -> Self {
        Self {
            base_url: "http://127.0.0.1:8080".to_string(),
            provider: UpstreamProvider::OpenAiCompat,
            max_in_flight: default_max_in_flight(),
            max_queue_depth: default_max_queue_depth(),
            queue_timeout_ms: default_queue_timeout_ms(),
            request_timeout_ms: default_request_timeout_ms(),
            models: Vec::new(),
            api_key: None,
            api_key_env: None,
            api_version: None,
            deployment_map: BTreeMap::new(),
        }
    }
}

/// Optional enterprise OIDC / JWT verification via cached JWKS (`enabled = false` by default).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OidcConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub issuer: String,
    #[serde(default)]
    pub audience: String,
    #[serde(default)]
    pub jwks_uri: String,
    #[serde(default = "default_jwks_refresh_secs")]
    pub jwks_refresh_secs: u64,
    #[serde(default = "default_oidc_user_claim")]
    pub user_claim: String,
    #[serde(default = "default_oidc_team_claim")]
    pub team_claim: String,
    #[serde(default = "default_oidc_roles_claim")]
    pub roles_claim: String,
    /// Optional mapping from IdP role/group names to Control Plane RBAC roles (`admin`, `soc_analyst`, `auditor`).
    #[serde(default)]
    pub admin_role_map: BTreeMap<String, AdminRole>,
}

fn default_jwks_refresh_secs() -> u64 {
    3600
}

fn default_oidc_user_claim() -> String {
    "preferred_username".to_string()
}

fn default_oidc_team_claim() -> String {
    "department".to_string()
}

fn default_oidc_roles_claim() -> String {
    "roles".to_string()
}

impl Default for OidcConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            issuer: String::new(),
            audience: String::new(),
            jwks_uri: String::new(),
            jwks_refresh_secs: default_jwks_refresh_secs(),
            user_claim: default_oidc_user_claim(),
            team_claim: default_oidc_team_claim(),
            roles_claim: default_oidc_roles_claim(),
            admin_role_map: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AuthConfig {
    #[serde(default)]
    pub require_auth: bool,
    #[serde(default)]
    pub keys: Vec<AuthKeyConfig>,
    #[serde(default)]
    pub oidc: OidcConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthKeyConfig {
    #[serde(default)]
    pub key: String,
    #[serde(default)]
    pub key_env: Option<String>,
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

impl AuthKeyConfig {
    pub fn resolved_key(&self) -> Option<String> {
        if !self.key.is_empty() {
            return Some(self.key.clone());
        }
        if let Some(ref env_name) = self.key_env
            && let Ok(val) = std::env::var(env_name)
            && !val.is_empty()
        {
            return Some(val);
        }
        None
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AdminAuthConfig {
    /// Require Bearer / X-Aegis-Admin-Key authentication on Control Plane (`/_admin/*`).
    /// Mandatory (`true`, fail-closed) when `server.profile = "production"`.
    #[serde(default)]
    pub require_auth: bool,
    /// Allow unauthenticated `GET /metrics` scraping (e.g. from private Prometheus sidecar).
    #[serde(default)]
    pub allow_metrics_unauthenticated: bool,
    /// Configured Control Plane operators with RBAC roles (`admin`, `soc_analyst`, `auditor`).
    #[serde(default)]
    pub keys: Vec<AdminKeyConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminKeyConfig {
    /// Inline secret key (for dev/test; prefer `key_env` in production).
    #[serde(default)]
    pub key: Option<String>,
    /// Environment variable holding the secret key (recommended for production).
    #[serde(default)]
    pub key_env: Option<String>,
    pub user: String,
    #[serde(default)]
    pub role: AdminRole,
}

impl AdminKeyConfig {
    pub fn resolved_key(&self) -> Option<String> {
        if let Some(ref k) = self.key
            && !k.is_empty()
        {
            return Some(k.clone());
        }
        if let Some(ref env_name) = self.key_env
            && let Ok(val) = std::env::var(env_name)
            && !val.is_empty()
        {
            return Some(val);
        }
        None
    }
}

impl AuthConfig {
    pub fn find_key(&self, token: &str) -> Option<&AuthKeyConfig> {
        let mut matched: Option<&AuthKeyConfig> = None;
        for k in &self.keys {
            if let Some(secret) = k.resolved_key()
                && constant_time_secret_eq(&secret, token)
            {
                matched = Some(k);
            }
        }
        matched
    }
}

impl AdminAuthConfig {
    pub fn authenticate(&self, token: &str) -> Option<AdminIdentity> {
        let mut matched: Option<AdminIdentity> = None;
        for k in &self.keys {
            if let Some(secret) = k.resolved_key()
                && constant_time_secret_eq(&secret, token)
            {
                matched = Some(AdminIdentity {
                    user: k.user.clone(),
                    role: k.role,
                    auth_source: if k.key_env.is_some() {
                        "admin_key_env".to_string()
                    } else {
                        "admin_key".to_string()
                    },
                });
            }
        }
        matched
    }
}

/// Constant-time secret equality using fixed-width 32-byte BLAKE3 digests (no length or prefix timing leak).
pub fn constant_time_secret_eq(a: &str, b: &str) -> bool {
    if a.is_empty() || b.is_empty() {
        return false;
    }
    let da = blake3::hash(a.as_bytes());
    let db = blake3::hash(b.as_bytes());
    let mut diff = 0u8;
    for (&x, &y) in da.as_bytes().iter().zip(db.as_bytes().iter()) {
        diff |= x ^ y;
    }
    diff == 0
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
            shutdown_grace_secs: default_shutdown_grace_secs(),
            data_tls: TlsConfig::default(),
            admin_tls: TlsConfig::default(),
        }
    }
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            audit_jsonl_path: default_audit_path(),
            audit_hash_chain: true,
            audit_max_bytes: default_audit_max_bytes(),
            recent_requests_capacity: default_recent_capacity(),
            recent_events_capacity: default_recent_capacity(),
            inject_stream_usage: true,
            inspect_local: true,
            inspect_trace_capacity: default_trace_capacity(),
            siem: SiemConfig::default(),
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

    /// Resolves the physical Azure deployment name for a requested deployment/model alias.
    pub fn resolve_azure_deployment<'a>(&'a self, requested: &'a str) -> &'a str {
        self.deployment_map
            .get(requested)
            .map(String::as_str)
            .unwrap_or(requested)
    }

    /// Effective Azure `api-version` (client query param takes precedence over config default).
    pub fn effective_api_version<'a>(&'a self, client_override: Option<&'a str>) -> &'a str {
        client_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                self.api_version
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or("2025-03-01-preview")
    }
}

