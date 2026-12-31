pub mod security;
pub mod server;

pub use security::*;
pub use server::*;

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::identity::{AdminIdentity, AdminRole};

pub(super) fn default_true() -> bool {
    true
}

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
    pub semantic: SemanticConfig,
    #[serde(default)]
    pub vault: VaultSecretsConfig,
    #[serde(default)]
    pub policy: PolicyConfig,
    #[serde(default)]
    pub mcp: McpConfig,
    #[serde(default)]
    pub upstreams: BTreeMap<String, UpstreamConfig>,
    #[serde(default)]
    pub auth: AuthConfig,
    #[serde(default)]
    pub admin_auth: AdminAuthConfig,
    #[serde(default)]
    pub alerts: AlertsConfig,
    #[serde(default)]
    pub ha: HaConfig,
    #[serde(default)]
    pub dlp: DlpConfig,
    #[serde(default)]
    pub learning: LearningConfig,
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
                ..UpstreamConfig::default()
            },
        );
        Self {
            server: ServerConfig::default(),
            telemetry: TelemetryConfig::default(),
            routing: RoutingConfig::default(),
            anonymizer: AnonymizerConfig::default(),
            semantic: SemanticConfig::default(),
            vault: VaultSecretsConfig::default(),
            policy: PolicyConfig::default(),
            mcp: McpConfig::default(),
            upstreams,
            auth: AuthConfig::default(),
            admin_auth: AdminAuthConfig::default(),
            alerts: AlertsConfig::default(),
            ha: HaConfig::default(),
            dlp: DlpConfig::default(),
            learning: LearningConfig::default(),
        }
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
        self.server.data_tls.validate("server.data_tls")?;
        self.server.admin_tls.validate("server.admin_tls")?;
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
            if !self.admin_auth.require_auth {
                bail!(
                    "server.profile = 'production' requires admin_auth.require_auth = true (Control Plane RBAC fail-closed)"
                );
            }
            let has_admin_cred = self.admin_auth.keys.iter().any(|k| {
                k.role == AdminRole::Admin
                    && (k.key.as_deref().is_some_and(|s| !s.is_empty())
                        || k.key_env.as_deref().is_some_and(|s| !s.is_empty()))
            }) || (self.auth.oidc.enabled
                && self
                    .auth
                    .oidc
                    .admin_role_map
                    .values()
                    .any(|&r| r == AdminRole::Admin));
            if !has_admin_cred {
                bail!(
                    "server.profile = 'production' requires at least one [[admin_auth.keys]] entry with role = 'admin' (or auth.oidc.admin_role_map admin mapping)"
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
        if self.auth.oidc.enabled {
            if self.auth.oidc.issuer.trim().is_empty() {
                bail!("auth.oidc.enabled = true requires a non-empty issuer");
            }
            if self.auth.oidc.audience.trim().is_empty() {
                bail!("auth.oidc.enabled = true requires a non-empty audience");
            }
            if !(self.auth.oidc.jwks_uri.starts_with("http://")
                || self.auth.oidc.jwks_uri.starts_with("https://"))
            {
                bail!("auth.oidc.jwks_uri must start with http:// or https://");
            }
        }
        if self.telemetry.siem.enabled && self.telemetry.siem.endpoint.trim().is_empty() {
            bail!("telemetry.siem.enabled = true requires a non-empty endpoint");
        }
        if self.alerts.enabled {
            for sink in &self.alerts.sinks {
                if !(sink.url.starts_with("http://") || sink.url.starts_with("https://")) {
                    bail!(
                        "alerts sink '{}': url must start with http:// or https://",
                        sink.name
                    );
                }
            }
        }
        if self.ha.enabled {
            if self.ha.redis_addr.trim().is_empty() {
                bail!("ha.enabled = true requires a non-empty redis_addr (host:port)");
            }
            if self.ha.master_key.as_deref().is_none_or(|s| s.is_empty())
                && self
                    .ha
                    .master_key_env
                    .as_deref()
                    .is_none_or(|s| s.is_empty())
            {
                bail!(
                    "ha.enabled = true requires ha.master_key or ha.master_key_env for client-side XChaCha20-Poly1305 encryption"
                );
            }
        }
        if !(0.65..=0.90).contains(&self.learning.min_safe_threshold)
            || !(0.65..=0.90).contains(&self.learning.max_safe_threshold)
            || self.learning.min_safe_threshold >= self.learning.max_safe_threshold
        {
            bail!(
                "learning safe threshold band must satisfy 0.65 <= min_safe_threshold < max_safe_threshold <= 0.90"
            );
        }
        if !(250..=30_000).contains(&self.dlp.vision.ocr_timeout_ms) {
            bail!(
                "dlp.vision.ocr_timeout_ms ({}) must be within 250..=30000 ms",
                self.dlp.vision.ocr_timeout_ms
            );
        }
        if self.dlp.vision.ocr_max_concurrent == 0 {
            bail!("dlp.vision.ocr_max_concurrent must be >= 1");
        }
        match self.dlp.vision.ocr_backend {
            OcrBackendKind::None => {}
            OcrBackendKind::Http => {
                let ep = self
                    .dlp
                    .vision
                    .ocr_endpoint
                    .as_deref()
                    .map(str::trim)
                    .unwrap_or("");
                if !(ep.starts_with("http://") || ep.starts_with("https://")) {
                    bail!(
                        "dlp.vision.ocr_backend = 'http' requires dlp.vision.ocr_endpoint starting with http:// or https://"
                    );
                }
            }
            OcrBackendKind::Command => {
                let bin = self.dlp.vision.ocr_command_bin.trim();
                let unsafe_chars = [' ', '\t', '\n', '\r', ';', '|', '&', '`', '$', '>', '<'];
                if bin.is_empty() || bin.chars().any(|c| unsafe_chars.contains(&c)) {
                    bail!(
                        "dlp.vision.ocr_backend = 'command' requires a clean executable path/name in dlp.vision.ocr_command_bin (no shell metacharacters)"
                    );
                }
            }
        }
        Ok(())
    }

    /// Runtime fail-closed verification executed by `aegis-gw serve` (separate from offline `check-config`).
    /// Ensures that referenced `*_env` secrets are actually populated in the process environment.
    pub fn validate_runtime_secrets(&self) -> Result<()> {
        if self.server.profile == ServerProfile::Production {
            let has_resolved_admin = self
                .admin_auth
                .keys
                .iter()
                .any(|k| k.role == AdminRole::Admin && k.resolved_key().is_some())
                || (self.auth.oidc.enabled
                    && self
                        .auth
                        .oidc
                        .admin_role_map
                        .values()
                        .any(|&r| r == AdminRole::Admin));
            if !has_resolved_admin {
                bail!(
                    "fail-closed production boot: zero resolved Admin credentials (export the env var referenced by [[admin_auth.keys]].key_env)"
                );
            }
            let has_resolved_client = self.auth.keys.iter().any(|k| k.resolved_key().is_some())
                || self.auth.oidc.enabled
                || (self.server.data_tls.enabled
                    && self
                        .server
                        .data_tls
                        .client_ca_path
                        .as_deref()
                        .is_some_and(|s| !s.trim().is_empty()));
            if !has_resolved_client {
                bail!(
                    "fail-closed production boot: zero resolved Data Plane client credentials (export [[auth.keys]].key_env or enable OIDC/mTLS)"
                );
            }
        }
        if self.ha.enabled && self.ha.resolved_master_key().is_none() {
            bail!(
                "fail-closed HA boot: ha.master_key / ha.master_key_env resolved to empty secret"
            );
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
        self.auth.find_key(token)
    }

    pub fn authenticate_admin(&self, token: &str) -> Option<AdminIdentity> {
        self.admin_auth.authenticate(token)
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
    fn production_profile_enforces_auth_rbac_and_disables_inspect_local() {
        let mut cfg = AegisConfig::default();
        cfg.server.profile = ServerProfile::Production;
        // Fails when require_auth is false
        assert!(cfg.validate().is_err());

        cfg.auth.require_auth = true;
        // Fails when admin_auth.require_auth is false
        assert!(cfg.validate().is_err());

        cfg.admin_auth.require_auth = true;
        // Fails when no admin-role key exists
        assert!(cfg.validate().is_err());

        cfg.admin_auth.keys.push(AdminKeyConfig {
            key: None,
            key_env: Some("AEGIS_ADMIN_KEY".to_string()),
            user: "secops-lead".to_string(),
            role: AdminRole::Admin,
        });
        // Still fails while inspect_local is true
        assert!(cfg.validate().is_err());

        cfg.telemetry.inspect_local = false;
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn constant_time_admin_auth_matches_roles_cleanly() {
        let mut cfg = AegisConfig::default();
        cfg.admin_auth.require_auth = true;
        cfg.admin_auth.keys.push(AdminKeyConfig {
            key: Some("adm_secret_01".to_string()),
            key_env: None,
            user: "adrian".to_string(),
            role: AdminRole::Admin,
        });
        cfg.admin_auth.keys.push(AdminKeyConfig {
            key: Some("aud_secret_01".to_string()),
            key_env: None,
            user: "dpo".to_string(),
            role: AdminRole::Auditor,
        });

        let a = cfg.authenticate_admin("adm_secret_01").expect("admin match");
        assert_eq!(a.user, "adrian");
        assert_eq!(a.role, AdminRole::Admin);
        assert!(a.role.can_mutate_pins());

        let d = cfg.authenticate_admin("aud_secret_01").expect("auditor match");
        assert_eq!(d.user, "dpo");
        assert_eq!(d.role, AdminRole::Auditor);
        assert!(!d.role.can_decide_hitl());
        assert!(!d.role.can_mutate_pins());

        assert!(cfg.authenticate_admin("wrong").is_none());
        assert!(cfg.authenticate_admin("").is_none());
    }

    #[test]
    fn vision_ocr_backend_validation_is_fail_closed() {
        let mut cfg = AegisConfig::default();
        cfg.dlp.vision.ocr_backend = OcrBackendKind::Http;
        cfg.dlp.vision.ocr_endpoint = None;
        assert!(cfg.validate().is_err(), "http backend must require endpoint");

        cfg.dlp.vision.ocr_endpoint = Some("ftp://invalid".to_string());
        assert!(cfg.validate().is_err(), "http backend must require http(s)");

        cfg.dlp.vision.ocr_endpoint = Some("http://127.0.0.1:8884/ocr".to_string());
        assert!(cfg.validate().is_ok());

        cfg.dlp.vision.ocr_backend = OcrBackendKind::Command;
        cfg.dlp.vision.ocr_command_bin = "tesseract; rm -rf /".to_string();
        assert!(cfg.validate().is_err(), "shell metacharacters must be rejected");

        cfg.dlp.vision.ocr_command_bin = "tesseract".to_string();
        assert!(cfg.validate().is_ok());
    }
}
