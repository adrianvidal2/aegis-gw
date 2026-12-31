//! Core shared runtime state (`GatewayState`) and atomic hot-reload logic (`ReloadSummary`)
//! for the Aegis AI Security Gateway Data Plane and Control Plane.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};

use aegis_core::{
    AdminAuthConfig, AegisConfig, AuthConfig, NoopSemanticDetector, SemanticDetector,
};
use aegis_dlp::{ImageOcrEngine, build_ocr_engine};
use aegis_mcp::McpFirewall;
use aegis_policy::{HitlQueue, LearningStore, PolicyEngine};
use aegis_telemetry::{EventLevel, TelemetryStore};
use aegis_tier0::Tier0Engine;
use aegis_tier1::OnnxSemanticDetector;
use aegis_vault::{SecretBroker, VaultStore};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::ha_redis::HaStateSync;
use crate::oidc::OidcVerifier;
use crate::rate_limit::RpmLimiter;
use crate::scheduler::UpstreamScheduler;
use crate::span_cache::SpanCache;
use crate::team_budget::TeamBudgetTracker;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReloadSummary {
    pub auth_keys_count: usize,
    pub admin_keys_count: usize,
    pub custom_terms_count: usize,
    pub policy_profile: String,
    pub injection_block_threshold: f32,
    pub tool_poisoning_block_threshold: f32,
}

pub struct GatewayState {
    pub config: AegisConfig,
    pub config_path: Option<PathBuf>,
    pub data_local_addr: SocketAddr,
    pub ready: Arc<AtomicBool>,
    pub live_auth: Arc<RwLock<AuthConfig>>,
    pub live_admin_auth: Arc<RwLock<AdminAuthConfig>>,
    pub live_tier0: Arc<RwLock<Arc<Tier0Engine>>>,
    pub live_ocr: Arc<RwLock<Arc<dyn ImageOcrEngine>>>,
    pub telemetry: Arc<TelemetryStore>,
    pub tier0: Arc<Tier0Engine>,
    pub semantic: Arc<dyn SemanticDetector>,
    pub vault: Arc<VaultStore>,
    pub ha_sync: Option<Arc<HaStateSync>>,
    pub secrets: Arc<SecretBroker>,
    pub policy: Arc<PolicyEngine>,
    pub hitl: Arc<HitlQueue>,
    pub learning: Arc<LearningStore>,
    pub mcp: Arc<McpFirewall>,
    pub span_cache: Arc<SpanCache>,
    pub rpm_limiter: Arc<RpmLimiter>,
    pub team_budgets: Arc<TeamBudgetTracker>,
    pub oidc: Arc<OidcVerifier>,
    pub schedulers: BTreeMap<String, Arc<UpstreamScheduler>>,
    pub http_client: reqwest::Client,
}

impl GatewayState {
    pub fn new(config: AegisConfig, data_local_addr: SocketAddr) -> Result<Arc<Self>> {
        Self::new_with_config_path(config, data_local_addr, None)
    }

    pub fn new_with_config_path(
        config: AegisConfig,
        data_local_addr: SocketAddr,
        config_path: Option<PathBuf>,
    ) -> Result<Arc<Self>> {
        let semantic: Arc<dyn SemanticDetector> = if config.semantic.enabled {
            Arc::new(
                OnnxSemanticDetector::from_config(&config.semantic)
                    .context("failed to initialize Tier 1 ONNX semantic detector")?,
            )
        } else {
            Arc::new(NoopSemanticDetector)
        };
        Self::new_with_semantic(config, data_local_addr, config_path, semantic)
    }

    pub fn new_with_semantic(
        config: AegisConfig,
        data_local_addr: SocketAddr,
        config_path: Option<PathBuf>,
        semantic: Arc<dyn SemanticDetector>,
    ) -> Result<Arc<Self>> {
        let telemetry = Arc::new(TelemetryStore::new(&config));
        let tier0 = Arc::new(
            Tier0Engine::new(&config.anonymizer).context("failed to build Tier 0 engine")?,
        );
        let ha_shared_secret = if config.ha.enabled {
            config.ha.resolved_master_key()
        } else {
            None
        };
        let vault = Arc::new(VaultStore::new_with_shared_key(
            &config.anonymizer,
            ha_shared_secret.as_deref(),
        ));
        let ha_sync = HaStateSync::from_config(&config.ha).map(Arc::new);
        let secrets = Arc::new(SecretBroker::from_config(&config.vault));
        let policy = Arc::new(PolicyEngine::new(config.policy.clone()));
        let hitl = Arc::new(HitlQueue::new(config.policy.hitl_timeout_secs));
        let learning = Arc::new(LearningStore::new(config.learning.clone()));
        let mcp = Arc::new(
            McpFirewall::with_semantic(
                config.mcp.clone(),
                Arc::clone(&tier0),
                Arc::clone(&semantic),
                Arc::clone(&vault),
                Arc::clone(&secrets),
                Arc::clone(&policy),
                Arc::clone(&hitl),
            )
            .context("failed to build MCP firewall")?,
        );
        let span_cache = Arc::new(SpanCache::new(4096));
        let rpm_limiter = Arc::new(RpmLimiter::new());
        let team_budgets = Arc::new(TeamBudgetTracker::new());
        let oidc = Arc::new(OidcVerifier::new(config.auth.oidc.clone()));

        let mut schedulers = BTreeMap::new();
        for (name, up) in &config.upstreams {
            schedulers.insert(
                name.clone(),
                UpstreamScheduler::new(
                    name.clone(),
                    up.max_in_flight,
                    up.max_queue_depth,
                    up.queue_timeout_ms,
                    Arc::clone(&telemetry),
                ),
            );
        }

        let http_client = reqwest::Client::builder()
            .pool_max_idle_per_host(16)
            .tcp_nodelay(true)
            .build()
            .context("failed to build upstream reqwest client")?;

        let live_auth = Arc::new(RwLock::new(config.auth.clone()));
        let live_admin_auth = Arc::new(RwLock::new(config.admin_auth.clone()));
        let live_tier0 = Arc::new(RwLock::new(Arc::clone(&tier0)));
        let ocr_engine = build_ocr_engine(&config.dlp.vision)
            .context("failed to initialize Vision DLP Layer-B OCR engine")?;
        let live_ocr = Arc::new(RwLock::new(ocr_engine));

        Ok(Arc::new(Self {
            config,
            config_path,
            data_local_addr,
            ready: Arc::new(AtomicBool::new(true)),
            live_auth,
            live_admin_auth,
            live_tier0,
            live_ocr,
            telemetry,
            tier0,
            semantic,
            vault,
            ha_sync,
            secrets,
            policy,
            hitl,
            learning,
            mcp,
            span_cache,
            rpm_limiter,
            team_budgets,
            oidc,
            schedulers,
            http_client,
        }))
    }

    pub fn current_tier0(&self) -> Arc<Tier0Engine> {
        self.live_tier0
            .read()
            .expect("live_tier0 rwlock poisoned")
            .clone()
    }

    pub fn current_ocr(&self) -> Arc<dyn ImageOcrEngine> {
        self.live_ocr
            .read()
            .expect("live_ocr rwlock poisoned")
            .clone()
    }

    pub fn current_auth(&self) -> AuthConfig {
        self.live_auth
            .read()
            .expect("live_auth rwlock poisoned")
            .clone()
    }

    pub fn current_admin_auth(&self) -> AdminAuthConfig {
        self.live_admin_auth
            .read()
            .expect("live_admin_auth rwlock poisoned")
            .clone()
    }

    pub fn set_ready(&self, ready: bool) {
        self.ready.store(ready, Ordering::Release);
    }

    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }

    /// Hot-reloads auth keys, admin RBAC keys, Tier-0 custom_terms, and IFC policy thresholds/rules
    /// from the configured TOML file without dropping in-flight connections or active IFC sessions.
    pub fn reload_from_disk(&self) -> Result<ReloadSummary> {
        let Some(ref path) = self.config_path else {
            bail!("hot-reload requires starting aegis-gw with `--config <path>`");
        };
        let new_cfg = AegisConfig::from_file(path)
            .with_context(|| format!("hot-reload failed validation for {}", path.display()))?;
        self.apply_reloaded_config(new_cfg)
    }

    /// Validates and atomically applies hot-reloadable configuration sections.
    pub fn apply_reloaded_config(&self, new_cfg: AegisConfig) -> Result<ReloadSummary> {
        new_cfg.validate()?;
        let new_tier0 = Arc::new(
            Tier0Engine::new(&new_cfg.anonymizer)
                .context("hot-reload failed to rebuild Tier-0 engine")?,
        );
        let new_ocr = build_ocr_engine(&new_cfg.dlp.vision)
            .context("hot-reload failed to rebuild Vision DLP OCR engine")?;

        let summary = ReloadSummary {
            auth_keys_count: new_cfg.auth.keys.len(),
            admin_keys_count: new_cfg.admin_auth.keys.len(),
            custom_terms_count: new_cfg.anonymizer.custom_terms.len(),
            policy_profile: format!("{:?}", new_cfg.policy.profile),
            injection_block_threshold: new_cfg.policy.injection_block_threshold,
            tool_poisoning_block_threshold: new_cfg.policy.tool_poisoning_block_threshold,
        };

        self.oidc.reload_config(new_cfg.auth.oidc.clone());
        if let Ok(mut g) = self.live_auth.write() {
            *g = new_cfg.auth;
        }
        if let Ok(mut g) = self.live_admin_auth.write() {
            *g = new_cfg.admin_auth;
        }
        if let Ok(mut g) = self.live_tier0.write() {
            *g = new_tier0;
        }
        if let Ok(mut g) = self.live_ocr.write() {
            *g = new_ocr;
        }
        self.policy.reload_config(new_cfg.policy);
        self.span_cache.clear();

        self.telemetry.push_event(
            EventLevel::Info,
            None,
            format!(
                "Hot-reload applied: auth_keys={} admin_keys={} custom_terms={} policy={} (inj>={:.2}, mcp>={:.2})",
                summary.auth_keys_count,
                summary.admin_keys_count,
                summary.custom_terms_count,
                summary.policy_profile,
                summary.injection_block_threshold,
                summary.tool_poisoning_block_threshold,
            ),
        );

        Ok(summary)
    }
}
