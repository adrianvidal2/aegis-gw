use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::detector::EntityKind;
use crate::identity::{AdminIdentity, AdminRole, Priority};
use crate::policy::{
    ConfidentialityLevel, IntegrityLevel, PolicyProfile, ToolCapability, ToolPolicyRule,
    TrifectaAction,
};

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

/// Safe HITL Active Learning & Bounded Threshold Advisor configuration (strictly opt-in).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LearningConfig {
    /// Disabled by default for strict zero-retention privacy.
    #[serde(default)]
    pub enabled: bool,
    /// Separate JSONL log storing ONLY pre-anonymized HITL feedback records (0 raw PII).
    #[serde(default = "default_learning_feedback_path")]
    pub feedback_jsonl_path: Option<String>,
    /// Minimum labeled samples per team before recommending a threshold shift.
    #[serde(default = "default_learning_min_samples")]
    pub min_samples_for_recommendation: usize,
    /// Hard floor for recommended Tier-1 thresholds (never relaxes below 0.65).
    #[serde(default = "default_learning_min_threshold")]
    pub min_safe_threshold: f32,
    /// Hard ceiling for recommended Tier-1 thresholds (never weakens above 0.90).
    #[serde(default = "default_learning_max_threshold")]
    pub max_safe_threshold: f32,
}

fn default_learning_feedback_path() -> Option<String> {
    Some("aegis-learning-feedback.jsonl".to_string())
}

fn default_learning_min_samples() -> usize {
    5
}

fn default_learning_min_threshold() -> f32 {
    0.65
}

fn default_learning_max_threshold() -> f32 {
    0.90
}

impl Default for LearningConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            feedback_jsonl_path: default_learning_feedback_path(),
            min_samples_for_recommendation: default_learning_min_samples(),
            min_safe_threshold: default_learning_min_threshold(),
            max_safe_threshold: default_learning_max_threshold(),
        }
    }
}

/// Tier-1 local neural semantic detector configuration (ONNX INT8 via `ort`, 0 MiB VRAM by default).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SemanticConfig {
    /// Disabled by default until a trained ONNX model is configured.
    #[serde(default)]
    pub enabled: bool,
    /// Path to `aegis-encoder-v1` ONNX model file.
    #[serde(default = "default_semantic_model_path")]
    pub model_path: String,
    /// Path to HuggingFace `tokenizer.json`.
    #[serde(default = "default_semantic_tokenizer_path")]
    pub tokenizer_path: String,
    /// Optional companion `aegis_model_meta.json` (temperature scaling & label config).
    #[serde(default)]
    pub meta_path: Option<String>,
    /// Execution provider: `"cpu"` (0 MiB VRAM, recommended alongside Basalt).
    #[serde(default = "default_semantic_ep")]
    pub execution_provider: String,
    /// Intra-op CPU threads strictly bounded so Basalt workers on CPU are never starved.
    #[serde(default = "default_semantic_threads")]
    pub intra_op_threads: usize,
    /// Max concurrent ONNX inferences (prevents CPU oversubscription under bursts).
    #[serde(default = "default_semantic_concurrency")]
    pub max_concurrent_inferences: usize,
    /// Hard anti-DoS cap on sliding windows per payload.
    #[serde(default = "default_semantic_max_windows")]
    pub max_windows_per_request: usize,
    /// Minimum softmax confidence to emit a Tier-1 NER entity span.
    #[serde(default = "default_ner_threshold")]
    pub ner_confidence_threshold: f32,
    /// Fail-closed if Tier-1 inference fails on a request when enabled.
    #[serde(default = "default_true")]
    pub fail_closed_on_error: bool,
}

fn default_semantic_model_path() -> String {
    "models/aegis-encoder-v1-int8.onnx".to_string()
}

fn default_semantic_tokenizer_path() -> String {
    "models/tokenizer.json".to_string()
}

fn default_semantic_ep() -> String {
    "cpu".to_string()
}

fn default_semantic_threads() -> usize {
    3
}

fn default_semantic_concurrency() -> usize {
    2
}

fn default_semantic_max_windows() -> usize {
    16
}

fn default_ner_threshold() -> f32 {
    0.78
}

impl Default for SemanticConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            model_path: default_semantic_model_path(),
            tokenizer_path: default_semantic_tokenizer_path(),
            meta_path: None,
            execution_provider: default_semantic_ep(),
            intra_op_threads: default_semantic_threads(),
            max_concurrent_inferences: default_semantic_concurrency(),
            max_windows_per_request: default_semantic_max_windows(),
            ner_confidence_threshold: default_ner_threshold(),
            fail_closed_on_error: true,
        }
    }
}

/// Zero-Exposure managed secret broker configuration.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct VaultSecretsConfig {
    #[serde(default)]
    pub managed_secrets: Vec<ManagedSecretConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManagedSecretConfig {
    /// Opaque synthetic handle exposed to agents/LLMs (e.g. `aegis_sec_github_01`).
    pub handle: String,
    /// Environment variable containing the real secret value.
    #[serde(default)]
    pub env_source: Option<String>,
    /// Optional inline value (for local dev/testing only; prefer `env_source` in production).
    #[serde(default)]
    pub value: Option<String>,
    /// MCP server IDs authorized to receive this secret (empty = any server if tool/host match).
    #[serde(default)]
    pub allowed_servers: Vec<String>,
    /// Tool names authorized to receive this secret (empty = any tool on allowed servers).
    #[serde(default)]
    pub allowed_tools: Vec<String>,
    /// Destination hostnames allowed if the tool arguments contain URLs.
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
}

/// MCP Firewall configuration (protects STDIO `mcp-wrap` and Streamable HTTP `/mcp/{server}`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Pin tool schemas cryptographically (BLAKE3) on first `tools/list` (TOFU).
    #[serde(default = "default_true")]
    pub pin_tools_on_first_seen: bool,
    /// Reject/quarantine tools whose description or schema mutates after pinning (anti Rug-Pull).
    #[serde(default = "default_true")]
    pub reject_on_pin_mismatch: bool,
    /// Reject `tools/call` for any tool not previously seen and verified in `tools/list`.
    #[serde(default = "default_true")]
    pub reject_unpinned_calls: bool,
    /// Block server-initiated reverse requests (`sampling/createMessage`, `elicitation/create`) by default.
    #[serde(default = "default_true")]
    pub block_server_sampling: bool,
    /// Block path traversal, sensitive host files (~/.ssh, /etc/shadow, .aws), and SSRF targets in arguments.
    #[serde(default = "default_true")]
    pub block_ssrf_and_traversal: bool,
    /// Maximum allowed byte length of a single tool description (anti context-stuffing / poisoning).
    #[serde(default = "default_max_tool_desc_bytes")]
    pub max_tool_description_bytes: usize,
    /// Anonymize PII/secrets returned inside MCP `tools/call` responses before sending to LLM.
    #[serde(default = "default_true")]
    pub anonymize_tool_responses: bool,
    /// Optional path to persist cryptographic tool pins across restarts.
    #[serde(default)]
    pub pins_file: Option<String>,
    /// Per-server MCP security policies & HTTP upstream URLs.
    #[serde(default)]
    pub servers: BTreeMap<String, McpServerConfig>,
}

fn default_max_tool_desc_bytes() -> usize {
    4096
}

impl Default for McpConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            pin_tools_on_first_seen: true,
            reject_on_pin_mismatch: true,
            reject_unpinned_calls: true,
            block_server_sampling: true,
            block_ssrf_and_traversal: true,
            max_tool_description_bytes: default_max_tool_desc_bytes(),
            anonymize_tool_responses: true,
            pins_file: None,
            servers: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpServerConfig {
    /// Upstream HTTP endpoint for Streamable HTTP MCP proxying (`POST /mcp/{server_id}`).
    #[serde(default)]
    pub upstream_url: Option<String>,
    /// Integrity level of data returned by this server (defaults to `untrusted_external`).
    #[serde(default = "default_untrusted_integrity")]
    pub trust_level: IntegrityLevel,
    /// Minimum confidentiality level assigned to data returned by this server.
    #[serde(default)]
    pub confidentiality: Option<ConfidentialityLevel>,
    /// Default capabilities attributed to tools exposed by this server.
    #[serde(default)]
    pub capabilities: Vec<ToolCapability>,
    /// Allow this server to send reverse `sampling/createMessage` requests (default false).
    #[serde(default)]
    pub allow_sampling: bool,
    /// Explicit tool allowlist (empty = allow all clean pinned tools not in `denied_tools`).
    #[serde(default)]
    pub allowed_tools: Vec<String>,
    /// Explicit tool denylist.
    #[serde(default)]
    pub denied_tools: Vec<String>,
    /// Tools on this server that ALWAYS require Human-in-the-Loop approval.
    #[serde(default)]
    pub require_hitl_tools: Vec<String>,
    /// Allowed URL hostnames for egress arguments sent to this server (empty = apply SSRF block only).
    #[serde(default)]
    pub allowed_egress_hosts: Vec<String>,
    /// Deterministic per-tool / per-argument guardrail policies (e.g. `sql_read_only`, branch denylists).
    #[serde(default)]
    pub tool_arg_policies: BTreeMap<String, ToolArgPolicy>,
    #[serde(default)]
    pub api_key: Option<String>,
    #[serde(default)]
    pub api_key_env: Option<String>,
    #[serde(default = "default_mcp_timeout_ms")]
    pub request_timeout_ms: u64,
}

/// Deterministic argument-level policy rule for a specific MCP tool parameter (dot-path key).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ToolArgRule {
    /// Exact allowlist of permitted string values (case-insensitive). Empty = unrestricted.
    #[serde(default)]
    pub allowed_values: Vec<String>,
    /// Exact denylist of forbidden string values (case-insensitive), e.g. `["main", "master"]`.
    #[serde(default)]
    pub denied_values: Vec<String>,
    /// Forbidden substrings (case-insensitive), e.g. `["--force", "-f", "rm -rf"]`.
    #[serde(default)]
    pub denied_substrings: Vec<String>,
    /// Required prefixes (e.g. `["/workspace/", "/docs/"]`). Empty = unrestricted.
    #[serde(default)]
    pub allowed_prefixes: Vec<String>,
    /// Maximum allowed character/byte length of the string value.
    #[serde(default)]
    pub max_length: Option<usize>,
    /// Pure-Rust SQL read-only lexer check (allows SELECT/WITH/EXPLAIN/SHOW; blocks DML/DDL/multi-statement).
    #[serde(default)]
    pub sql_read_only: bool,
    /// Escalate violations of this argument rule to HITL instead of immediate Deny.
    #[serde(default)]
    pub require_hitl_on_violation: bool,
}

/// Per-tool container of deterministic argument policies inside `[mcp.servers.<id>.tool_arg_policies.<tool>]`.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ToolArgPolicy {
    /// Map of JSON argument path (e.g. `"query"` or `"options.branch"`) to deterministic rule.
    #[serde(default)]
    pub args: BTreeMap<String, ToolArgRule>,
    /// Default escalation mode when any rule in this tool policy is violated.
    #[serde(default)]
    pub require_hitl_on_violation: bool,
}

fn default_untrusted_integrity() -> IntegrityLevel {
    IntegrityLevel::UntrustedExternal
}

fn default_mcp_timeout_ms() -> u64 {
    60_000
}

impl Default for McpServerConfig {
    fn default() -> Self {
        Self {
            upstream_url: None,
            trust_level: IntegrityLevel::UntrustedExternal,
            confidentiality: None,
            capabilities: Vec::new(),
            allow_sampling: false,
            allowed_tools: Vec::new(),
            denied_tools: Vec::new(),
            require_hitl_tools: Vec::new(),
            allowed_egress_hosts: Vec::new(),
            tool_arg_policies: BTreeMap::new(),
            api_key: None,
            api_key_env: None,
            request_timeout_ms: default_mcp_timeout_ms(),
        }
    }
}

impl McpServerConfig {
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyConfig {
    #[serde(default)]
    pub profile: PolicyProfile,
    /// Deterministic Lethal Trifecta breaker: Confidential + Untrusted + High-Risk Sink.
    #[serde(default = "default_true")]
    pub enforce_lethal_trifecta: bool,
    #[serde(default)]
    pub trifecta_action: TrifectaAction,
    /// Timeout in seconds for Human-in-the-Loop (HITL) approval requests (fail-closed on expiry).
    #[serde(default = "default_hitl_timeout_secs")]
    pub hitl_timeout_secs: u64,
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
    /// Per-department / per-team security policies, model allowlists, and daily FinOps token budgets.
    #[serde(default)]
    pub teams: BTreeMap<String, TeamPolicyConfig>,
    /// Output Guardrails (anti Markdown image exfiltration + novel secret leak scrubbing).
    #[serde(default)]
    pub output_guard: OutputGuardConfig,
    /// Multi-turn conversational defense (Crescendo leaky-bucket risk accumulator & Split-Payload window).
    #[serde(default)]
    pub multi_turn: MultiTurnConfig,
}

/// Multi-turn conversational security configuration (Crescendo & Split-Payload detection).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MultiTurnConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Maximum recent turns kept in the bounded sliding window per session (default 6).
    #[serde(default = "default_multi_turn_window")]
    pub window_turns: usize,
    /// Maximum characters stored per turn fragment (default 512).
    #[serde(default = "default_multi_turn_max_chars")]
    pub max_chars_per_turn: usize,
    /// Benign score floor below which turns contribute 0.0 cumulative risk (default 0.25).
    #[serde(default = "default_multi_turn_floor")]
    pub risk_floor: f32,
    /// Exponential decay factor applied per turn (default 0.70).
    #[serde(default = "default_multi_turn_decay")]
    pub risk_decay: f32,
    /// Cumulative leaky-bucket risk threshold that triggers Crescendo mitigation (default 1.20).
    #[serde(default = "default_multi_turn_threshold")]
    pub cumulative_risk_threshold: f32,
    /// Minimum single-turn Tier-1 score that triggers selective joined-window Tier-1 scan (default 0.20).
    #[serde(default = "default_multi_turn_split_trigger")]
    pub split_payload_tier1_trigger: f32,
    /// Enforcement action when multi-turn Crescendo or Split-Payload triggers (`deny` | `require_hitl` | `audit_only`).
    #[serde(default)]
    pub action: TrifectaAction,
}

fn default_multi_turn_window() -> usize {
    6
}
fn default_multi_turn_max_chars() -> usize {
    512
}
fn default_multi_turn_floor() -> f32 {
    0.25
}
fn default_multi_turn_decay() -> f32 {
    0.70
}
fn default_multi_turn_threshold() -> f32 {
    1.20
}
fn default_multi_turn_split_trigger() -> f32 {
    0.20
}

impl Default for MultiTurnConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            window_turns: default_multi_turn_window(),
            max_chars_per_turn: default_multi_turn_max_chars(),
            risk_floor: default_multi_turn_floor(),
            risk_decay: default_multi_turn_decay(),
            cumulative_risk_threshold: default_multi_turn_threshold(),
            split_payload_tier1_trigger: default_multi_turn_split_trigger(),
            action: TrifectaAction::Deny,
        }
    }
}

/// Action taken by Output Guardrails when a leak or Markdown exfiltration vector is detected in LLM output.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum OutputGuardAction {
    /// Neutralize the dangerous image/secret in-place while preserving the useful answer (default).
    #[default]
    Redact,
    /// Hard-block the response (HTTP 403 / SSE error event).
    Block,
    /// Log & alert only without modifying output.
    AuditOnly,
}

/// Output Guardrails configuration protecting against LLM-emitted Markdown exfiltration & novel secrets.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutputGuardConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Protect against `![alt](https://evil.com/px?data=...)` Markdown image exfiltration.
    #[serde(default = "default_true")]
    pub block_markdown_exfil: bool,
    /// Action when Markdown image exfiltration is detected (`redact` | `block` | `audit_only`).
    #[serde(default)]
    pub markdown_exfil_action: OutputGuardAction,
    /// Hostnames allowed inside Markdown images without triggering exfiltration guard.
    #[serde(default)]
    pub allowed_image_hosts: Vec<String>,
    /// Scrub/block novel credentials (`AKIA`, `ghp_`, PEM, `sk-`, JWT, URI creds) emitted by the LLM
    /// that were NOT sent by the user in the current session.
    #[serde(default = "default_true")]
    pub guard_novel_secrets: bool,
    #[serde(default)]
    pub novel_secret_action: OutputGuardAction,
}

impl Default for OutputGuardConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            block_markdown_exfil: true,
            markdown_exfil_action: OutputGuardAction::Redact,
            allowed_image_hosts: Vec::new(),
            guard_novel_secrets: true,
            novel_secret_action: OutputGuardAction::Redact,
        }
    }
}

/// Document & Attachment DLP configuration (CSV, JSON, DOCX, XLSX, PPTX, PDF — pure Rust, 0 VRAM).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DlpConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Maximum raw attachment size accepted for inspection (default 10 MiB).
    #[serde(default = "default_dlp_max_doc_bytes")]
    pub max_document_bytes: usize,
    /// Maximum total uncompressed bytes across ZIP entries in DOCX/XLSX/PPTX (anti-Zip-Bomb, default 20 MiB).
    #[serde(default = "default_dlp_max_uncompressed_bytes")]
    pub max_uncompressed_bytes: usize,
    /// Maximum allowed compression ratio before flagging a Zip-Bomb (default 100.0).
    #[serde(default = "default_dlp_max_compression_ratio")]
    pub max_compression_ratio: f64,
    /// Maximum entries inside an OOXML ZIP archive (default 200).
    #[serde(default = "default_dlp_max_zip_entries")]
    pub max_zip_entries: usize,
    /// Maximum PDF pages to inspect (default 200).
    #[serde(default = "default_dlp_max_pdf_pages")]
    pub max_pdf_pages: usize,
    /// Maximum PII/entity hits allowed in a single uploaded document before triggering bulk exfiltration block (0 = unlimited).
    #[serde(default = "default_dlp_max_entities")]
    pub max_entities_per_document: usize,
    /// Strictly block any uploaded document containing embedded secrets (PEM, AKIA, ghp_, sk-, JWT, URI creds).
    #[serde(default = "default_true")]
    pub block_embedded_secrets: bool,
    /// Scan extracted document text with Tier-1 / anti-evasion for hidden XPIA and arm Untrusted IFC taint.
    #[serde(default = "default_true")]
    pub scan_documents_for_xpia: bool,
    /// Whether to allow attachments whose text layer cannot be extracted (e.g., scanned image-only PDF or encrypted PDF).
    /// Defaults to `None` -> `false` (fail-closed) in `profile = "production"`, `true` in `profile = "dev"`.
    #[serde(default)]
    pub allow_unreadable_attachments: Option<bool>,
    /// Multimodal Vision / Image DLP policy (OpenAI `image_url`, Anthropic `image`, Gemini `inlineData`).
    #[serde(default)]
    pub vision: VisionDlpConfig,
}

/// Policy action for raster/vector images uploaded to multimodal Vision LLMs.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum VisionDlpAction {
    /// Inspect magic bytes, anti-pixel-bomb bounds, SVG scripts, and EXIF/tEXt/XMP metadata, then allow.
    #[default]
    Allow,
    /// Block all image uploads outright (e.g. for clinical/financial teams).
    Block,
    /// Require an attached local CPU OCR engine (`ImageOcrEngine`); fail-closed in production if absent.
    OcrInspect,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum OcrBackendKind {
    /// No Layer-B OCR attached (Layer-A pure-Rust structural/metadata inspection only).
    #[default]
    None,
    /// Call a local/sidecar HTTP OCR service (`POST ocr_endpoint` with image bytes).
    Http,
    /// Invoke a local OCR binary directly via stdin/stdout without a shell (e.g. `tesseract`).
    Command,
}

/// Multimodal Vision DLP configuration (pure-Rust Layer A + pluggable CPU OCR Layer B).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VisionDlpConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub action: VisionDlpAction,
    /// Maximum raw image size in bytes (default 10 MiB).
    #[serde(default = "default_dlp_max_doc_bytes")]
    pub max_image_bytes: usize,
    /// Maximum image pixel count (`width * height`, anti-pixel-bomb, default 25 MP).
    #[serde(default = "default_vision_max_pixels")]
    pub max_image_pixels: u64,
    /// Maximum number of images inspected per request (default 8).
    #[serde(default = "default_vision_max_images")]
    pub max_images_per_request: usize,
    /// Scan PNG `tEXt`/`iTXt`, JPEG `COM`/`APP1` (EXIF/XMP), and SVG text with Tier-0/Tier-1 DLP & XPIA.
    #[serde(default = "default_true")]
    pub scan_metadata_for_pii_and_xpia: bool,
    /// Block SVG images containing `<script`, event handlers, or XML `<!ENTITY` (anti XSS/XXE).
    #[serde(default = "default_true")]
    pub block_svg_scripts: bool,
    /// Block remote `https://` image URLs that the gateway cannot inspect in transit.
    /// Defaults to `None` -> `true` in `production`, `false` in `dev`.
    #[serde(default)]
    pub block_external_image_urls: Option<bool>,
    /// Arm `UntrustedExternal` IFC taint whenever an image enters a Vision conversation.
    #[serde(default = "default_true")]
    pub arm_untrusted_taint_on_image: bool,
    /// Layer-B opt-in CPU OCR backend (`none` | `http` | `command`).
    #[serde(default)]
    pub ocr_backend: OcrBackendKind,
    /// Local/sidecar HTTP OCR endpoint (required when `ocr_backend = "http"`).
    #[serde(default)]
    pub ocr_endpoint: Option<String>,
    /// Optional environment variable holding Bearer token for `ocr_endpoint`.
    #[serde(default)]
    pub ocr_api_key_env: Option<String>,
    /// Local OCR binary invoked directly without `/bin/sh` (default `"tesseract"`).
    #[serde(default = "default_ocr_command_bin")]
    pub ocr_command_bin: String,
    /// Arguments passed to `ocr_command_bin` (default `["stdin", "stdout", "-l", "spa+eng", "--psm", "6"]`).
    #[serde(default = "default_ocr_command_args")]
    pub ocr_command_args: Vec<String>,
    /// Hard wall-clock timeout per OCR call in milliseconds (default 5000, range 250..=30000).
    #[serde(default = "default_ocr_timeout_ms")]
    pub ocr_timeout_ms: u64,
    /// Maximum extracted OCR characters kept for Tier-0/Tier-1 inspection (default 32768).
    #[serde(default = "default_ocr_max_output_chars")]
    pub ocr_max_output_chars: usize,
    /// Maximum concurrent OCR calls (CPU DoS guard, default 2).
    #[serde(default = "default_ocr_max_concurrent")]
    pub ocr_max_concurrent: usize,
}

fn default_vision_max_pixels() -> u64 {
    25_000_000
}
fn default_vision_max_images() -> usize {
    8
}
fn default_ocr_command_bin() -> String {
    "tesseract".to_string()
}
fn default_ocr_command_args() -> Vec<String> {
    vec![
        "stdin".to_string(),
        "stdout".to_string(),
        "-l".to_string(),
        "spa+eng".to_string(),
        "--psm".to_string(),
        "6".to_string(),
    ]
}
fn default_ocr_timeout_ms() -> u64 {
    5000
}
fn default_ocr_max_output_chars() -> usize {
    32_768
}
fn default_ocr_max_concurrent() -> usize {
    2
}

impl Default for VisionDlpConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            action: VisionDlpAction::Allow,
            max_image_bytes: default_dlp_max_doc_bytes(),
            max_image_pixels: default_vision_max_pixels(),
            max_images_per_request: default_vision_max_images(),
            scan_metadata_for_pii_and_xpia: true,
            block_svg_scripts: true,
            block_external_image_urls: None,
            arm_untrusted_taint_on_image: true,
            ocr_backend: OcrBackendKind::None,
            ocr_endpoint: None,
            ocr_api_key_env: None,
            ocr_command_bin: default_ocr_command_bin(),
            ocr_command_args: default_ocr_command_args(),
            ocr_timeout_ms: default_ocr_timeout_ms(),
            ocr_max_output_chars: default_ocr_max_output_chars(),
            ocr_max_concurrent: default_ocr_max_concurrent(),
        }
    }
}

impl VisionDlpConfig {
    pub fn effective_block_external_urls(&self, profile: ServerProfile) -> bool {
        self.block_external_image_urls
            .unwrap_or(profile == ServerProfile::Production)
    }
}

fn default_dlp_max_doc_bytes() -> usize {
    10 * 1024 * 1024
}
fn default_dlp_max_uncompressed_bytes() -> usize {
    20 * 1024 * 1024
}
fn default_dlp_max_compression_ratio() -> f64 {
    100.0
}
fn default_dlp_max_zip_entries() -> usize {
    200
}
fn default_dlp_max_pdf_pages() -> usize {
    200
}
fn default_dlp_max_entities() -> usize {
    10
}

impl Default for DlpConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_document_bytes: default_dlp_max_doc_bytes(),
            max_uncompressed_bytes: default_dlp_max_uncompressed_bytes(),
            max_compression_ratio: default_dlp_max_compression_ratio(),
            max_zip_entries: default_dlp_max_zip_entries(),
            max_pdf_pages: default_dlp_max_pdf_pages(),
            max_entities_per_document: default_dlp_max_entities(),
            block_embedded_secrets: true,
            scan_documents_for_xpia: true,
            allow_unreadable_attachments: None,
            vision: VisionDlpConfig::default(),
        }
    }
}

impl DlpConfig {
    /// Effective fail-closed setting for unreadable attachments (false in Production unless explicitly overridden).
    pub fn effective_allow_unreadable(&self, profile: ServerProfile) -> bool {
        self.allow_unreadable_attachments
            .unwrap_or(profile != ServerProfile::Production)
    }
}

/// Optional per-team DLP policy overrides (e.g. for authorized security-audit / pentest teams).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TeamDlpOverride {
    #[serde(default)]
    pub max_entities_per_document: Option<usize>,
    #[serde(default)]
    pub block_embedded_secrets: Option<bool>,
    #[serde(default)]
    pub allow_unreadable_attachments: Option<bool>,
    #[serde(default)]
    pub vision_action: Option<VisionDlpAction>,
    #[serde(default)]
    pub block_external_image_urls: Option<bool>,
}

/// Per-team policy overrides & FinOps daily token budget.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TeamPolicyConfig {
    /// Forces gateway mode (`anonymize` / `hybrid`); user cannot downgrade via `X-GW-Mode`.
    #[serde(default)]
    pub force_mode: Option<GatewayMode>,
    /// Additional entity kinds that force diversion to `local_upstream` in `hybrid` mode.
    #[serde(default)]
    pub local_only_entities: Vec<EntityKind>,
    /// Optional model allowlist for this team (empty = all configured models allowed).
    #[serde(default)]
    pub allowed_models: Vec<String>,
    /// Optional tool denylist strictly forbidden for this team.
    #[serde(default)]
    pub denied_tools: Vec<String>,
    /// Override Lethal Trifecta action for this team (e.g. `deny` for clinical or contractors).
    #[serde(default)]
    pub trifecta_action: Option<TrifectaAction>,
    /// Daily UTC token budget (`prompt + completion`). `None` or `Some(0)` = unlimited (still tracked for FinOps).
    #[serde(default)]
    pub daily_token_budget: Option<u64>,
    /// Optional per-team document DLP overrides.
    #[serde(default)]
    pub dlp: Option<TeamDlpOverride>,
    /// Cybersecurity audit / pentest firm profile: direct human prompts (`role = "user"`) that trigger
    /// Tier-1 injection heuristics (e.g. pasting CVEs/payloads for a client report) are audited instead
    /// of blocked, while PII/secret anonymization, tool-output XPIA, MCP pinning, and IFC Lethal Trifecta
    /// remain 100% strictly enforced.
    #[serde(default)]
    pub security_audit_mode: bool,
}

impl TeamPolicyConfig {
    /// Effective finite budget (`None` means unlimited).
    pub fn finite_budget(&self) -> Option<u64> {
        self.daily_token_budget.filter(|&b| b > 0)
    }

    pub fn is_model_allowed(&self, model: &str) -> bool {
        self.allowed_models.is_empty() || self.allowed_models.iter().any(|m| m == model)
    }

    pub fn is_tool_denied(&self, tool_name: &str) -> bool {
        self.denied_tools
            .iter()
            .any(|t| t.eq_ignore_ascii_case(tool_name))
    }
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

fn default_hitl_timeout_secs() -> u64 {
    120
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            profile: PolicyProfile::default(),
            enforce_lethal_trifecta: true,
            trifecta_action: TrifectaAction::default(),
            hitl_timeout_secs: default_hitl_timeout_secs(),
            block_invisible_unicode: true,
            injection_block_threshold: default_injection_threshold(),
            tool_poisoning_block_threshold: default_tool_poisoning_threshold(),
            session_ttl_secs: default_vault_ttl_secs(),
            max_sessions: default_max_policy_sessions(),
            tools: BTreeMap::new(),
            teams: BTreeMap::new(),
            output_guard: OutputGuardConfig::default(),
            multi_turn: MultiTurnConfig::default(),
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
