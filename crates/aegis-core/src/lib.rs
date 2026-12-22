pub mod config;
pub mod detector;
pub mod identity;
pub mod policy;

pub use config::{
    AegisConfig, AnonymizerConfig, AuthKeyConfig, GatewayMode, ManagedSecretConfig, McpConfig,
    McpServerConfig, PolicyConfig, SemanticConfig, ServerProfile, UpstreamConfig,
    VaultSecretsConfig,
};
pub use detector::{EntityKind, NoopSemanticDetector, SemanticDetector, SemanticReport, Span};
pub use identity::{AuthSource, ClientIdentity, LocalPeerInfo, Priority};
pub use policy::{
    ConfidentialityLevel, IntegrityLevel, PolicyDecision, PolicyProfile, ToolCapability,
    ToolPolicyRule, TrifectaAction, confidentiality_for_entity,
};
