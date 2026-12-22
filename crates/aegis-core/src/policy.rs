use serde::{Deserialize, Serialize};

use crate::detector::EntityKind;

/// Security lattice confidentiality level (monotonically increases per session).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[serde(rename_all = "snake_case")]
pub enum ConfidentialityLevel {
    #[default]
    Public = 0,
    Internal = 1,
    Confidential = 2,
    Secret = 3,
}

impl ConfidentialityLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Internal => "internal",
            Self::Confidential => "confidential",
            Self::Secret => "secret",
        }
    }
}

/// Security lattice integrity / provenance level.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[serde(rename_all = "snake_case")]
pub enum IntegrityLevel {
    UntrustedExternal = 0,
    AgentGenerated = 1,
    #[default]
    UserVerified = 2,
    SystemPolicy = 3,
}

impl IntegrityLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::UntrustedExternal => "untrusted_external",
            Self::AgentGenerated => "agent_generated",
            Self::UserVerified => "user_verified",
            Self::SystemPolicy => "system_policy",
        }
    }
}

/// Side-effect and data-access capabilities of a tool or MCP endpoint.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum ToolCapability {
    ReadPublic,
    ReadPrivate,
    LocalWrite,
    Egress,
    Exec,
    Financial,
    DestructiveWrite,
}

impl ToolCapability {
    /// True if invoking this capability under tainted confidential state completes the Lethal Trifecta.
    pub fn is_high_risk_sink(&self) -> bool {
        matches!(
            self,
            Self::Egress | Self::Exec | Self::Financial | Self::DestructiveWrite
        )
    }
}

/// Declarative per-tool trust and capability specification in TOML config.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ToolPolicyRule {
    #[serde(default)]
    pub trust_level: Option<IntegrityLevel>,
    #[serde(default)]
    pub confidentiality: Option<ConfidentialityLevel>,
    #[serde(default)]
    pub capabilities: Vec<ToolCapability>,
}

/// Operational enforcement profile for policy evaluation.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum PolicyProfile {
    Permissive,
    #[default]
    Balanced,
    StrictEu,
}

/// Action taken when the deterministic Lethal Trifecta condition triggers.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum TrifectaAction {
    #[default]
    Deny,
    RequireHitl,
    AuditOnly,
}

/// Outcome of evaluating a request, tool output, or tool invocation against `aegis-policy`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum PolicyDecision {
    Allow,
    AuditOnly { rule: String, reason: String },
    RequireHitl { rule: String, reason: String },
    Deny { rule: String, reason: String },
}

impl PolicyDecision {
    pub fn is_blocking(&self) -> bool {
        matches!(self, Self::Deny { .. } | Self::RequireHitl { .. })
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::AuditOnly { .. } => "audit_only",
            Self::RequireHitl { .. } => "require_hitl",
            Self::Deny { .. } => "deny",
        }
    }

    pub fn rule(&self) -> Option<&str> {
        match self {
            Self::Allow => None,
            Self::AuditOnly { rule, .. }
            | Self::RequireHitl { rule, .. }
            | Self::Deny { rule, .. } => Some(rule.as_str()),
        }
    }

    pub fn reason(&self) -> Option<&str> {
        match self {
            Self::Allow => None,
            Self::AuditOnly { reason, .. }
            | Self::RequireHitl { reason, .. }
            | Self::Deny { reason, .. } => Some(reason.as_str()),
        }
    }
}

/// Maps a detected entity kind to its minimum confidentiality level in the IFC lattice.
pub fn confidentiality_for_entity(kind: EntityKind) -> ConfidentialityLevel {
    match kind {
        EntityKind::SecretKey => ConfidentialityLevel::Secret,
        EntityKind::DniEs
        | EntityKind::NieEs
        | EntityKind::CifEs
        | EntityKind::NussEs
        | EntityKind::Iban
        | EntityKind::CreditCard
        | EntityKind::HealthData => ConfidentialityLevel::Confidential,
        EntityKind::Email
        | EntityKind::Phone
        | EntityKind::PrivateIp
        | EntityKind::Person
        | EntityKind::Organization
        | EntityKind::Location
        | EntityKind::Custom => ConfidentialityLevel::Internal,
    }
}
