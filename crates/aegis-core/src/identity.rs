use std::net::IpAddr;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Default)]
#[serde(rename_all = "lowercase")]
pub enum Priority {
    Low = 0,
    #[default]
    Normal = 1,
    High = 2,
}

impl Priority {
    pub fn from_header_str(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "high" | "p0" | "urgent" => Some(Self::High),
            "normal" | "p1" | "default" => Some(Self::Normal),
            "low" | "p2" | "batch" => Some(Self::Low),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Normal => "normal",
            Self::Low => "low",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AuthSource {
    ApiKey,
    OidcJwt,
    MtlsCert,
    TrustedHeader,
    LocalProcUid,
    Anonymous,
}

impl AuthSource {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ApiKey => "api_key",
            Self::OidcJwt => "oidc_jwt",
            Self::MtlsCert => "mtls_cert",
            Self::TrustedHeader => "trusted_header",
            Self::LocalProcUid => "local_proc_uid",
            Self::Anonymous => "anonymous",
        }
    }
}

/// Verified mTLS X.509 client certificate identity extracted at the TLS handshake layer.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MtlsPeerIdentity {
    pub subject_cn: String,
    pub fingerprint_blake3: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum AdminRole {
    Admin,
    SocAnalyst,
    #[default]
    Auditor,
}

impl AdminRole {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::SocAnalyst => "soc_analyst",
            Self::Auditor => "auditor",
        }
    }

    pub fn can_read(&self) -> bool {
        true
    }

    pub fn can_use_playground(&self) -> bool {
        matches!(self, Self::Admin | Self::SocAnalyst)
    }

    pub fn can_decide_hitl(&self) -> bool {
        matches!(self, Self::Admin | Self::SocAnalyst)
    }

    pub fn can_mutate_pins(&self) -> bool {
        matches!(self, Self::Admin)
    }

    pub fn can_reload(&self) -> bool {
        matches!(self, Self::Admin)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AdminIdentity {
    pub user: String,
    pub role: AdminRole,
    pub auth_source: String,
}

impl AdminIdentity {
    pub fn display_actor(&self) -> String {
        format!("{} ({})", self.user, self.role.as_str())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LocalPeerInfo {
    pub uid: u32,
    pub username: Option<String>,
    pub pid: Option<u32>,
    pub process_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientIdentity {
    pub source_ip: IpAddr,
    pub source_port: u16,
    pub forwarded_ip: Option<IpAddr>,
    pub user: String,
    pub team: Option<String>,
    pub role: String,
    pub auth_source: AuthSource,
    pub local_peer: Option<LocalPeerInfo>,
    pub user_agent: Option<String>,
}

impl ClientIdentity {
    pub fn display_address(&self) -> String {
        if let Some(fwd) = self.forwarded_ip {
            format!("{fwd} (via {})", self.source_ip)
        } else {
            format!("{}:{}", self.source_ip, self.source_port)
        }
    }

    pub fn display_actor(&self) -> String {
        if let Some(ref peer) = self.local_peer {
            match (&peer.process_name, peer.pid) {
                (Some(proc_name), Some(pid)) => format!("{} [{}:{}]", self.user, proc_name, pid),
                (Some(proc_name), None) => format!("{} [{}]", self.user, proc_name),
                _ => format!("{} (uid:{})", self.user, peer.uid),
            }
        } else if let Some(ref team) = self.team {
            format!("{} ({})", self.user, team)
        } else {
            self.user.clone()
        }
    }
}
