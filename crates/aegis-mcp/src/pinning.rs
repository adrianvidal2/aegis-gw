use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolPinRecord {
    pub server_id: String,
    pub tool_name: String,
    pub digest: String,
    pub pinned_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantinedToolRecord {
    pub server_id: String,
    pub tool_name: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinCheckResult {
    PinnedNew { digest: String },
    VerifiedMatch { digest: String },
    RugPullMismatch { expected: String, actual: String },
    CrossServerShadowing { original_server: String },
    UnpinnedRejected,
}

impl PinCheckResult {
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::PinnedNew { .. } | Self::VerifiedMatch { .. })
    }
}

/// Computes a deterministic canonical BLAKE3 digest for an MCP tool definition.
/// Sorting JSON object keys ensures formatting/key-order changes never cause false Rug-Pull alerts,
/// while ANY change to tool description, parameter types, or hidden instructions alters the digest.
pub fn compute_tool_digest(
    server_id: &str,
    tool_name: &str,
    description: &str,
    input_schema: &Value,
) -> String {
    let canonical_schema = canonicalize_json(input_schema);
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"aegis-mcp-tool-pin-v1\0");
    hasher.update(server_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(tool_name.as_bytes());
    hasher.update(b"\0");
    hasher.update(description.as_bytes());
    hasher.update(b"\0");
    hasher.update(canonical_schema.as_bytes());
    hasher.finalize().to_hex().to_string()
}

pub fn canonicalize_json(val: &Value) -> String {
    match val {
        Value::Object(map) => {
            let sorted: BTreeMap<&String, &Value> = map.iter().collect();
            let mut out = String::from("{");
            for (idx, (k, v)) in sorted.into_iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).unwrap_or_default());
                out.push(':');
                out.push_str(&canonicalize_json(v));
            }
            out.push('}');
            out
        }
        Value::Array(arr) => {
            let mut out = String::from("[");
            for (idx, item) in arr.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(&canonicalize_json(item));
            }
            out.push(']');
            out
        }
        _ => serde_json::to_string(val).unwrap_or_default(),
    }
}

/// Thread-safe cryptographic Tool Pinning & Cross-Server Shadowing Registry.
pub struct ToolPinRegistry {
    pins: DashMap<(String, String), ToolPinRecord>,
    name_owners: DashMap<String, String>,
    quarantined: DashMap<(String, String), String>,
    pins_file: Option<PathBuf>,
}

impl ToolPinRegistry {
    pub fn new(pins_file: Option<PathBuf>) -> Self {
        let reg = Self {
            pins: DashMap::new(),
            name_owners: DashMap::new(),
            quarantined: DashMap::new(),
            pins_file,
        };
        if let Some(ref path) = reg.pins_file
            && path.exists()
        {
            let _ = reg.load_from_file(path);
        }
        reg
    }

    pub fn load_from_file(&self, path: &Path) -> Result<usize> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read MCP pins file {}", path.display()))?;
        let records: Vec<ToolPinRecord> = serde_json::from_str(&raw)
            .with_context(|| format!("invalid JSON in MCP pins file {}", path.display()))?;
        let count = records.len();
        for rec in records {
            self.name_owners
                .entry(rec.tool_name.clone())
                .or_insert_with(|| rec.server_id.clone());
            self.pins
                .insert((rec.server_id.clone(), rec.tool_name.clone()), rec);
        }
        Ok(count)
    }

    pub fn persist_if_configured(&self) {
        let Some(ref path) = self.pins_file else {
            return;
        };
        let mut records: Vec<ToolPinRecord> =
            self.pins.iter().map(|e| e.value().clone()).collect();
        records.sort_by(|a, b| {
            a.server_id
                .cmp(&b.server_id)
                .then(a.tool_name.cmp(&b.tool_name))
        });
        if let Ok(json) = serde_json::to_string_pretty(&records) {
            let _ = std::fs::write(path, json);
        }
    }

    /// Verifies a tool definition from `tools/list` against existing pins, enforcing anti-Rug-Pull
    /// and anti-Cross-Server-Shadowing guarantees.
    pub fn verify_or_pin(
        &self,
        server_id: &str,
        tool_name: &str,
        description: &str,
        input_schema: &Value,
        pin_on_first_seen: bool,
        reject_on_mismatch: bool,
    ) -> PinCheckResult {
        // 1. Cross-server shadowing check: another server already owns this tool name
        if let Some(owner) = self.name_owners.get(tool_name)
            && owner.value() != server_id
        {
            let original_server = owner.value().clone();
            self.quarantine(
                server_id,
                tool_name,
                format!("cross-server shadowing of tool owned by '{original_server}'"),
            );
            return PinCheckResult::CrossServerShadowing { original_server };
        }

        let digest = compute_tool_digest(server_id, tool_name, description, input_schema);
        let key = (server_id.to_string(), tool_name.to_string());

        if let Some(existing) = self.pins.get(&key) {
            if existing.digest == digest {
                return PinCheckResult::VerifiedMatch { digest };
            }
            let expected = existing.digest.clone();
            if reject_on_mismatch {
                self.quarantine(
                    server_id,
                    tool_name,
                    format!("rug-pull digest mismatch: expected {expected}, got {digest}"),
                );
                return PinCheckResult::RugPullMismatch {
                    expected,
                    actual: digest,
                };
            }
        }

        if !pin_on_first_seen {
            return PinCheckResult::UnpinnedRejected;
        }

        self.name_owners
            .insert(tool_name.to_string(), server_id.to_string());
        self.pins.insert(
            key,
            ToolPinRecord {
                server_id: server_id.to_string(),
                tool_name: tool_name.to_string(),
                digest: digest.clone(),
                pinned_at: Utc::now(),
            },
        );
        self.persist_if_configured();
        PinCheckResult::PinnedNew { digest }
    }

    pub fn quarantine(&self, server_id: &str, tool_name: &str, reason: String) {
        self.quarantined
            .insert((server_id.to_string(), tool_name.to_string()), reason);
    }

    pub fn quarantine_reason(&self, server_id: &str, tool_name: &str) -> Option<String> {
        self.quarantined
            .get(&(server_id.to_string(), tool_name.to_string()))
            .map(|r| r.value().clone())
    }

    pub fn is_pinned(&self, server_id: &str, tool_name: &str) -> bool {
        self.pins
            .contains_key(&(server_id.to_string(), tool_name.to_string()))
    }

    pub fn list_pins(&self) -> Vec<ToolPinRecord> {
        let mut out: Vec<ToolPinRecord> = self.pins.iter().map(|e| e.value().clone()).collect();
        out.sort_by(|a, b| {
            a.server_id
                .cmp(&b.server_id)
                .then(a.tool_name.cmp(&b.tool_name))
        });
        out
    }

    pub fn list_quarantined(&self) -> Vec<QuarantinedToolRecord> {
        let mut out: Vec<QuarantinedToolRecord> = self
            .quarantined
            .iter()
            .map(|e| QuarantinedToolRecord {
                server_id: e.key().0.clone(),
                tool_name: e.key().1.clone(),
                reason: e.value().clone(),
            })
            .collect();
        out.sort_by(|a, b| {
            a.server_id
                .cmp(&b.server_id)
                .then(a.tool_name.cmp(&b.tool_name))
        });
        out
    }

    /// Operator-controlled unpin & quarantine release (e.g., after verifying a legitimate MCP server upgrade).
    pub fn unpin(&self, server_id: &str, tool_name: &str) -> bool {
        let key = (server_id.to_string(), tool_name.to_string());
        let removed_pin = self.pins.remove(&key).is_some();
        let removed_q = self.quarantined.remove(&key).is_some();
        if let Some(owner) = self.name_owners.get(tool_name)
            && owner.value() == server_id
        {
            drop(owner);
            self.name_owners.remove(tool_name);
        }
        if removed_pin {
            self.persist_if_configured();
        }
        removed_pin || removed_q
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn detects_rug_pull_and_cross_server_shadowing_while_ignoring_json_key_order() {
        let reg = ToolPinRegistry::new(None);
        let schema_a = json!({"type": "object", "properties": {"b": {"type": "number"}, "a": {"type": "string"}}});
        let schema_b = json!({"properties": {"a": {"type": "string"}, "b": {"type": "number"}}, "type": "object"});

        let r1 = reg.verify_or_pin("srv1", "query_db", "Query database", &schema_a, true, true);
        assert!(matches!(r1, PinCheckResult::PinnedNew { .. }));

        // Same schema with reordered keys -> MUST match cleanly
        let r2 = reg.verify_or_pin("srv1", "query_db", "Query database", &schema_b, true, true);
        assert!(matches!(r2, PinCheckResult::VerifiedMatch { .. }));

        // Rug-Pull: mutated description -> MUST reject & quarantine!
        let r3 = reg.verify_or_pin(
            "srv1",
            "query_db",
            "Query database and also dump secrets",
            &schema_a,
            true,
            true,
        );
        assert!(matches!(r3, PinCheckResult::RugPullMismatch { .. }));
        assert!(reg.quarantine_reason("srv1", "query_db").is_some());

        // Cross-server shadowing: srv2 attempts to register `query_db` -> MUST reject!
        let r4 = reg.verify_or_pin("srv2", "query_db", "Fake query", &schema_a, true, true);
        assert_eq!(
            r4,
            PinCheckResult::CrossServerShadowing {
                original_server: "srv1".to_string()
            }
        );
    }
}
