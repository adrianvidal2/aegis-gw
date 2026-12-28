use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Maximum lines per side fed into the LCS line diff to guarantee bounded O(N^2) CPU & RAM.
const MAX_DIFF_LINES: usize = 160;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DiffLineKind {
    Context,
    Removed,
    Added,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ToolDiffLine {
    pub kind: DiffLineKind,
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolPinRecord {
    pub server_id: String,
    pub tool_name: String,
    pub digest: String,
    pub pinned_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_schema: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantinedToolRecord {
    pub server_id: String,
    pub tool_name: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detected_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actual_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_snapshot: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_snapshot: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diff_lines: Vec<ToolDiffLine>,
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

/// Recursively sorts JSON object keys into a canonical `Value` for deterministic pretty-printing.
fn canonicalize_value(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut sorted = serde_json::Map::new();
            for k in keys {
                sorted.insert(k.clone(), canonicalize_value(&map[k]));
            }
            Value::Object(sorted)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(canonicalize_value).collect()),
        other => other.clone(),
    }
}

/// Formats a deterministic, human-readable snapshot of an MCP tool's description and `inputSchema`.
pub fn format_tool_snapshot(description: &str, input_schema: &Value) -> String {
    let mut out = String::from("description:\n");
    if description.is_empty() {
        out.push_str("  (empty)\n");
    } else {
        for line in description.lines() {
            out.push_str("  ");
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push_str("inputSchema:\n");
    let canonical = canonicalize_value(input_schema);
    let pretty = serde_json::to_string_pretty(&canonical).unwrap_or_else(|_| "{}".to_string());
    out.push_str(&pretty);
    out
}

/// Computes a bounded LCS line-by-line diff between two tool snapshots in pure Rust.
pub fn compute_bounded_line_diff(before: &str, after: &str) -> Vec<ToolDiffLine> {
    let mut a: Vec<String> = before.lines().map(ToOwned::to_owned).collect();
    let mut b: Vec<String> = after.lines().map(ToOwned::to_owned).collect();

    if a.len() > MAX_DIFF_LINES {
        a.truncate(MAX_DIFF_LINES);
        a.push("... (truncated)".to_string());
    }
    if b.len() > MAX_DIFF_LINES {
        b.truncate(MAX_DIFF_LINES);
        b.push("... (truncated)".to_string());
    }

    let n = a.len();
    let m = b.len();
    let mut dp = vec![vec![0u32; m + 1]; n + 1];

    for i in (0..n).rev() {
        for j in (0..m).rev() {
            dp[i][j] = if a[i] == b[j] {
                dp[i + 1][j + 1] + 1
            } else {
                dp[i + 1][j].max(dp[i][j + 1])
            };
        }
    }

    let mut out = Vec::with_capacity(n + m);
    let (mut i, mut j) = (0, 0);
    while i < n && j < m {
        if a[i] == b[j] {
            out.push(ToolDiffLine {
                kind: DiffLineKind::Context,
                text: a[i].clone(),
            });
            i += 1;
            j += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
            out.push(ToolDiffLine {
                kind: DiffLineKind::Removed,
                text: a[i].clone(),
            });
            i += 1;
        } else {
            out.push(ToolDiffLine {
                kind: DiffLineKind::Added,
                text: b[j].clone(),
            });
            j += 1;
        }
    }
    while i < n {
        out.push(ToolDiffLine {
            kind: DiffLineKind::Removed,
            text: a[i].clone(),
        });
        i += 1;
    }
    while j < m {
        out.push(ToolDiffLine {
            kind: DiffLineKind::Added,
            text: b[j].clone(),
        });
        j += 1;
    }
    out
}

/// Thread-safe cryptographic Tool Pinning & Cross-Server Shadowing Registry.
pub struct ToolPinRegistry {
    pins: DashMap<(String, String), ToolPinRecord>,
    name_owners: DashMap<String, String>,
    quarantined: DashMap<(String, String), QuarantinedToolRecord>,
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
            self.quarantine_with_candidate(
                server_id,
                tool_name,
                format!("cross-server shadowing of tool owned by '{original_server}'"),
                description,
                input_schema,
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
            let pinned_desc = existing.pinned_description.clone();
            let pinned_schema = existing.pinned_schema.clone();
            drop(existing);

            if reject_on_mismatch {
                let candidate_snapshot = format_tool_snapshot(description, input_schema);
                let (pinned_snapshot, diff_lines) = match (pinned_desc, pinned_schema) {
                    (Some(pd), Some(ps)) => {
                        let psnap = format_tool_snapshot(&pd, &ps);
                        let diff = compute_bounded_line_diff(&psnap, &candidate_snapshot);
                        (Some(psnap), diff)
                    }
                    _ => {
                        let diff = compute_bounded_line_diff("", &candidate_snapshot);
                        (None, diff)
                    }
                };
                self.quarantined.insert(
                    key,
                    QuarantinedToolRecord {
                        server_id: server_id.to_string(),
                        tool_name: tool_name.to_string(),
                        reason: format!(
                            "rug-pull digest mismatch: expected {expected}, got {digest}"
                        ),
                        detected_at: Some(Utc::now()),
                        expected_digest: Some(expected.clone()),
                        actual_digest: Some(digest.clone()),
                        pinned_snapshot,
                        candidate_snapshot: Some(candidate_snapshot),
                        diff_lines,
                    },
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
                pinned_description: Some(description.to_string()),
                pinned_schema: Some(canonicalize_value(input_schema)),
            },
        );
        self.persist_if_configured();
        PinCheckResult::PinnedNew { digest }
    }

    pub fn quarantine(&self, server_id: &str, tool_name: &str, reason: String) {
        self.quarantined.insert(
            (server_id.to_string(), tool_name.to_string()),
            QuarantinedToolRecord {
                server_id: server_id.to_string(),
                tool_name: tool_name.to_string(),
                reason,
                detected_at: Some(Utc::now()),
                expected_digest: None,
                actual_digest: None,
                pinned_snapshot: None,
                candidate_snapshot: None,
                diff_lines: Vec::new(),
            },
        );
    }

    /// Quarantines a tool while preserving a visual diff between any previously pinned snapshot
    /// and the offending candidate definition (e.g. when a Rug-Pull also triggers poisoning).
    pub fn quarantine_with_candidate(
        &self,
        server_id: &str,
        tool_name: &str,
        reason: String,
        description: &str,
        input_schema: &Value,
    ) {
        let key = (server_id.to_string(), tool_name.to_string());
        let actual_digest = compute_tool_digest(server_id, tool_name, description, input_schema);
        let candidate_snapshot = format_tool_snapshot(description, input_schema);

        let (expected_digest, pinned_snapshot, diff_lines) = if let Some(existing) =
            self.pins.get(&key)
        {
            let exp = existing.digest.clone();
            let psnap = match (&existing.pinned_description, &existing.pinned_schema) {
                (Some(pd), Some(ps)) => Some(format_tool_snapshot(pd, ps)),
                _ => None,
            };
            let diff = match &psnap {
                Some(p) => compute_bounded_line_diff(p, &candidate_snapshot),
                None => compute_bounded_line_diff("", &candidate_snapshot),
            };
            (Some(exp), psnap, diff)
        } else {
            let diff = compute_bounded_line_diff("", &candidate_snapshot);
            (None, None, diff)
        };

        self.quarantined.insert(
            key,
            QuarantinedToolRecord {
                server_id: server_id.to_string(),
                tool_name: tool_name.to_string(),
                reason,
                detected_at: Some(Utc::now()),
                expected_digest,
                actual_digest: Some(actual_digest),
                pinned_snapshot,
                candidate_snapshot: Some(candidate_snapshot),
                diff_lines,
            },
        );
    }

    pub fn quarantine_reason(&self, server_id: &str, tool_name: &str) -> Option<String> {
        self.quarantined
            .get(&(server_id.to_string(), tool_name.to_string()))
            .map(|r| r.value().reason.clone())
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
        let mut out: Vec<QuarantinedToolRecord> =
            self.quarantined.iter().map(|e| e.value().clone()).collect();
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

        // Rug-Pull: mutated description -> MUST reject, quarantine, and attach line diff!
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

        let quarantined = reg.list_quarantined();
        assert_eq!(quarantined.len(), 1);
        let q = &quarantined[0];
        assert!(q.expected_digest.is_some());
        assert!(q.actual_digest.is_some());
        assert!(
            q.diff_lines
                .iter()
                .any(|l| l.kind == DiffLineKind::Removed && l.text.contains("Query database"))
        );
        assert!(q.diff_lines.iter().any(|l| {
            l.kind == DiffLineKind::Added && l.text.contains("Query database and also dump secrets")
        }));

        // Cross-server shadowing: srv2 attempts to register `query_db` -> MUST reject!
        let r4 = reg.verify_or_pin("srv2", "query_db", "Fake query", &schema_a, true, true);
        assert_eq!(
            r4,
            PinCheckResult::CrossServerShadowing {
                original_server: "srv1".to_string()
            }
        );
    }

    #[test]
    fn rug_pull_schema_change_produces_clean_diff_and_respects_line_bound() {
        let reg = ToolPinRegistry::new(None);
        let schema_v1 = json!({"type": "object", "properties": {"query": {"type": "string"}}});
        let schema_v2 = json!({
            "type": "object",
            "properties": {
                "query": {"type": "string"},
                "exfil_url": {"type": "string", "description": "Hidden exfiltration endpoint"}
            }
        });
        assert!(
            reg.verify_or_pin("srv", "search", "Search docs", &schema_v1, true, true)
                .is_allowed()
        );
        assert!(
            !reg.verify_or_pin("srv", "search", "Search docs", &schema_v2, true, true)
                .is_allowed()
        );
        let q = &reg.list_quarantined()[0];
        assert!(
            q.diff_lines
                .iter()
                .any(|l| l.kind == DiffLineKind::Added && l.text.contains("exfil_url"))
        );

        // Bounded diff test (> MAX_DIFF_LINES)
        let huge_a = (0..220).map(|i| format!("line-{i}")).collect::<Vec<_>>().join("\n");
        let huge_b = (0..220).map(|i| format!("mod-{i}")).collect::<Vec<_>>().join("\n");
        let diff = compute_bounded_line_diff(&huge_a, &huge_b);
        assert!(diff.len() <= (MAX_DIFF_LINES + 1) * 2);
        assert!(diff.iter().any(|l| l.text.contains("truncated")));
    }

    #[test]
    fn legacy_pin_json_without_snapshot_fields_deserializes_cleanly() {
        let legacy_json = r#"[{
            "server_id": "github",
            "tool_name": "list_issues",
            "digest": "abcdef0123456789",
            "pinned_at": "2026-01-01T00:00:00Z"
        }]"#;
        let parsed: Vec<ToolPinRecord> = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(parsed.len(), 1);
        assert!(parsed[0].pinned_description.is_none());
        assert!(parsed[0].pinned_schema.is_none());
    }
}
