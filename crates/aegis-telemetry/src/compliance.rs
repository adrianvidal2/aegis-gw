use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::audit::{MultiFileAuditReport, discover_audit_chain_files, verify_audit_chain_files};
use crate::metrics::AuditRecord;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GovernanceEventSummary {
    pub seq: u64,
    pub timestamp: DateTime<Utc>,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub outcome: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Executive GDPR / NIS2 / DORA / EU AI Act Art. 12 & 14 Compliance Evidence Report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComplianceReport {
    pub generated_at: DateTime<Utc>,
    pub aegis_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engagement_filter: Option<String>,
    pub audit_integrity: MultiFileAuditReport,
    pub period_start: Option<DateTime<Utc>>,
    pub period_end: Option<DateTime<Utc>>,
    pub total_records: usize,
    pub total_data_plane_requests: usize,
    pub total_redacted_entities: u64,
    pub requests_with_pii_redacted: usize,
    pub total_attacks_blocked: usize,
    pub blocks_by_rule: BTreeMap<String, usize>,
    pub requests_by_upstream: BTreeMap<String, usize>,
    pub requests_by_auth_source: BTreeMap<String, usize>,
    pub hitl_decisions_total: usize,
    pub hitl_approved: usize,
    pub hitl_denied: usize,
    pub rbac_denials_total: usize,
    pub governance_log: Vec<GovernanceEventSummary>,
}

/// Generates a verifiable DPO / CISO compliance evidence report from a single audit ledger
/// or an entire rotated BLAKE3 audit directory.
pub fn generate_compliance_report(path: &Path) -> Result<ComplianceReport> {
    generate_compliance_report_filtered(path, None)
}

/// Generates a verifiable compliance evidence report optionally filtered to a single client
/// `engagement_id` (while still cryptographically verifying the complete BLAKE3 hash-chain).
pub fn generate_compliance_report_filtered(
    path: &Path,
    engagement_filter: Option<&str>,
) -> Result<ComplianceReport> {
    let eng_filter = engagement_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let files: Vec<PathBuf> = if path.is_dir() {
        discover_audit_chain_files(path, None)?
    } else if path.exists() {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let stem = path.file_stem().and_then(|s| s.to_str());
        let discovered = discover_audit_chain_files(parent, stem)?;
        if discovered.is_empty() {
            vec![path.to_path_buf()]
        } else {
            discovered
        }
    } else {
        Vec::new()
    };

    let integrity = if files.is_empty() {
        MultiFileAuditReport {
            valid: true,
            files_verified: 0,
            file_paths: Vec::new(),
            total_lines: 0,
            verified_chained_records: 0,
            legacy_unhashed_records: 0,
            last_seq: 0,
            last_hash: None,
            failure_file: None,
            failure_line: None,
            failure_reason: None,
        }
    } else {
        verify_audit_chain_files(&files)?
    };

    let mut period_start: Option<DateTime<Utc>> = None;
    let mut period_end: Option<DateTime<Utc>> = None;
    let mut total_records = 0usize;
    let mut total_data_plane_requests = 0usize;
    let mut total_redacted_entities = 0u64;
    let mut requests_with_pii_redacted = 0usize;
    let mut total_attacks_blocked = 0usize;
    let mut blocks_by_rule: BTreeMap<String, usize> = BTreeMap::new();
    let mut requests_by_upstream: BTreeMap<String, usize> = BTreeMap::new();
    let mut requests_by_auth_source: BTreeMap<String, usize> = BTreeMap::new();
    let mut hitl_decisions_total = 0usize;
    let mut hitl_approved = 0usize;
    let mut hitl_denied = 0usize;
    let mut rbac_denials_total = 0usize;
    let mut governance_log = Vec::new();

    for file_path in &files {
        let file = File::open(file_path)
            .with_context(|| format!("failed to open audit file {}", file_path.display()))?;
        let reader = BufReader::new(file);
        for line in reader.lines().map_while(Result::ok) {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(rec) = serde_json::from_str::<AuditRecord>(trimmed) else {
                continue;
            };
            if let Some(ref wanted_eng) = eng_filter
                && rec.engagement_id.as_deref() != Some(wanted_eng.as_str())
            {
                continue;
            }
            total_records += 1;
            if period_start.is_none_or(|s| rec.timestamp < s) {
                period_start = Some(rec.timestamp);
            }
            if period_end.is_none_or(|e| rec.timestamp > e) {
                period_end = Some(rec.timestamp);
            }

            let rule = rec.policy_rule.as_deref().unwrap_or("");
            if rule == "audit:chain_continuation" {
                continue;
            }

            if rec.upstream == "control-plane" {
                let outcome = rec
                    .policy_decision
                    .clone()
                    .unwrap_or_else(|| "unknown".to_string());
                if rule == "admin:hitl_decide" {
                    hitl_decisions_total += 1;
                    if outcome == "approved" {
                        hitl_approved += 1;
                    } else {
                        hitl_denied += 1;
                    }
                } else if rule == "admin:rbac_denied"
                    || rule == "admin:auth_failed"
                    || rule == "admin:auth_missing"
                {
                    rbac_denials_total += 1;
                }
                governance_log.push(GovernanceEventSummary {
                    seq: rec.seq,
                    timestamp: rec.timestamp,
                    actor: rec.user,
                    action: rule.to_string(),
                    target: rec.model,
                    outcome,
                    detail: rec.error,
                });
                continue;
            }

            total_data_plane_requests += 1;
            total_redacted_entities += rec.redacted_entities as u64;
            if rec.redacted_entities > 0 {
                requests_with_pii_redacted += 1;
            }
            *requests_by_upstream.entry(rec.upstream).or_insert(0) += 1;
            *requests_by_auth_source.entry(rec.auth_source).or_insert(0) += 1;

            let blocked = rec.status_code == 403
                || matches!(rec.policy_decision.as_deref(), Some("deny" | "blocked"));
            if blocked {
                total_attacks_blocked += 1;
                let key = if rule.is_empty() {
                    "policy:blocked".to_string()
                } else {
                    rule.to_string()
                };
                *blocks_by_rule.entry(key).or_insert(0) += 1;
            }
        }
    }

    Ok(ComplianceReport {
        generated_at: Utc::now(),
        aegis_version: env!("CARGO_PKG_VERSION").to_string(),
        engagement_filter: eng_filter,
        audit_integrity: integrity,
        period_start,
        period_end,
        total_records,
        total_data_plane_requests,
        total_redacted_entities,
        requests_with_pii_redacted,
        total_attacks_blocked,
        blocks_by_rule,
        requests_by_upstream,
        requests_by_auth_source,
        hitl_decisions_total,
        hitl_approved,
        hitl_denied,
        rbac_denials_total,
        governance_log,
    })
}

/// Renders an executive Markdown Compliance Evidence Report for DPO / CISO audits.
pub fn render_compliance_markdown(rep: &ComplianceReport) -> String {
    let mut out = String::new();
    out.push_str("# Aegis-GW — Informe de Evidencia de Cumplimiento (RGPD / NIS2 / EU AI Act)\n\n");
    out.push_str(&format!("- **Generado:** `{}`\n", rep.generated_at.to_rfc3339()));
    out.push_str(&format!("- **Versión Aegis-GW:** `{}`\n", rep.aegis_version));
    if let Some(ref eng) = rep.engagement_filter {
        out.push_str(&format!("- **Proyecto / Engagement auditado:** `{eng}`\n"));
    }
    if let (Some(s), Some(e)) = (rep.period_start, rep.period_end) {
        out.push_str(&format!(
            "- **Periodo auditado:** `{}` → `{}`\n",
            s.to_rfc3339(),
            e.to_rfc3339()
        ));
    }
    out.push_str(&format!(
        "- **Integridad Criptográfica BLAKE3:** `{}` ({} archivos · {} registros encadenados verificados · Head `{}`)\n\n",
        if rep.audit_integrity.valid { "ÍNTEGRA (VERIFICADA)" } else { "FALLO DE INTEGRIDAD" },
        rep.audit_integrity.files_verified,
        rep.audit_integrity.verified_chained_records,
        rep.audit_integrity.last_hash.as_deref().unwrap_or("none")
    ));

    out.push_str("## 1. Protección de Datos (RGPD Art. 5, 9 y 32)\n\n");
    out.push_str("| Indicador | Valor |\n|---|---:|\n");
    out.push_str(&format!("| Peticiones protegidas (Plano de Datos) | {} |\n", rep.total_data_plane_requests));
    out.push_str(&format!("| Peticiones con PII / Secretos anonimizados | {} |\n", rep.requests_with_pii_redacted));
    out.push_str(&format!("| Total entidades PII / Art. 9 / Secretos protegidas | {} |\n", rep.total_redacted_entities));
    out.push_str(&format!("| Ataques bloqueados (XPIA / MCP / Trifecta / Unicode) | {} |\n", rep.total_attacks_blocked));
    out.push_str(&format!("| Decisiones Human-in-the-Loop (EU AI Act Art. 14) | {} (Aprobadas: {} / Denegadas: {}) |\n", rep.hitl_decisions_total, rep.hitl_approved, rep.hitl_denied));
    out.push_str(&format!("| Accesos no autorizados / RBAC denegados en Control Plane | {} |\n\n", rep.rbac_denials_total));

    if !rep.blocks_by_rule.is_empty() {
        out.push_str("## 2. Desglose de Amenazas Bloqueadas por Regla\n\n");
        out.push_str("| Regla de Política | Bloqueos |\n|---|---:|\n");
        for (rule, cnt) in &rep.blocks_by_rule {
            out.push_str(&format!("| `{rule}` | {cnt} |\n"));
        }
        out.push('\n');
    }

    if !rep.governance_log.is_empty() {
        out.push_str("## 3. Registro Inmutable de Gobernanza y Decisiones HITL\n\n");
        out.push_str("| Seq | Timestamp | Actor Verificado | Acción | Objetivo | Resultado |\n|---:|---|---|---|---|---|\n");
        for g in rep.governance_log.iter().take(100) {
            out.push_str(&format!(
                "| #{} | `{}` | `{}` | `{}` | `{}` | `{}` |\n",
                g.seq,
                g.timestamp.to_rfc3339(),
                g.actor,
                g.action,
                g.target,
                g.outcome
            ));
        }
        out.push('\n');
    }

    out
}
