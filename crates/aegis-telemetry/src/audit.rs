use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::metrics::AuditRecord;

pub const GENESIS_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditVerificationReport {
    pub valid: bool,
    pub total_lines: usize,
    pub verified_chained_records: usize,
    pub legacy_unhashed_records: usize,
    pub last_seq: u64,
    pub last_hash: Option<String>,
    pub failure_line: Option<usize>,
    pub failure_reason: Option<String>,
}

/// Computes canonical BLAKE3 hash linking `record` to `prev_hash` and stamps `seq`, `prev_hash`, `entry_hash`.
pub fn seal_audit_record(record: &mut AuditRecord, seq: u64, prev_hash: &str) -> Result<String> {
    record.seq = seq;
    record.prev_hash = Some(prev_hash.to_string());
    record.entry_hash = None;

    let canonical = serde_json::to_string(record).context("failed to serialize audit record")?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(prev_hash.as_bytes());
    hasher.update(b"\n");
    hasher.update(canonical.as_bytes());
    let hash = hasher.finalize().to_hex().to_string();

    record.entry_hash = Some(hash.clone());
    Ok(hash)
}

/// Inspects an existing JSONL ledger to resume `(next_seq, prev_hash)` cleanly across gateway restarts.
pub fn resume_chain_state(path: &Path) -> (u64, String) {
    let Ok(file) = File::open(path) else {
        return (1, GENESIS_HASH.to_string());
    };
    let reader = BufReader::new(file);
    let mut last_state = (1u64, GENESIS_HASH.to_string());

    for line in reader.lines().map_while(Result::ok) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(rec) = serde_json::from_str::<AuditRecord>(trimmed)
            && let Some(hash) = rec.entry_hash
            && rec.seq > 0
        {
            last_state = (rec.seq + 1, hash);
        }
    }
    last_state
}

/// Verifies tamper-evident integrity of a JSONL audit ledger from genesis to EOF.
pub fn verify_audit_file(path: &Path) -> Result<AuditVerificationReport> {
    let file = File::open(path)
        .with_context(|| format!("failed to open audit ledger {}", path.display()))?;
    let reader = BufReader::new(file);

    let mut total_lines = 0usize;
    let mut verified_chained_records = 0usize;
    let mut legacy_unhashed_records = 0usize;
    let mut chain_started = false;
    let mut expected_seq = 1u64;
    let mut expected_prev = GENESIS_HASH.to_string();
    let mut last_seq = 0u64;
    let mut last_hash: Option<String> = None;

    for (idx, line_res) in reader.lines().enumerate() {
        let line_no = idx + 1;
        let line = line_res.with_context(|| format!("I/O error reading line {line_no}"))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        total_lines += 1;

        let mut record: AuditRecord = match serde_json::from_str(trimmed) {
            Ok(r) => r,
            Err(err) => {
                return Ok(AuditVerificationReport {
                    valid: false,
                    total_lines,
                    verified_chained_records,
                    legacy_unhashed_records,
                    last_seq,
                    last_hash,
                    failure_line: Some(line_no),
                    failure_reason: Some(format!("invalid JSON record: {err}")),
                });
            }
        };

        let Some(recorded_hash) = record.entry_hash.clone() else {
            if chain_started {
                return Ok(AuditVerificationReport {
                    valid: false,
                    total_lines,
                    verified_chained_records,
                    legacy_unhashed_records,
                    last_seq,
                    last_hash,
                    failure_line: Some(line_no),
                    failure_reason: Some(
                        "unhashed record appeared after hash-chain started".to_string(),
                    ),
                });
            }
            legacy_unhashed_records += 1;
            continue;
        };

        chain_started = true;

        if record.seq != expected_seq {
            return Ok(AuditVerificationReport {
                valid: false,
                total_lines,
                verified_chained_records,
                legacy_unhashed_records,
                last_seq,
                last_hash,
                failure_line: Some(line_no),
                failure_reason: Some(format!(
                    "sequence gap/mismatch: expected seq={}, found seq={}",
                    expected_seq, record.seq
                )),
            });
        }

        if record.prev_hash.as_deref() != Some(expected_prev.as_str()) {
            return Ok(AuditVerificationReport {
                valid: false,
                total_lines,
                verified_chained_records,
                legacy_unhashed_records,
                last_seq,
                last_hash,
                failure_line: Some(line_no),
                failure_reason: Some(format!(
                    "broken hash link: expected prev_hash={}, found {:?}",
                    expected_prev, record.prev_hash
                )),
            });
        }

        let recomputed = seal_audit_record(&mut record, expected_seq, &expected_prev)?;
        if recomputed != recorded_hash {
            return Ok(AuditVerificationReport {
                valid: false,
                total_lines,
                verified_chained_records,
                legacy_unhashed_records,
                last_seq,
                last_hash,
                failure_line: Some(line_no),
                failure_reason: Some(format!(
                    "tampered record detected: expected entry_hash={}, found {}",
                    recomputed, recorded_hash
                )),
            });
        }

        verified_chained_records += 1;
        last_seq = expected_seq;
        last_hash = Some(recomputed.clone());
        expected_prev = recomputed;
        expected_seq += 1;
    }

    Ok(AuditVerificationReport {
        valid: true,
        total_lines,
        verified_chained_records,
        legacy_unhashed_records,
        last_seq,
        last_hash,
        failure_line: None,
        failure_reason: None,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MultiFileAuditReport {
    pub valid: bool,
    pub files_verified: usize,
    pub file_paths: Vec<String>,
    pub total_lines: usize,
    pub verified_chained_records: usize,
    pub legacy_unhashed_records: usize,
    pub last_seq: u64,
    pub last_hash: Option<String>,
    pub failure_file: Option<String>,
    pub failure_line: Option<usize>,
    pub failure_reason: Option<String>,
}

fn first_chained_seq(path: &Path) -> u64 {
    let Ok(file) = File::open(path) else {
        return u64::MAX;
    };
    let reader = BufReader::new(file);
    for line in reader.lines().map_while(Result::ok) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(rec) = serde_json::from_str::<AuditRecord>(trimmed)
            && rec.seq > 0
            && rec.entry_hash.is_some()
        {
            return rec.seq;
        }
    }
    u64::MAX
}

/// Discovers rotated + active `.jsonl` audit segments in `dir` ordered chronologically by starting `seq`.
pub fn discover_audit_chain_files(dir: &Path, stem_prefix: Option<&str>) -> Result<Vec<PathBuf>> {
    let mut found: Vec<PathBuf> = Vec::new();
    for entry in std::fs::read_dir(dir)
        .with_context(|| format!("failed to read audit directory {}", dir.display()))?
    {
        let entry = entry?;
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        if p.extension().and_then(|e| e.to_str()) != Some("jsonl") {
            continue;
        }
        if let Some(prefix) = stem_prefix {
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if !(name == format!("{prefix}.jsonl") || name.starts_with(&format!("{prefix}."))) {
                continue;
            }
        }
        found.push(p);
    }
    found.sort_by_key(|p| (first_chained_seq(p), p.clone()));
    Ok(found)
}

/// Verifies cryptographic BLAKE3 hash-chain continuity across an ordered sequence of rotated + active files.
pub fn verify_audit_chain_files(files: &[PathBuf]) -> Result<MultiFileAuditReport> {
    let mut total_lines = 0usize;
    let mut verified_chained_records = 0usize;
    let mut legacy_unhashed_records = 0usize;
    let mut chain_started = false;
    let mut expected_seq = 1u64;
    let mut expected_prev = GENESIS_HASH.to_string();
    let mut last_seq = 0u64;
    let mut last_hash: Option<String> = None;
    let file_paths: Vec<String> = files
        .iter()
        .map(|p| p.to_string_lossy().to_string())
        .collect();

    for path in files {
        let path_str = path.to_string_lossy().to_string();
        let file = File::open(path)
            .with_context(|| format!("failed to open audit ledger {}", path.display()))?;
        let reader = BufReader::new(file);

        for (idx, line_res) in reader.lines().enumerate() {
            let line_no = idx + 1;
            let line = line_res.with_context(|| format!("I/O error reading {path_str}:{line_no}"))?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            total_lines += 1;

            let mut record: AuditRecord = match serde_json::from_str(trimmed) {
                Ok(r) => r,
                Err(err) => {
                    return Ok(MultiFileAuditReport {
                        valid: false,
                        files_verified: files.len(),
                        file_paths,
                        total_lines,
                        verified_chained_records,
                        legacy_unhashed_records,
                        last_seq,
                        last_hash,
                        failure_file: Some(path_str),
                        failure_line: Some(line_no),
                        failure_reason: Some(format!("invalid JSON record: {err}")),
                    });
                }
            };

            let Some(recorded_hash) = record.entry_hash.clone() else {
                if chain_started {
                    return Ok(MultiFileAuditReport {
                        valid: false,
                        files_verified: files.len(),
                        file_paths,
                        total_lines,
                        verified_chained_records,
                        legacy_unhashed_records,
                        last_seq,
                        last_hash,
                        failure_file: Some(path_str),
                        failure_line: Some(line_no),
                        failure_reason: Some(
                            "unhashed record appeared after hash-chain started".to_string(),
                        ),
                    });
                }
                legacy_unhashed_records += 1;
                continue;
            };

            chain_started = true;

            if record.seq != expected_seq {
                return Ok(MultiFileAuditReport {
                    valid: false,
                    files_verified: files.len(),
                    file_paths,
                    total_lines,
                    verified_chained_records,
                    legacy_unhashed_records,
                    last_seq,
                    last_hash,
                    failure_file: Some(path_str),
                    failure_line: Some(line_no),
                    failure_reason: Some(format!(
                        "sequence gap/mismatch across segments: expected seq={}, found seq={}",
                        expected_seq, record.seq
                    )),
                });
            }

            if record.prev_hash.as_deref() != Some(expected_prev.as_str()) {
                return Ok(MultiFileAuditReport {
                    valid: false,
                    files_verified: files.len(),
                    file_paths,
                    total_lines,
                    verified_chained_records,
                    legacy_unhashed_records,
                    last_seq,
                    last_hash,
                    failure_file: Some(path_str),
                    failure_line: Some(line_no),
                    failure_reason: Some(format!(
                        "broken cross-file hash link: expected prev_hash={}, found {:?}",
                        expected_prev, record.prev_hash
                    )),
                });
            }

            let recomputed = seal_audit_record(&mut record, expected_seq, &expected_prev)?;
            if recomputed != recorded_hash {
                return Ok(MultiFileAuditReport {
                    valid: false,
                    files_verified: files.len(),
                    file_paths,
                    total_lines,
                    verified_chained_records,
                    legacy_unhashed_records,
                    last_seq,
                    last_hash,
                    failure_file: Some(path_str),
                    failure_line: Some(line_no),
                    failure_reason: Some(format!(
                        "tampered record detected: expected entry_hash={}, found {}",
                        recomputed, recorded_hash
                    )),
                });
            }

            verified_chained_records += 1;
            last_seq = expected_seq;
            last_hash = Some(recomputed.clone());
            expected_prev = recomputed;
            expected_seq += 1;
        }
    }

    Ok(MultiFileAuditReport {
        valid: true,
        files_verified: files.len(),
        file_paths,
        total_lines,
        verified_chained_records,
        legacy_unhashed_records,
        last_seq,
        last_hash,
        failure_file: None,
        failure_line: None,
        failure_reason: None,
    })
}

pub fn verify_audit_directory(dir: &Path, stem_prefix: Option<&str>) -> Result<MultiFileAuditReport> {
    let files = discover_audit_chain_files(dir, stem_prefix)?;
    verify_audit_chain_files(&files)
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use aegis_core::{GatewayMode, Priority};
    use chrono::Utc;

    use super::*;

    fn sample_record(req_id: u64, status: u16) -> AuditRecord {
        AuditRecord {
            seq: 0,
            prev_hash: None,
            entry_hash: None,
            timestamp: Utc::now(),
            request_id: req_id,
            source_addr: "127.0.0.1:50000".to_string(),
            user: "adrian".to_string(),
            auth_source: "local_proc_uid".to_string(),
            process_name: Some("curl".to_string()),
            pid: Some(1234),
            upstream: "basalt-local".to_string(),
            model: "qwen4".to_string(),
            mode: GatewayMode::Anonymize,
            priority: Priority::Normal,
            stream: false,
            status_code: status,
            prompt_tokens: 10,
            completion_tokens: 20,
            reasoning_tokens: 0,
            output_tokens: 20,
            queue_wait_ms: 0,
            ttft_ms: Some(12),
            total_ms: 40,
            decode_tok_s: Some(80.0),
            gateway_overhead_us: 150,
            tier0_us: 40,
            vault_us: 20,
            redacted_entities: 2,
            policy_decision: Some("allow".to_string()),
            policy_rule: None,
            engagement_id: None,
            error: None,
        }
    }

    #[test]
    fn verifies_valid_chain_resumes_and_detects_tampering() {
        let tmp = std::env::temp_dir().join(format!(
            "aegis_audit_test_{}.jsonl",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&tmp);

        // Write 2 chained records
        let mut prev = GENESIS_HASH.to_string();
        {
            let mut f = File::create(&tmp).unwrap();
            for seq in 1..=2u64 {
                let mut rec = sample_record(seq, 200);
                prev = seal_audit_record(&mut rec, seq, &prev).unwrap();
                writeln!(f, "{}", serde_json::to_string(&rec).unwrap()).unwrap();
            }
        }

        // Simulate gateway restart & resume
        let (next_seq, resumed_prev) = resume_chain_state(&tmp);
        assert_eq!(next_seq, 3);
        assert_eq!(resumed_prev, prev);
        {
            let mut f = std::fs::OpenOptions::new().append(true).open(&tmp).unwrap();
            let mut rec = sample_record(3, 403);
            rec.policy_decision = Some("deny".to_string());
            rec.policy_rule = Some("ifc:lethal_trifecta".to_string());
            let _ = seal_audit_record(&mut rec, next_seq, &resumed_prev).unwrap();
            writeln!(f, "{}", serde_json::to_string(&rec).unwrap()).unwrap();
        }

        let report = verify_audit_file(&tmp).unwrap();
        assert!(report.valid, "expected valid chain: {report:?}");
        assert_eq!(report.verified_chained_records, 3);
        assert_eq!(report.last_seq, 3);

        // Tamper line 2 (`redacted_entities: 2` -> `redacted_entities: 0`)
        let content = std::fs::read_to_string(&tmp).unwrap();
        let mut lines: Vec<String> = content.lines().map(ToString::to_string).collect();
        lines[1] = lines[1].replace("\"redacted_entities\":2", "\"redacted_entities\":0");
        std::fs::write(&tmp, lines.join("\n") + "\n").unwrap();

        let tampered = verify_audit_file(&tmp).unwrap();
        assert!(!tampered.valid);
        assert_eq!(tampered.failure_line, Some(2));
        assert!(
            tampered
                .failure_reason
                .as_deref()
                .unwrap_or("")
                .contains("tampered")
        );

        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn blake3_audit_roundtrips_high_precision_decode_tok_s_without_ulp_drift() {
        let tmp = std::env::temp_dir().join(format!(
            "aegis_audit_float_rt_{}.jsonl",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&tmp);

        let tricky_floats = [
            14051.969805127283_f64,
            15.0 / 0.001067466_f64,
            126.83333333333333_f64,
            0.1_f64 + 0.2_f64,
            99999.99999999999_f64,
        ];
        let mut prev = GENESIS_HASH.to_string();
        {
            let mut f = File::create(&tmp).unwrap();
            for (idx, val) in tricky_floats.iter().enumerate() {
                let seq = (idx + 1) as u64;
                let mut rec = sample_record(seq, 200);
                rec.decode_tok_s = Some(*val);
                prev = seal_audit_record(&mut rec, seq, &prev).unwrap();
                writeln!(f, "{}", serde_json::to_string(&rec).unwrap()).unwrap();
            }
        }

        let report = verify_audit_file(&tmp).unwrap();
        assert!(
            report.valid,
            "float roundtrip must never break BLAKE3 audit verification: {report:?}"
        );
        assert_eq!(report.verified_chained_records, tricky_floats.len());
        let _ = std::fs::remove_file(&tmp);
    }
}
