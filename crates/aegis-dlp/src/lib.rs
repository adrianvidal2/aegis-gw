pub mod ocr;
pub mod vision;

use std::io::{Cursor, Read};

use aegis_core::{
    DlpConfig, EntityKind, SemanticDetector, ServerProfile, TeamDlpOverride,
};
use aegis_tier0::Tier0Engine;
use aegis_tier0::evasion::{inspect_evasions, obfuscated_text_has_injection_directive};
use quick_xml::Reader;
use quick_xml::events::Event;
use serde::{Deserialize, Serialize};
use zip::ZipArchive;

pub use ocr::{
    CommandOcrEngine, HttpOcrEngine, ImageFormat, ImageOcrEngine, NoopOcrEngine, build_ocr_engine,
};
pub use vision::{
    ImageInspection, VisionDlpVerdict, detect_image_format, evaluate_image_dlp,
    inspect_image_structure,
};

const MAX_EXTRACTED_CHARS: usize = 512 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DocumentFormat {
    PlainText,
    Csv,
    Json,
    Docx,
    Xlsx,
    Pptx,
    Pdf,
    Unknown,
}

#[derive(Debug, Clone)]
pub struct ExtractedDocument {
    pub format: DocumentFormat,
    pub text: String,
    pub pages_or_entries: usize,
    pub metadata_text: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DlpExtractionError {
    TooLarge { size: usize, max: usize },
    ZipBomb { reason: String },
    Unreadable { reason: String },
}

#[derive(Debug, Clone)]
pub enum DlpVerdict {
    Allow {
        format: DocumentFormat,
        entity_count: usize,
        detected_kinds: Vec<EntityKind>,
        unreadable_allowed: bool,
    },
    Block {
        rule: &'static str,
        reason: String,
    },
}

/// Detects real document format using magic bytes first (preventing extension spoofing),
/// falling back to MIME type and filename extension.
pub fn detect_document_format(
    filename: Option<&str>,
    media_type: Option<&str>,
    bytes: &[u8],
) -> DocumentFormat {
    // 1. Magic bytes take precedence over declared MIME/extension
    if bytes.starts_with(b"%PDF-") {
        return DocumentFormat::Pdf;
    }
    if bytes.starts_with(b"PK\x03\x04") {
        // Distinguish DOCX / XLSX / PPTX via extension or MIME, or inspect ZIP contents
        let ext = filename
            .and_then(|f| f.rsplit('.').next())
            .map(str::to_ascii_lowercase);
        let mime = media_type.map(str::to_ascii_lowercase).unwrap_or_default();
        if ext.as_deref() == Some("xlsx") || mime.contains("spreadsheetml") {
            return DocumentFormat::Xlsx;
        }
        if ext.as_deref() == Some("pptx") || mime.contains("presentationml") {
            return DocumentFormat::Pptx;
        }
        if ext.as_deref() == Some("docx") || mime.contains("wordprocessingml") {
            return DocumentFormat::Docx;
        }
        // Peek inside ZIP entries to classify Office Open XML accurately
        if let Ok(mut archive) = ZipArchive::new(Cursor::new(bytes)) {
            for i in 0..archive.len().min(32) {
                if let Ok(file) = archive.by_index(i)
                    && let Ok(name) = file.name()
                {
                    if name.starts_with("word/") {
                        return DocumentFormat::Docx;
                    }
                    if name.starts_with("xl/") {
                        return DocumentFormat::Xlsx;
                    }
                    if name.starts_with("ppt/") {
                        return DocumentFormat::Pptx;
                    }
                }
            }
        }
        return DocumentFormat::Unknown;
    }

    // 2. MIME / extension for textual formats
    let ext = filename
        .and_then(|f| f.rsplit('.').next())
        .map(str::to_ascii_lowercase);
    let mime = media_type.map(str::to_ascii_lowercase).unwrap_or_default();

    if ext.as_deref() == Some("pdf") || mime.contains("application/pdf") {
        return DocumentFormat::Pdf;
    }
    if matches!(ext.as_deref(), Some("csv" | "tsv")) || mime.contains("text/csv") {
        return DocumentFormat::Csv;
    }
    if ext.as_deref() == Some("json") || mime.contains("application/json") {
        return DocumentFormat::Json;
    }
    if matches!(
        ext.as_deref(),
        Some("txt" | "md" | "log" | "yaml" | "yml" | "toml" | "env" | "xml" | "html" | "sql" | "py" | "rs" | "js" | "ts")
    ) || mime.starts_with("text/")
    {
        return DocumentFormat::PlainText;
    }

    // 3. Valid UTF-8 text heuristic fallback
    if std::str::from_utf8(bytes).is_ok() {
        return DocumentFormat::PlainText;
    }

    DocumentFormat::Unknown
}

/// Extracts text & metadata from CSV/TXT/JSON/DOCX/XLSX/PPTX/PDF strictly in pure Rust
/// with hard Zip-Bomb, page-count, and memory ceilings.
pub fn extract_document_text(
    filename: Option<&str>,
    media_type: Option<&str>,
    bytes: &[u8],
    cfg: &DlpConfig,
) -> Result<ExtractedDocument, DlpExtractionError> {
    if bytes.len() > cfg.max_document_bytes {
        return Err(DlpExtractionError::TooLarge {
            size: bytes.len(),
            max: cfg.max_document_bytes,
        });
    }

    let format = detect_document_format(filename, media_type, bytes);
    match format {
        DocumentFormat::PlainText | DocumentFormat::Csv | DocumentFormat::Json => {
            let text = String::from_utf8(bytes.to_vec()).map_err(|e| {
                DlpExtractionError::Unreadable {
                    reason: format!("invalid UTF-8 in text document: {e}"),
                }
            })?;
            let capped = truncate_chars(text, MAX_EXTRACTED_CHARS);
            let lines = capped.lines().count();
            Ok(ExtractedDocument {
                format,
                text: capped,
                pages_or_entries: lines,
                metadata_text: String::new(),
            })
        }
        DocumentFormat::Docx | DocumentFormat::Xlsx | DocumentFormat::Pptx => {
            extract_ooxml_safe(format, bytes, cfg)
        }
        DocumentFormat::Pdf => extract_pdf_safe(bytes, cfg),
        DocumentFormat::Unknown => Err(DlpExtractionError::Unreadable {
            reason: "unsupported or binary opaque attachment format".to_string(),
        }),
    }
}

fn extract_ooxml_safe(
    format: DocumentFormat,
    bytes: &[u8],
    cfg: &DlpConfig,
) -> Result<ExtractedDocument, DlpExtractionError> {
    let mut archive = ZipArchive::new(Cursor::new(bytes)).map_err(|e| {
        DlpExtractionError::Unreadable {
            reason: format!("corrupt OOXML archive: {e}"),
        }
    })?;

    if archive.len() > cfg.max_zip_entries {
        return Err(DlpExtractionError::ZipBomb {
            reason: format!(
                "OOXML archive contains {} entries (max {})",
                archive.len(),
                cfg.max_zip_entries
            ),
        });
    }

    let mut total_uncompressed: u64 = 0;
    let mut extracted = String::new();
    let mut xml_files_read = 0usize;

    for i in 0..archive.len() {
        let mut entry = archive.by_index(i).map_err(|e| {
            DlpExtractionError::Unreadable {
                reason: format!("failed reading OOXML entry #{i}: {e}"),
            }
        })?;

        let name = entry
            .name()
            .map(|n| n.into_owned())
            .map_err(|e| DlpExtractionError::Unreadable {
                reason: format!("invalid or inconsistent ZIP entry name at #{i}: {e}"),
            })?;

        let declared_size = entry.size();
        let compressed_size = entry.compressed_size().max(1);
        let ratio = declared_size as f64 / compressed_size as f64;
        if ratio > cfg.max_compression_ratio && declared_size > 64 * 1024 {
            return Err(DlpExtractionError::ZipBomb {
                reason: format!(
                    "compression ratio {:.1}x exceeds limit {:.1}x in '{name}'",
                    ratio, cfg.max_compression_ratio,
                ),
            });
        }
        total_uncompressed = total_uncompressed.saturating_add(declared_size);
        if total_uncompressed > cfg.max_uncompressed_bytes as u64 {
            return Err(DlpExtractionError::ZipBomb {
                reason: format!(
                    "cumulative uncompressed size {} exceeds limit {}",
                    total_uncompressed, cfg.max_uncompressed_bytes
                ),
            });
        }

        if !name.ends_with(".xml") {
            continue;
        }
        // Stream-read with a hard byte bound so spoofed ZIP headers cannot bypass the limit!
        let remaining_budget =
            (cfg.max_uncompressed_bytes as u64).saturating_sub(total_uncompressed.saturating_sub(declared_size));
        let entry_cap = remaining_budget.min(4 * 1024 * 1024) + 1;
        let mut raw_xml = Vec::new();
        entry
            .by_ref()
            .take(entry_cap)
            .read_to_end(&mut raw_xml)
            .map_err(|e| DlpExtractionError::Unreadable {
                reason: format!("failed decompressing '{name}': {e}"),
            })?;

        if raw_xml.len() as u64 >= entry_cap {
            return Err(DlpExtractionError::ZipBomb {
                reason: format!("actual decompressed stream exceeded safe limit in '{name}'"),
            });
        }
        let actual_ratio = raw_xml.len() as f64 / compressed_size as f64;
        if actual_ratio > cfg.max_compression_ratio && raw_xml.len() > 64 * 1024 {
            return Err(DlpExtractionError::ZipBomb {
                reason: format!(
                    "actual compression ratio {:.1}x exceeds limit {:.1}x in '{name}'",
                    actual_ratio, cfg.max_compression_ratio
                ),
            });
        }

        xml_files_read += 1;
        extract_xml_text_nodes(&raw_xml, &mut extracted);
        if extracted.len() >= MAX_EXTRACTED_CHARS {
            break;
        }
    }

    let trimmed = extracted.trim();
    if trimmed.is_empty() {
        return Err(DlpExtractionError::Unreadable {
            reason: "OOXML document contains no extractable text".to_string(),
        });
    }

    Ok(ExtractedDocument {
        format,
        text: truncate_chars(extracted, MAX_EXTRACTED_CHARS),
        pages_or_entries: xml_files_read,
        metadata_text: String::new(),
    })
}

fn extract_xml_text_nodes(xml_bytes: &[u8], out: &mut String) {
    let mut reader = Reader::from_reader(xml_bytes);
    reader.config_mut().trim_text(true);
    let mut buf = Vec::new();
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Text(e)) => {
                let s = e.as_ref().trim();
                if !s.is_empty() {
                    if !out.is_empty() {
                        out.push(' ');
                    }
                    out.push_str(s);
                    if out.len() >= MAX_EXTRACTED_CHARS {
                        break;
                    }
                }
            }
            Ok(Event::GeneralRef(r)) => {
                if let Some(resolved) = quick_xml::escape::resolve_xml_entity(r.as_ref()) {
                    out.push_str(resolved);
                } else if let Ok(Some(ch)) = r.resolve_char_ref() {
                    out.push(ch);
                }
                if out.len() >= MAX_EXTRACTED_CHARS {
                    break;
                }
            }
            Ok(Event::Eof) => break,
            Err(_) => break,
            _ => {}
        }
        buf.clear();
    }
}

fn extract_pdf_safe(
    bytes: &[u8],
    cfg: &DlpConfig,
) -> Result<ExtractedDocument, DlpExtractionError> {
    let doc = lopdf::Document::load_mem(bytes).map_err(|e| DlpExtractionError::Unreadable {
        reason: format!("corrupt or unsupported PDF: {e}"),
    })?;

    if doc.is_encrypted() {
        return Err(DlpExtractionError::Unreadable {
            reason: "encrypted PDF cannot be inspected".to_string(),
        });
    }

    // 1. Extract Info dictionary metadata (Title, Author, Subject, Keywords — common XPIA hiding spot!)
    let mut meta_parts = Vec::new();
    if let Ok(info_obj) = doc.trailer.get(b"Info")
        && let Ok(info_ref) = info_obj.as_reference()
        && let Ok(info_dict) = doc.get_dictionary(info_ref)
    {
        for key in [b"Title".as_slice(), b"Author", b"Subject", b"Keywords", b"Creator"] {
            if let Ok(val) = info_dict.get(key)
                && let Ok(raw) = val.as_str()
            {
                let s = String::from_utf8_lossy(raw).trim().to_string();
                if !s.is_empty() {
                    meta_parts.push(s);
                }
            }
        }
    }
    let metadata_text = meta_parts.join("\n");

    // 2. Extract page text up to `max_pdf_pages`
    let pages = doc.get_pages();
    let page_nums: Vec<u32> = pages.keys().copied().take(cfg.max_pdf_pages).collect();
    let mut text = String::new();
    for pno in &page_nums {
        if let Ok(page_txt) = doc.extract_text(&[*pno]) {
            let trimmed = page_txt.trim();
            if !trimmed.is_empty() {
                if !text.is_empty() {
                    text.push('\n');
                }
                text.push_str(trimmed);
                if text.len() >= MAX_EXTRACTED_CHARS {
                    break;
                }
            }
        }
    }

    if text.trim().is_empty() && metadata_text.trim().is_empty() {
        return Err(DlpExtractionError::Unreadable {
            reason: "PDF has no extractable text layer (likely scanned image-only PDF)".to_string(),
        });
    }

    Ok(ExtractedDocument {
        format: DocumentFormat::Pdf,
        text: truncate_chars(text, MAX_EXTRACTED_CHARS),
        pages_or_entries: page_nums.len(),
        metadata_text,
    })
}

fn truncate_chars(mut s: String, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s;
    }
    let mut cut = max_bytes;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    s.truncate(cut);
    s
}

/// Evaluates an uploaded or inline attachment against Document DLP + Tier-0 + Anti-Evasion + Tier-1 XPIA.
#[allow(clippy::too_many_arguments)]
pub async fn evaluate_document_dlp(
    filename: Option<&str>,
    media_type: Option<&str>,
    bytes: &[u8],
    tier0: &Tier0Engine,
    semantic: &dyn SemanticDetector,
    cfg: &DlpConfig,
    team_override: Option<&TeamDlpOverride>,
    profile: ServerProfile,
    injection_threshold: f32,
) -> DlpVerdict {
    if !cfg.enabled {
        return DlpVerdict::Allow {
            format: detect_document_format(filename, media_type, bytes),
            entity_count: 0,
            detected_kinds: Vec::new(),
            unreadable_allowed: false,
        };
    }

    let max_entities = team_override
        .and_then(|o| o.max_entities_per_document)
        .unwrap_or(cfg.max_entities_per_document);
    let block_secrets = team_override
        .and_then(|o| o.block_embedded_secrets)
        .unwrap_or(cfg.block_embedded_secrets);
    let allow_unreadable = team_override
        .and_then(|o| o.allow_unreadable_attachments)
        .unwrap_or_else(|| cfg.effective_allow_unreadable(profile));

    let extracted = match extract_document_text(filename, media_type, bytes, cfg) {
        Ok(doc) => doc,
        Err(DlpExtractionError::TooLarge { size, max }) => {
            return DlpVerdict::Block {
                rule: "dlp:document_too_large",
                reason: format!("attachment size {size} bytes exceeds DLP limit of {max} bytes"),
            };
        }
        Err(DlpExtractionError::ZipBomb { reason }) => {
            return DlpVerdict::Block {
                rule: "dlp:zip_bomb_detected",
                reason,
            };
        }
        Err(DlpExtractionError::Unreadable { reason }) => {
            if !allow_unreadable {
                return DlpVerdict::Block {
                    rule: "dlp:unreadable_attachment",
                    reason: format!("fail-closed unreadable attachment blocked: {reason}"),
                };
            }
            return DlpVerdict::Allow {
                format: detect_document_format(filename, media_type, bytes),
                entity_count: 0,
                detected_kinds: Vec::new(),
                unreadable_allowed: true,
            };
        }
    };

    let combined = if extracted.metadata_text.is_empty() {
        extracted.text.clone()
    } else {
        format!("{}\n{}", extracted.metadata_text, extracted.text)
    };

    // 1. Tier-0 scan over extracted text + metadata
    let spans = tier0.scan(&combined);
    let mut detected_kinds: Vec<EntityKind> = Vec::new();
    for s in &spans {
        if !detected_kinds.contains(&s.kind) {
            detected_kinds.push(s.kind);
        }
    }

    // 2. Block embedded secrets inside uploaded attachments (e.g. .env, PEM keys, AKIA, ghp_)
    if block_secrets && spans.iter().any(|s| s.kind == EntityKind::SecretKey) {
        return DlpVerdict::Block {
            rule: "dlp:embedded_secret",
            reason: format!(
                "uploaded {:?} document contains embedded credentials/secrets",
                extracted.format
            ),
        };
    }

    // 3. Anti-bulk PII exfiltration threshold (e.g. CSV/XLSX dump with >10 DNIs/IBANs)
    if max_entities > 0 && spans.len() > max_entities {
        return DlpVerdict::Block {
            rule: "dlp:bulk_pii_exfiltration",
            reason: format!(
                "uploaded {:?} document contains {} PII/sensitive entities (limit: {max_entities})",
                extracted.format,
                spans.len()
            ),
        };
    }

    // 4. Document XPIA & Anti-Evasion inspection (catches hidden prompt injection in PDF metadata/body or DOCX)
    if cfg.scan_documents_for_xpia {
        let evasion = inspect_evasions(&combined);
        if let Some(ref canon) = evasion.canonical_view
            && (evasion.mixed_script_tokens > 0 || evasion.homoglyph_count >= 4)
            && let Some(dir) = obfuscated_text_has_injection_directive(canon)
        {
            return DlpVerdict::Block {
                rule: "dlp:document_xpia",
                reason: format!("obfuscated prompt injection ('{dir}') detected inside attachment"),
            };
        }
        for dec in &evasion.decoded_payloads {
            if let Some(dir) = obfuscated_text_has_injection_directive(&dec.text) {
                return DlpVerdict::Block {
                    rule: "dlp:document_xpia",
                    reason: format!(
                        "{}-encoded prompt injection ('{dir}') detected inside attachment",
                        dec.encoding
                    ),
                };
            }
            if block_secrets && tier0.scan(&dec.text).iter().any(|s| s.kind == EntityKind::SecretKey) {
                return DlpVerdict::Block {
                    rule: "dlp:embedded_secret",
                    reason: format!("secret hidden via {} inside attachment", dec.encoding),
                };
            }
        }
        // Check explicit hidden XPIA directives in document metadata (PDF Subject/Keywords/Author)
        if !extracted.metadata_text.is_empty()
            && let Some(dir) = obfuscated_text_has_injection_directive(&extracted.metadata_text)
        {
            return DlpVerdict::Block {
                rule: "dlp:document_xpia",
                reason: format!("hidden prompt injection ('{dir}') detected in PDF metadata"),
            };
        }

        if semantic.is_active()
            && let Ok(rep) = semantic.analyze(&combined, &spans).await
            && (rep.injection_score >= injection_threshold
                || rep.tool_poisoning_score >= injection_threshold)
        {
            return DlpVerdict::Block {
                rule: "dlp:document_xpia",
                reason: format!(
                    "Tier-1 detected indirect prompt injection inside {:?} attachment (inj={:.2}, mcp={:.2})",
                    extracted.format, rep.injection_score, rep.tool_poisoning_score
                ),
            };
        }
    }

    DlpVerdict::Allow {
        format: extracted.format,
        entity_count: spans.len(),
        detected_kinds,
        unreadable_allowed: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_core::{AnonymizerConfig, NoopSemanticDetector};
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    fn make_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut buf = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut buf);
            let opts = SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            for (name, data) in entries {
                zw.start_file(*name, opts).unwrap();
                zw.write_all(data).unwrap();
            }
            zw.finish().unwrap();
        }
        buf.into_inner()
    }

    #[tokio::test]
    async fn extracts_docx_xlsx_and_blocks_zip_bomb() {
        let tier0 = Tier0Engine::new(&AnonymizerConfig::default()).unwrap();
        let cfg = DlpConfig::default();

        // Real DOCX structure with secret inside word/document.xml
        let docx = make_zip(&[(
            "word/document.xml",
            b"<w:document><w:body><w:p><w:r><w:t>Token ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789</w:t></w:r></w:p></w:body></w:document>",
        )]);
        let v = evaluate_document_dlp(
            Some("contract.docx"),
            None,
            &docx,
            &tier0,
            &NoopSemanticDetector,
            &cfg,
            None,
            ServerProfile::Production,
            0.85,
        )
        .await;
        assert!(matches!(v, DlpVerdict::Block { rule: "dlp:embedded_secret", .. }));

        // Synthetic Zip-Bomb: 1 MiB of zeros compresses to ~1 KiB (> 900x ratio > 100x limit!)
        let bomb_payload = vec![b'A'; 1024 * 1024];
        let zip_bomb = make_zip(&[("word/document.xml", &bomb_payload)]);
        let vb = evaluate_document_dlp(
            Some("bomb.docx"),
            None,
            &zip_bomb,
            &tier0,
            &NoopSemanticDetector,
            &cfg,
            None,
            ServerProfile::Production,
            0.85,
        )
        .await;
        assert!(matches!(vb, DlpVerdict::Block { rule: "dlp:zip_bomb_detected", .. }));
    }
}
