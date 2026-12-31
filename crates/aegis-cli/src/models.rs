use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use futures_util::StreamExt;

#[derive(Debug, Clone, Copy)]
pub struct ModelArtifact {
    pub filename: &'static str,
    pub url: &'static str,
    pub sha256: &'static str,
}

#[derive(Debug, Clone, Copy)]
pub struct ModelPreset {
    pub id: &'static str,
    pub hf_repo: &'static str,
    pub default_dir: &'static str,
    pub summary: &'static str,
    pub artifacts: &'static [ModelArtifact],
}

pub const DEFAULT_MODEL_PRESET: &str = "v6.4";

const V6_4_ARTIFACTS: &[ModelArtifact] = &[
    ModelArtifact {
        filename: "aegis-encoder-v1-int8.onnx",
        url: "https://huggingface.co/brigogz/aegis-encoder-v6.4/resolve/main/aegis-encoder-v1-int8.onnx",
        sha256: "c4e2be2accd78a986dffa391732b53d9e888940cd1f5a8e34682834693908da4",
    },
    ModelArtifact {
        filename: "tokenizer.json",
        url: "https://huggingface.co/brigogz/aegis-encoder-v6.4/resolve/main/tokenizer.json",
        sha256: "609d8f4c067cd3950f88594c5a802616cea245823836ef5848ee4fc40aab5b6f",
    },
    ModelArtifact {
        filename: "aegis_model_meta.json",
        url: "https://huggingface.co/brigogz/aegis-encoder-v6.4/resolve/main/aegis_model_meta.json",
        sha256: "77022ff4e62c95abfc6cc9a7ef533f166e63fda1ddb91ca0c4db767745d707b3",
    },
];

const V6_3_ARTIFACTS: &[ModelArtifact] = &[
    ModelArtifact {
        filename: "aegis-encoder-v1-int8.onnx",
        url: "https://huggingface.co/brigogz/aegis-encoder-v6.3/resolve/main/aegis-encoder-v1-int8.onnx",
        sha256: "63fbdc5fbc2ab0b38594edd5b89d5426ae327288c7a560c68c9d1c710dc458cf",
    },
    ModelArtifact {
        filename: "tokenizer.json",
        url: "https://huggingface.co/brigogz/aegis-encoder-v6.3/resolve/main/tokenizer.json",
        sha256: "609d8f4c067cd3950f88594c5a802616cea245823836ef5848ee4fc40aab5b6f",
    },
    ModelArtifact {
        filename: "aegis_model_meta.json",
        url: "https://huggingface.co/brigogz/aegis-encoder-v6.3/resolve/main/aegis_model_meta.json",
        sha256: "7ed7bafe378d89b1e929900942366e2bb9851d08348693fe8142389452a01bc7",
    },
];

const V6_2_ARTIFACTS: &[ModelArtifact] = &[
    ModelArtifact {
        filename: "aegis-encoder-v1-int8.onnx",
        url: "https://huggingface.co/brigogz/aegis-encoder-v6.2/resolve/main/aegis-encoder-v1-int8.onnx",
        sha256: "2b0eadaf732f3c52e67c8cf74e1fc05ed72956a736e9c6aac66845f70fa39526",
    },
    ModelArtifact {
        filename: "tokenizer.json",
        url: "https://huggingface.co/brigogz/aegis-encoder-v6.2/resolve/main/tokenizer.json",
        sha256: "609d8f4c067cd3950f88594c5a802616cea245823836ef5848ee4fc40aab5b6f",
    },
    ModelArtifact {
        filename: "aegis_model_meta.json",
        url: "https://huggingface.co/brigogz/aegis-encoder-v6.2/resolve/main/aegis_model_meta.json",
        sha256: "e2a37a381afbe8e70bcc07f3514027048cf99dc6c584a561abe00e536551d8ef",
    },
];

pub const MODEL_PRESETS: &[ModelPreset] = &[
    ModelPreset {
        id: "v6.4",
        hf_repo: "brigogz/aegis-encoder-v6.4",
        default_dir: "models/aegis-encoder-v6.4",
        summary: "Recommended — GuardRL GRPO co-evolutionary 140M Selective-INT8 (172 MiB, 0.0 MiB VRAM, 99.3% InjecAgent DS, 95.7% MCPTox, 0% R1 Holdout ASR)",
        artifacts: V6_4_ARTIFACTS,
    },
    ModelPreset {
        id: "v6.3",
        hf_repo: "brigogz/aegis-encoder-v6.3",
        default_dir: "models/aegis-encoder-v6.3",
        summary: "Previous stable — 140M mmBERT-small Selective-INT8 (172 MiB, 0.0 MiB VRAM, ultra-low 3.54% NotInject_three FPR)",
        artifacts: V6_3_ARTIFACTS,
    },
    ModelPreset {
        id: "v6.2",
        hf_repo: "brigogz/aegis-encoder-v6.2",
        default_dir: "models/aegis-encoder-v6.2",
        summary: "Legacy baseline — 140M mmBERT-small Selective-INT8 (172 MiB, 0.0 MiB VRAM)",
        artifacts: V6_2_ARTIFACTS,
    },
];

pub fn find_preset(id: &str) -> Option<&'static ModelPreset> {
    let norm = id.trim().to_ascii_lowercase();
    match norm.as_str() {
        "latest" | "default" | "v6.4" | "6.4" => MODEL_PRESETS.iter().find(|p| p.id == "v6.4"),
        "v6.3" | "6.3" => MODEL_PRESETS.iter().find(|p| p.id == "v6.3"),
        "v6.2" | "6.2" => MODEL_PRESETS.iter().find(|p| p.id == "v6.2"),
        _ => None,
    }
}

pub fn print_model_presets() {
    println!("Available built-in Tier-1 ONNX model presets (fail-closed SHA-256 pinned):\n");
    for preset in MODEL_PRESETS {
        let default_tag = if preset.id == DEFAULT_MODEL_PRESET {
            " [default]"
        } else {
            ""
        };
        println!("  {}{}", preset.id, default_tag);
        println!("    Hugging Face : https://huggingface.co/{}", preset.hf_repo);
        println!("    Default dir  : {}", preset.default_dir);
        println!("    Description  : {}", preset.summary);
        for art in preset.artifacts {
            println!("      - {:<28} sha256={}", art.filename, art.sha256);
        }
        println!();
    }
    println!("Usage:");
    println!("  aegis-gw model pull --preset v6.4");
    println!("  aegis-gw model verify --dir models/aegis-encoder-v6.4");
}

pub fn sha256_file_hex(path: &Path) -> Result<String> {
    use std::io::Read;
    let mut file = std::fs::File::open(path)
        .with_context(|| format!("failed to open {} for SHA-256", path.display()))?;
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        ctx.update(&buf[..n]);
    }
    let digest = ctx.finish();
    Ok(digest.as_ref().iter().map(|b| format!("{b:02x}")).collect())
}

pub async fn run_model_pull(url: &str, expected_sha256: &str, out: &Path) -> Result<()> {
    use std::io::Write;
    let expected = expected_sha256.trim().to_ascii_lowercase();
    if expected.len() != 64 || !expected.chars().all(|c| c.is_ascii_hexdigit()) {
        anyhow::bail!("--sha256 must be a 64-character hex SHA-256 digest");
    }
    if !(url.starts_with("https://") || url.starts_with("http://")) {
        anyhow::bail!("--url must start with https:// or http://");
    }
    if let Some(parent) = out.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }

    // Idempotent fast-path: skip network download when file already exists with exact SHA-256.
    if out.exists()
        && let Ok(existing) = sha256_file_hex(out)
        && existing == expected
    {
        let size = std::fs::metadata(out).map(|m| m.len()).unwrap_or(0);
        println!(
            "SKIP (verified): {} ({:.2} MiB) | sha256={existing}",
            out.display(),
            size as f64 / (1024.0 * 1024.0)
        );
        return Ok(());
    }

    let part_path = out.with_extension("part");
    println!("Downloading {url} -> {} ...", out.display());
    let client = reqwest::Client::builder()
        .user_agent(concat!("aegis-gw/", env!("CARGO_PKG_VERSION")))
        .build()?;
    let resp = client
        .get(url)
        .send()
        .await
        .with_context(|| format!("failed downloading {url}"))?
        .error_for_status()
        .with_context(|| format!("HTTP error downloading {url}"))?;

    let expected_total = resp.content_length();
    let mut file = std::fs::File::create(&part_path)?;
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    let mut stream = resp.bytes_stream();
    let mut total_bytes = 0u64;
    let mut next_report_mib = 32u64;
    while let Some(chunk) = stream.next().await {
        let bytes = chunk?;
        ctx.update(&bytes);
        file.write_all(&bytes)?;
        total_bytes += bytes.len() as u64;
        let downloaded_mib = total_bytes / (1024 * 1024);
        if downloaded_mib >= next_report_mib {
            if let Some(len) = expected_total.filter(|&l| l > 0) {
                let pct = (total_bytes as f64 / len as f64) * 100.0;
                println!(
                    "  ... {:.1} / {:.1} MiB ({:.0}%)",
                    total_bytes as f64 / (1024.0 * 1024.0),
                    len as f64 / (1024.0 * 1024.0),
                    pct
                );
            } else {
                println!("  ... {:.1} MiB downloaded", total_bytes as f64 / (1024.0 * 1024.0));
            }
            next_report_mib += 32;
        }
    }
    file.flush()?;
    drop(file);

    let actual: String = ctx
        .finish()
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    if actual != expected {
        let _ = std::fs::remove_file(&part_path);
        anyhow::bail!(
            "SHA-256 MISMATCH (fail-closed, deleted partial file): expected={expected}, actual={actual}"
        );
    }

    std::fs::rename(&part_path, out)?;
    println!(
        "MODEL PULL OK: {} ({:.2} MiB) | sha256={actual}",
        out.display(),
        total_bytes as f64 / (1024.0 * 1024.0)
    );
    Ok(())
}

pub async fn run_model_pull_preset(preset_id: &str, dir_override: Option<&Path>) -> Result<PathBuf> {
    let preset = find_preset(preset_id).with_context(|| {
        let available: Vec<&str> = MODEL_PRESETS.iter().map(|p| p.id).collect();
        format!(
            "unknown model preset '{}'. Available presets: {}",
            preset_id,
            available.join(", ")
        )
    })?;

    let target_dir = dir_override
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from(preset.default_dir));
    std::fs::create_dir_all(&target_dir)
        .with_context(|| format!("failed to create model directory {}", target_dir.display()))?;

    println!(
        "Pulling preset {} ({}) -> {}",
        preset.id,
        preset.hf_repo,
        target_dir.display()
    );

    let mut manifest = String::new();
    for artifact in preset.artifacts {
        let dest = target_dir.join(artifact.filename);
        run_model_pull(artifact.url, artifact.sha256, &dest).await?;
        manifest.push_str(&format!("{}  {}\n", artifact.sha256, artifact.filename));
    }

    let sums_path = target_dir.join("SHA256SUMS");
    let tmp_sums = target_dir.join("SHA256SUMS.part");
    std::fs::write(&tmp_sums, &manifest)?;
    std::fs::rename(&tmp_sums, &sums_path)?;

    run_model_verify(&target_dir)?;
    Ok(target_dir)
}

pub fn run_model_verify(dir: &Path) -> Result<()> {
    if !dir.is_dir() {
        anyhow::bail!("model directory does not exist: {}", dir.display());
    }
    let required = [
        "aegis-encoder-v1-int8.onnx",
        "tokenizer.json",
        "aegis_model_meta.json",
    ];
    println!("Verifying Tier-1 ONNX model bundle: {}", dir.display());
    for fname in required {
        let p = dir.join(fname);
        if !p.exists() {
            anyhow::bail!("missing required bundle file: {}", p.display());
        }
        let size = std::fs::metadata(&p)?.len();
        let sha = sha256_file_hex(&p)?;
        println!(
            "  OK  {sha}  {:>8.2} MiB  {fname}",
            size as f64 / (1024.0 * 1024.0)
        );
    }

    let sums_path = dir.join("SHA256SUMS");
    if sums_path.exists() {
        let raw = std::fs::read_to_string(&sums_path)?;
        for (idx, line) in raw.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let mut parts = trimmed.split_whitespace();
            let Some(exp) = parts.next() else { continue };
            let Some(fname) = parts.next() else { continue };
            let target = dir.join(fname);
            let actual = sha256_file_hex(&target)?;
            if !actual.eq_ignore_ascii_case(exp) {
                anyhow::bail!(
                    "SHA256SUMS mismatch at line {} for {fname}: expected={exp}, actual={actual}",
                    idx + 1
                );
            }
        }
        println!("  OK  SHA256SUMS manifest verified.");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preset_catalog_has_valid_pinned_digests_and_https_urls() {
        assert!(!MODEL_PRESETS.is_empty());
        for preset in MODEL_PRESETS {
            assert_eq!(preset.artifacts.len(), 3);
            for art in preset.artifacts {
                assert!(
                    art.url.starts_with("https://huggingface.co/"),
                    "unexpected URL: {}",
                    art.url
                );
                assert_eq!(art.sha256.len(), 64);
                assert!(art.sha256.chars().all(|c| c.is_ascii_hexdigit()));
            }
        }
        assert_eq!(find_preset("latest").unwrap().id, "v6.4");
        assert_eq!(find_preset("6.4").unwrap().id, "v6.4");
        assert_eq!(find_preset("v6.3").unwrap().id, "v6.3");
        assert_eq!(find_preset("6.3").unwrap().id, "v6.3");
        assert_eq!(find_preset("v6.2").unwrap().id, "v6.2");
        assert!(find_preset("v9.9").is_none());
    }
}
