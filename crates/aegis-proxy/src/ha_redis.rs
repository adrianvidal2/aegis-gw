use std::time::Duration;

use aegis_core::HaConfig;
use aegis_vault::VaultStore;
use anyhow::{Context, Result, bail};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tracing::warn;

/// Pure-Rust, zero-OpenSSL async RESP2 client for multi-replica HA state synchronization
/// over Redis / Valkey. Every vault payload is encrypted client-side with `XChaCha20-Poly1305`
/// and keyed by `BLAKE3(session_id)` so Redis NEVER sees plaintext PII or session IDs.
pub struct HaStateSync {
    cfg: HaConfig,
}

impl HaStateSync {
    pub fn from_config(cfg: &HaConfig) -> Option<Self> {
        if !cfg.enabled || cfg.redis_addr.trim().is_empty() {
            return None;
        }
        Some(Self { cfg: cfg.clone() })
    }

    fn vault_key(&self, session_id: &str) -> String {
        let digest = blake3::hash(session_id.as_bytes()).to_hex();
        format!("{}:vault:{digest}", self.cfg.key_prefix)
    }

    /// Pulls and decrypts a session vault blob from Redis/Valkey when a replica receives
    /// a follow-up turn for a session not yet warm in local RAM.
    pub async fn pull_vault_if_missing(&self, vault: &VaultStore, session_id: &str) {
        if vault.has_session(session_id) {
            return;
        }
        let key = self.vault_key(session_id);
        match self.redis_get(&key).await {
            Ok(Some(blob)) => {
                if let Err(err) = vault.import_session_ciphertext(session_id, &blob) {
                    warn!("HA Redis vault decrypt/import failed: {err}");
                }
            }
            Ok(None) => {}
            Err(err) => {
                warn!("HA Redis GET failed (continuing with local RAM): {err}");
            }
        }
    }

    /// Encrypts the session vault client-side (`XChaCha20-Poly1305`) and stores it in Redis/Valkey with TTL.
    pub async fn push_vault(&self, vault: &VaultStore, session_id: &str, ttl_secs: u64) {
        let Ok(Some(blob)) = vault.export_session_ciphertext(session_id) else {
            return;
        };
        let key = self.vault_key(session_id);
        if let Err(err) = self.redis_setex(&key, ttl_secs.max(60), &blob).await {
            warn!("HA Redis SETEX failed (local RAM remains intact): {err}");
        }
    }

    async fn connect(&self) -> Result<BufReader<TcpStream>> {
        let timeout = Duration::from_millis(self.cfg.timeout_ms.max(50));
        let stream = tokio::time::timeout(timeout, TcpStream::connect(&self.cfg.redis_addr))
            .await
            .context("HA Redis connect timed out")?
            .with_context(|| format!("HA Redis connect failed to {}", self.cfg.redis_addr))?;
        let _ = stream.set_nodelay(true);
        let mut reader = BufReader::new(stream);

        if let Some(pwd) = self.cfg.resolved_password() {
            write_resp_cmd(reader.get_mut(), &[b"AUTH", pwd.as_bytes()]).await?;
            let resp = read_resp_value(&mut reader).await?;
            if let RespValue::Error(e) = resp {
                bail!("HA Redis AUTH failed: {e}");
            }
        }
        Ok(reader)
    }

    async fn redis_setex(&self, key: &str, ttl_secs: u64, value: &[u8]) -> Result<()> {
        let timeout = Duration::from_millis(self.cfg.timeout_ms.max(50));
        tokio::time::timeout(timeout, async {
            let mut reader = self.connect().await?;
            let ttl_str = ttl_secs.to_string();
            write_resp_cmd(
                reader.get_mut(),
                &[b"SETEX", key.as_bytes(), ttl_str.as_bytes(), value],
            )
            .await?;
            match read_resp_value(&mut reader).await? {
                RespValue::Error(e) => bail!("Redis SETEX error: {e}"),
                _ => Ok(()),
            }
        })
        .await
        .context("HA Redis SETEX timed out")?
    }

    async fn redis_get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        let timeout = Duration::from_millis(self.cfg.timeout_ms.max(50));
        tokio::time::timeout(timeout, async {
            let mut reader = self.connect().await?;
            write_resp_cmd(reader.get_mut(), &[b"GET", key.as_bytes()]).await?;
            match read_resp_value(&mut reader).await? {
                RespValue::Bulk(bytes) => Ok(Some(bytes)),
                RespValue::Null => Ok(None),
                RespValue::Error(e) => bail!("Redis GET error: {e}"),
                _ => Ok(None),
            }
        })
        .await
        .context("HA Redis GET timed out")?
    }
}

enum RespValue {
    Simple,
    Error(String),
    Bulk(Vec<u8>),
    Null,
}

async fn write_resp_cmd(stream: &mut TcpStream, args: &[&[u8]]) -> Result<()> {
    let mut buf = Vec::with_capacity(64 + args.iter().map(|a| a.len() + 16).sum::<usize>());
    buf.extend_from_slice(format!("*{}\r\n", args.len()).as_bytes());
    for arg in args {
        buf.extend_from_slice(format!("${}\r\n", arg.len()).as_bytes());
        buf.extend_from_slice(arg);
        buf.extend_from_slice(b"\r\n");
    }
    stream.write_all(&buf).await?;
    stream.flush().await?;
    Ok(())
}

async fn read_resp_value(reader: &mut BufReader<TcpStream>) -> Result<RespValue> {
    let mut line = String::new();
    let n = reader.read_line(&mut line).await?;
    if n == 0 {
        bail!("unexpected EOF from Redis");
    }
    let trimmed = line.trim_end_matches(['\r', '\n']);
    let Some(prefix) = trimmed.as_bytes().first().copied() else {
        bail!("empty RESP line");
    };
    let rest = &trimmed[1..];
    match prefix {
        b'+' => Ok(RespValue::Simple),
        b'-' => Ok(RespValue::Error(rest.to_string())),
        b'$' => {
            let len: isize = rest.parse().context("invalid RESP bulk length")?;
            if len < 0 {
                return Ok(RespValue::Null);
            }
            let mut data = vec![0u8; len as usize];
            reader.read_exact(&mut data).await?;
            let mut crlf = [0u8; 2];
            reader.read_exact(&mut crlf).await?;
            Ok(RespValue::Bulk(data))
        }
        _ => Ok(RespValue::Simple),
    }
}
