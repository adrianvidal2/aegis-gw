use std::collections::HashMap;
use std::sync::RwLock;
use std::time::{Duration, Instant};

use aegis_core::{AdminRole, OidcConfig};
use anyhow::{Context, Result, bail};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde::Deserialize;
use serde_json::Value;
use tokio::sync::Mutex;
use tracing::warn;

#[derive(Debug, Clone)]
pub struct OidcVerifiedIdentity {
    pub user: String,
    pub team: Option<String>,
    pub roles: Vec<String>,
    pub admin_role: Option<AdminRole>,
}

#[derive(Debug, Deserialize)]
struct JwksDocument {
    keys: Vec<JwkEntry>,
}

#[derive(Debug, Deserialize)]
struct JwkEntry {
    #[serde(default)]
    kid: Option<String>,
    kty: String,
    #[serde(default)]
    alg: Option<String>,
    #[serde(default)]
    n: Option<String>,
    #[serde(default)]
    e: Option<String>,
    #[serde(default)]
    crv: Option<String>,
    #[serde(default)]
    x: Option<String>,
    #[serde(default)]
    y: Option<String>,
}

#[derive(Clone)]
struct CachedKey {
    decoding_key: DecodingKey,
    default_alg: Algorithm,
}

#[derive(Default)]
struct JwksCache {
    keys: HashMap<String, CachedKey>,
    fallback_key: Option<CachedKey>,
    fetched_at: Option<Instant>,
    last_attempt: Option<Instant>,
}

/// Optional enterprise OIDC / JWT verifier backed by an in-memory JWKS cache.
/// Zero overhead when `oidc.enabled = false` or for non-JWT API keys.
pub struct OidcVerifier {
    config: RwLock<OidcConfig>,
    cache: RwLock<JwksCache>,
    refresh_lock: Mutex<()>,
    http: reqwest::Client,
}

impl OidcVerifier {
    pub fn new(config: OidcConfig) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            config: RwLock::new(config),
            cache: RwLock::new(JwksCache::default()),
            refresh_lock: Mutex::new(()),
            http,
        }
    }

    pub fn reload_config(&self, new_cfg: OidcConfig) {
        if let Ok(mut g) = self.config.write() {
            *g = new_cfg;
        }
        if let Ok(mut c) = self.cache.write() {
            c.fetched_at = None;
            c.last_attempt = None;
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.config.read().map(|c| c.enabled).unwrap_or(false)
    }

    /// Returns `true` if `token` has standard 3-segment JWT compact serialization.
    pub fn looks_like_jwt(token: &str) -> bool {
        let mut parts = token.split('.');
        matches!(
            (parts.next(), parts.next(), parts.next(), parts.next()),
            (Some(a), Some(b), Some(c), None) if !a.is_empty() && !b.is_empty() && !c.is_empty()
        )
    }

    /// Verifies a Bearer JWT against cached JWKS (RS256/RS384/RS512/ES256/ES384),
    /// strictly enforcing `iss`, `aud`, `exp`, and `nbf`.
    pub async fn verify_token(&self, token: &str) -> Result<OidcVerifiedIdentity> {
        let cfg = self
            .config
            .read()
            .expect("oidc config rwlock poisoned")
            .clone();
        if !cfg.enabled {
            bail!("OIDC authentication is disabled");
        }
        if !Self::looks_like_jwt(token) {
            bail!("token is not a compact JWT");
        }

        let header = decode_header(token).context("invalid JWT header")?;
        let alg = match header.alg {
            Algorithm::RS256
            | Algorithm::RS384
            | Algorithm::RS512
            | Algorithm::ES256
            | Algorithm::ES384 => header.alg,
            other => bail!("unsupported JWT signing algorithm: {other:?}"),
        };

        let key = self.resolve_key(&cfg, header.kid.as_deref()).await?;
        let mut validation = Validation::new(alg);
        validation.set_issuer(&[cfg.issuer.as_str()]);
        validation.set_audience(&[cfg.audience.as_str()]);
        validation.validate_exp = true;
        validation.validate_nbf = true;
        validation.leeway = 30;

        let token_data = decode::<Value>(token, &key.decoding_key, &validation)
            .context("JWT signature or claims validation failed")?;
        let claims = token_data.claims;

        let user = claims
            .get(&cfg.user_claim)
            .and_then(Value::as_str)
            .or_else(|| claims.get("sub").and_then(Value::as_str))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow::anyhow!("JWT missing user/sub claim"))?
            .to_string();

        let team = claims
            .get(&cfg.team_claim)
            .and_then(|v| match v {
                Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
                Value::Array(arr) => arr
                    .iter()
                    .find_map(|x| x.as_str().map(str::trim).filter(|s| !s.is_empty()))
                    .map(ToString::to_string),
                _ => None,
            });

        let roles: Vec<String> = match claims.get(&cfg.roles_claim) {
            Some(Value::Array(arr)) => arr
                .iter()
                .filter_map(|x| x.as_str().map(|s| s.trim().to_string()))
                .filter(|s| !s.is_empty())
                .collect(),
            Some(Value::String(s)) => s
                .split([',', ' '])
                .map(str::trim)
                .filter(|x| !x.is_empty())
                .map(ToString::to_string)
                .collect(),
            _ => Vec::new(),
        };

        // Resolve highest-privilege Control Plane AdminRole mapped from IdP roles/groups
        let mut admin_role: Option<AdminRole> = None;
        for r in &roles {
            if let Some(&mapped) = cfg.admin_role_map.get(r) {
                admin_role = match (admin_role, mapped) {
                    (_, AdminRole::Admin) => Some(AdminRole::Admin),
                    (Some(AdminRole::Admin), _) => Some(AdminRole::Admin),
                    (_, AdminRole::SocAnalyst) => Some(AdminRole::SocAnalyst),
                    (Some(AdminRole::SocAnalyst), _) => Some(AdminRole::SocAnalyst),
                    (_, AdminRole::Auditor) => Some(AdminRole::Auditor),
                };
            }
        }

        let _ = key.default_alg;
        Ok(OidcVerifiedIdentity {
            user,
            team,
            roles,
            admin_role,
        })
    }

    async fn resolve_key(&self, cfg: &OidcConfig, kid: Option<&str>) -> Result<CachedKey> {
        let refresh_ttl = Duration::from_secs(cfg.jwks_refresh_secs.max(30));

        // 1. Fast path from cache
        let needs_refresh = {
            let guard = self.cache.read().expect("jwks cache rwlock poisoned");
            let stale = guard
                .fetched_at
                .is_none_or(|t| t.elapsed() >= refresh_ttl);
            let found = match kid {
                Some(k) => guard.keys.get(k).cloned(),
                None => guard.fallback_key.clone(),
            };
            if let Some(key) = found
                && !stale
            {
                return Ok(key);
            }
            let recently_tried = guard
                .last_attempt
                .is_some_and(|t| t.elapsed() < Duration::from_secs(5));
            !recently_tried
        };

        // 2. Refresh JWKS under async mutex (gracefully falls back to cached keys if IdP unreachable)
        if needs_refresh {
            let _lock = self.refresh_lock.lock().await;
            let _ = self.refresh_jwks(cfg).await;
        }

        // 3. Lookup after refresh
        let guard = self.cache.read().expect("jwks cache rwlock poisoned");
        match kid {
            Some(k) => guard
                .keys
                .get(k)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("unknown JWT kid '{k}' not present in JWKS")),
            None => guard
                .fallback_key
                .clone()
                .ok_or_else(|| anyhow::anyhow!("no signing key available in JWKS")),
        }
    }

    async fn refresh_jwks(&self, cfg: &OidcConfig) -> Result<()> {
        if let Ok(mut c) = self.cache.write() {
            c.last_attempt = Some(Instant::now());
        }
        let resp = match self.http.get(&cfg.jwks_uri).send().await {
            Ok(r) if r.status().is_success() => r,
            Ok(r) => {
                warn!("OIDC JWKS endpoint {} returned HTTP {}", cfg.jwks_uri, r.status());
                bail!("JWKS HTTP {}", r.status());
            }
            Err(err) => {
                warn!("OIDC JWKS fetch failed ({}): {err}", cfg.jwks_uri);
                return Err(err.into());
            }
        };

        let doc: JwksDocument = resp
            .json()
            .await
            .context("failed to decode OIDC JWKS JSON")?;

        let mut keys = HashMap::new();
        let mut fallback = None;

        for jwk in doc.keys {
            let parsed = match jwk.kty.as_str() {
                "RSA" => {
                    if let (Some(n), Some(e)) = (jwk.n.as_deref(), jwk.e.as_deref())
                        && let Ok(dk) = DecodingKey::from_rsa_components(n, e)
                    {
                        let alg = match jwk.alg.as_deref() {
                            Some("RS384") => Algorithm::RS384,
                            Some("RS512") => Algorithm::RS512,
                            _ => Algorithm::RS256,
                        };
                        Some(CachedKey {
                            decoding_key: dk,
                            default_alg: alg,
                        })
                    } else {
                        None
                    }
                }
                "EC" => {
                    if let (Some(x), Some(y)) = (jwk.x.as_deref(), jwk.y.as_deref())
                        && let Ok(dk) = DecodingKey::from_ec_components(x, y)
                    {
                        let alg = match (jwk.alg.as_deref(), jwk.crv.as_deref()) {
                            (Some("ES384"), _) | (_, Some("P-384")) => Algorithm::ES384,
                            _ => Algorithm::ES256,
                        };
                        Some(CachedKey {
                            decoding_key: dk,
                            default_alg: alg,
                        })
                    } else {
                        None
                    }
                }
                _ => None,
            };

            if let Some(ck) = parsed {
                if fallback.is_none() {
                    fallback = Some(ck.clone());
                }
                if let Some(kid) = jwk.kid {
                    keys.insert(kid, ck);
                }
            }
        }

        if let Ok(mut c) = self.cache.write() {
            if !keys.is_empty() || fallback.is_some() {
                c.keys = keys;
                c.fallback_key = fallback;
                c.fetched_at = Some(Instant::now());
            }
        }
        Ok(())
    }
}
