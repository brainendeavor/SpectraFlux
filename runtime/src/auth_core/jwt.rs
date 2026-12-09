//! Multi-Algorithm JWT Signing, Verification & JWKS Key Management
//!
//! Supports RS256 (default), EdDSA (Ed25519), and HS256 for seamless interoperability
//! with SpectraGQL's `RbacRequestInterceptor`.

use anyhow::{anyhow, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ring::hmac;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519, RSA_PKCS1_2048_8192_SHA256};
use rsa::pkcs1v15::SigningKey as RsaSigningKey;
use rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey, LineEnding};
use rsa::signature::{RandomizedSigner, SignatureEncoding};
use rsa::traits::PublicKeyParts;
use rsa::RsaPrivateKey;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use uuid::Uuid;

use crate::config::AuthSigningConfig;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigningAlgorithm {
    Rs256,
    EdDsa,
    Hs256,
}

impl SigningAlgorithm {
    pub fn from_str(s: &str) -> Self {
        match s.trim().to_ascii_uppercase().as_str() {
            "HS256" => Self::Hs256,
            "EDDSA" | "ED25519" => Self::EdDsa,
            _ => Self::Rs256,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Rs256 => "RS256",
            Self::EdDsa => "EdDSA",
            Self::Hs256 => "HS256",
        }
    }
}

/// Claims encoded into SpectraFlux access JWTs (aligned with SpectraGQL `ClaimsMapping`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessTokenClaims {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iss: Option<String>,
    pub sub: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aud: Option<String>,
    pub iat: u64,
    pub nbf: u64,
    pub exp: u64,
    pub jti: String,
    pub sid: String,
    pub email: String,
    pub email_verified: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub org_id: Option<String>,
    pub roles: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permissions: Vec<String>,
}

/// Active or retiring asymmetric keypair held in memory.
#[derive(Clone)]
pub enum AsymmetricSigningKey {
    Rsa {
        kid: String,
        private_key: Arc<RsaPrivateKey>,
        public_jwk: serde_json::Value,
        public_der: Vec<u8>,
        pem: String,
        status: String,
    },
    Ed25519 {
        kid: String,
        pkcs8_bytes: Arc<Vec<u8>>,
        public_jwk: serde_json::Value,
        public_raw: Vec<u8>,
        pem: String,
        status: String,
    },
}

impl AsymmetricSigningKey {
    pub fn kid(&self) -> &str {
        match self {
            Self::Rsa { kid, .. } | Self::Ed25519 { kid, .. } => kid,
        }
    }

    pub fn alg(&self) -> SigningAlgorithm {
        match self {
            Self::Rsa { .. } => SigningAlgorithm::Rs256,
            Self::Ed25519 { .. } => SigningAlgorithm::EdDsa,
        }
    }

    pub fn public_jwk(&self) -> &serde_json::Value {
        match self {
            Self::Rsa { public_jwk, .. } | Self::Ed25519 { public_jwk, .. } => public_jwk,
        }
    }

    pub fn pem(&self) -> &str {
        match self {
            Self::Rsa { pem, .. } | Self::Ed25519 { pem, .. } => pem,
        }
    }

    pub fn status(&self) -> &str {
        match self {
            Self::Rsa { status, .. } | Self::Ed25519 { status, .. } => status,
        }
    }

    pub fn generate_rsa_2048() -> Result<Self> {
        let mut rng = rand::rngs::OsRng;
        let private_key = RsaPrivateKey::new(&mut rng, 2048)
            .map_err(|e| anyhow!("Failed to generate RSA-2048 keypair: {}", e))?;
        let pem = private_key
            .to_pkcs8_pem(LineEnding::LF)
            .map_err(|e| anyhow!("Failed to encode RSA PKCS#8 PEM: {}", e))?
            .to_string();
        let kid = format!("rsa_{}", &Uuid::now_v7().simple().to_string()[..16]);
        Self::from_rsa_key(kid, private_key, pem, "active".to_string())
    }

    pub fn from_rsa_pem(kid: String, pem: &str, status: String) -> Result<Self> {
        let private_key = RsaPrivateKey::from_pkcs8_pem(pem)
            .map_err(|e| anyhow!("Failed to parse RSA PKCS#8 PEM: {}", e))?;
        Self::from_rsa_key(kid, private_key, pem.to_string(), status)
    }

    fn from_rsa_key(
        kid: String,
        private_key: RsaPrivateKey,
        pem: String,
        status: String,
    ) -> Result<Self> {
        let n_bytes = private_key.n().to_bytes_be();
        let e_bytes = private_key.e().to_bytes_be();
        let n_b64 = URL_SAFE_NO_PAD.encode(&n_bytes);
        let e_b64 = URL_SAFE_NO_PAD.encode(&e_bytes);
        let public_der = rsa_components_to_der(&n_bytes, &e_bytes);
        let public_jwk = serde_json::json!({
            "kty": "RSA",
            "use": "sig",
            "alg": "RS256",
            "kid": kid,
            "n": n_b64,
            "e": e_b64,
        });
        Ok(Self::Rsa {
            kid,
            private_key: Arc::new(private_key),
            public_jwk,
            public_der,
            pem,
            status,
        })
    }

    pub fn generate_ed25519() -> Result<Self> {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|_| anyhow!("Failed to generate Ed25519 keypair"))?;
        let pkcs8_bytes = pkcs8.as_ref().to_vec();
        let pem = encode_pkcs8_pem(&pkcs8_bytes);
        let kid = format!("ed_{}", &Uuid::now_v7().simple().to_string()[..16]);
        Self::from_ed25519_pkcs8(kid, pkcs8_bytes, pem, "active".to_string())
    }

    pub fn from_ed25519_pem(kid: String, pem: &str, status: String) -> Result<Self> {
        let pkcs8_bytes = decode_pem_body(pem)?;
        Self::from_ed25519_pkcs8(kid, pkcs8_bytes, pem.to_string(), status)
    }

    fn from_ed25519_pkcs8(
        kid: String,
        pkcs8_bytes: Vec<u8>,
        pem: String,
        status: String,
    ) -> Result<Self> {
        let pair = Ed25519KeyPair::from_pkcs8(&pkcs8_bytes)
            .map_err(|_| anyhow!("Failed to load Ed25519 PKCS#8 keypair"))?;
        let public_raw = pair.public_key().as_ref().to_vec();
        let x_b64 = URL_SAFE_NO_PAD.encode(&public_raw);
        let public_jwk = serde_json::json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "use": "sig",
            "alg": "EdDSA",
            "kid": kid,
            "x": x_b64,
        });
        Ok(Self::Ed25519 {
            kid,
            pkcs8_bytes: Arc::new(pkcs8_bytes),
            public_jwk,
            public_raw,
            pem,
            status,
        })
    }

    pub fn sign(&self, signing_input: &[u8]) -> Result<Vec<u8>> {
        match self {
            Self::Rsa { private_key, .. } => {
                let signing_key = RsaSigningKey::<Sha256>::new((**private_key).clone());
                let mut rng = rand::rngs::OsRng;
                let sig = signing_key.sign_with_rng(&mut rng, signing_input);
                Ok(sig.to_vec())
            }
            Self::Ed25519 { pkcs8_bytes, .. } => {
                let pair = Ed25519KeyPair::from_pkcs8(pkcs8_bytes)
                    .map_err(|_| anyhow!("Failed to load Ed25519 keypair for signing"))?;
                Ok(pair.sign(signing_input).as_ref().to_vec())
            }
        }
    }

    pub fn verify(&self, signing_input: &[u8], signature: &[u8]) -> Result<()> {
        match self {
            Self::Rsa { public_der, .. } => {
                let pk = UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, public_der);
                pk.verify(signing_input, signature)
                    .map_err(|_| anyhow!("RS256 signature verification failed"))
            }
            Self::Ed25519 { public_raw, .. } => {
                let pk = UnparsedPublicKey::new(&ED25519, public_raw);
                pk.verify(signing_input, signature)
                    .map_err(|_| anyhow!("EdDSA signature verification failed"))
            }
        }
    }
}

/// Manages signing keys per `app_id` (with `""` as global default).
/// Backed by in-memory cache + optional PostgreSQL `auth_signing_keys` persistence.
#[derive(Clone, Default)]
pub struct KeyManager {
    /// Map of `app_id` -> list of non-revoked keys (`active` first, followed by `retiring`).
    keys: Arc<RwLock<HashMap<String, Vec<AsymmetricSigningKey>>>>,
}

impl KeyManager {
    pub fn new() -> Self {
        Self {
            keys: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Loads or auto-generates an active asymmetric key for `(app_id, alg)`.
    /// If a PostgreSQL pool is provided, persists generated keys into `auth_signing_keys`
    /// so multi-replica SpectraFlux instances serve identical JWKS keys.
    pub async fn get_or_init_asymmetric_key(
        &self,
        app_id: &str,
        alg: SigningAlgorithm,
        signing_cfg: &AuthSigningConfig,
        #[cfg(feature = "postgres")] pg_pool: Option<&Arc<deadpool_postgres::Pool>>,
    ) -> Result<AsymmetricSigningKey> {
        // 1. Fast path: check in-memory cache first to avoid re-reading env / re-parsing PEM on every JWT call
        {
            let guard = self.keys.read().unwrap_or_else(|e| e.into_inner());
            if let Some(list) = guard.get(app_id) {
                if let Some(active) = list
                    .iter()
                    .find(|k| k.status() == "active" && k.alg() == alg)
                {
                    return Ok(active.clone());
                }
            }
        }

        // 2. Explicit env PEM override takes top precedence on cache miss
        if let Some(ref env_name) = signing_cfg.private_key_env {
            if let Ok(pem) = std::env::var(env_name) {
                if !pem.trim().is_empty() {
                    let kid = format!(
                        "env_{}_{}",
                        if app_id.is_empty() { "default" } else { app_id },
                        &crate::auth_core::sha256_hex(&pem)[..12]
                    );
                    let key = match alg {
                        SigningAlgorithm::EdDsa => {
                            AsymmetricSigningKey::from_ed25519_pem(kid, &pem, "active".to_string())?
                        }
                        _ => AsymmetricSigningKey::from_rsa_pem(kid, &pem, "active".to_string())?,
                    };
                    self.insert_cached_key(app_id, key.clone());
                    return Ok(key);
                }
            }
        }

        // 3. Try loading from PostgreSQL `auth_signing_keys`
        #[cfg(feature = "postgres")]
        if let Some(pool) = pg_pool {
            if let Ok(loaded) = load_keys_from_pg(pool, app_id).await {
                if !loaded.is_empty() {
                    let mut guard = self.keys.write().unwrap_or_else(|e| e.into_inner());
                    guard.insert(app_id.to_string(), loaded.clone());
                    if let Some(active) = loaded
                        .iter()
                        .find(|k| k.status() == "active" && k.alg() == alg)
                    {
                        return Ok(active.clone());
                    }
                }
            }
        }

        // 4. Generate a fresh keypair (RSA-2048 or Ed25519) on a blocking thread
        let generated = tokio::task::spawn_blocking(move || match alg {
            SigningAlgorithm::EdDsa => AsymmetricSigningKey::generate_ed25519(),
            _ => AsymmetricSigningKey::generate_rsa_2048(),
        })
        .await
        .map_err(|e| anyhow!("Key generation task join error: {}", e))??;

        // 5. Persist into PostgreSQL if available
        #[cfg(feature = "postgres")]
        if let Some(pool) = pg_pool {
            if let Err(e) = persist_key_to_pg(pool, app_id, &generated).await {
                log::warn!("Failed to persist generated signing key to PostgreSQL: {}", e);
            }
        }

        self.insert_cached_key(app_id, generated.clone());
        Ok(generated)
    }

    /// Rotates the active key for `(app_id, alg)`: marks previous active key(s) as `retiring`
    /// (kept in JWKS for zero-downtime token verification) and activates a newly generated key.
    pub async fn rotate_key(
        &self,
        app_id: &str,
        alg: SigningAlgorithm,
        #[cfg(feature = "postgres")] pg_pool: Option<&Arc<deadpool_postgres::Pool>>,
    ) -> Result<AsymmetricSigningKey> {
        let new_key = tokio::task::spawn_blocking(move || match alg {
            SigningAlgorithm::EdDsa => AsymmetricSigningKey::generate_ed25519(),
            _ => AsymmetricSigningKey::generate_rsa_2048(),
        })
        .await
        .map_err(|e| anyhow!("Key rotation task join error: {}", e))??;

        #[cfg(feature = "postgres")]
        if let Some(pool) = pg_pool {
            if let Ok(client) = pool.get().await {
                let _ = client
                    .execute(
                        "UPDATE auth_signing_keys SET status = 'retiring' WHERE app_id = $1 AND alg = $2 AND status = 'active'",
                        &[&app_id, &alg.as_str()],
                    )
                    .await;
            }
            persist_key_to_pg(pool, app_id, &new_key).await?;
        }

        {
            let mut guard = self.keys.write().unwrap_or_else(|e| e.into_inner());
            let entry = guard.entry(app_id.to_string()).or_default();
            for existing in entry.iter_mut() {
                if existing.alg() == alg {
                    match existing {
                        AsymmetricSigningKey::Rsa { status, .. }
                        | AsymmetricSigningKey::Ed25519 { status, .. } => {
                            *status = "retiring".to_string();
                        }
                    }
                }
            }
            entry.insert(0, new_key.clone());
        }

        Ok(new_key)
    }

    fn insert_cached_key(&self, app_id: &str, key: AsymmetricSigningKey) {
        let mut guard = self.keys.write().unwrap_or_else(|e| e.into_inner());
        let entry = guard.entry(app_id.to_string()).or_default();
        if !entry.iter().any(|k| k.kid() == key.kid()) {
            entry.insert(0, key);
        }
    }

    /// Returns the JWKS JSON document (`{ "keys": [...] }`) for an `app_id` (falling back to global `""`).
    pub async fn get_jwks_json(
        &self,
        app_id: &str,
        signing_cfg: &AuthSigningConfig,
        #[cfg(feature = "postgres")] pg_pool: Option<&Arc<deadpool_postgres::Pool>>,
    ) -> serde_json::Value {
        let alg = SigningAlgorithm::from_str(&signing_cfg.alg);
        if alg != SigningAlgorithm::Hs256 {
            let _ = self
                .get_or_init_asymmetric_key(
                    app_id,
                    alg,
                    signing_cfg,
                    #[cfg(feature = "postgres")]
                    pg_pool,
                )
                .await;
        }

        let guard = self.keys.read().unwrap_or_else(|e| e.into_inner());
        let keys_slice = guard
            .get(app_id)
            .filter(|v| !v.is_empty())
            .or_else(|| guard.get(""));

        let jwks_keys: Vec<serde_json::Value> = keys_slice
            .map(|list| {
                list.iter()
                    .filter(|k| k.status() == "active" || k.status() == "retiring")
                    .map(|k| k.public_jwk().clone())
                    .collect()
            })
            .unwrap_or_default();

        serde_json::json!({ "keys": jwks_keys })
    }

    /// Mints a signed JWT for the given claims using the resolved signing config.
    pub async fn mint_jwt(
        &self,
        app_id: &str,
        claims: &AccessTokenClaims,
        signing_cfg: &AuthSigningConfig,
        #[cfg(feature = "postgres")] pg_pool: Option<&Arc<deadpool_postgres::Pool>>,
    ) -> Result<String> {
        let alg = SigningAlgorithm::from_str(&signing_cfg.alg);
        let payload_bytes = serde_json::to_vec(claims)
            .map_err(|e| anyhow!("Failed to serialize JWT claims: {}", e))?;
        let payload_b64 = URL_SAFE_NO_PAD.encode(&payload_bytes);

        match alg {
            SigningAlgorithm::Hs256 => {
                let secret = resolve_hs256_secret(app_id, signing_cfg)?;
                let header = serde_json::json!({ "alg": "HS256", "typ": "JWT" });
                let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header)?);
                let signing_input = format!("{}.{}", header_b64, payload_b64);
                let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
                let sig = hmac::sign(&key, signing_input.as_bytes());
                let sig_b64 = URL_SAFE_NO_PAD.encode(sig.as_ref());
                Ok(format!("{}.{}", signing_input, sig_b64))
            }
            SigningAlgorithm::Rs256 | SigningAlgorithm::EdDsa => {
                let key = self
                    .get_or_init_asymmetric_key(
                        app_id,
                        alg,
                        signing_cfg,
                        #[cfg(feature = "postgres")]
                        pg_pool,
                    )
                    .await?;
                let header = serde_json::json!({
                    "alg": alg.as_str(),
                    "typ": "JWT",
                    "kid": key.kid(),
                });
                let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header)?);
                let signing_input = format!("{}.{}", header_b64, payload_b64);
                let sig_bytes = key.sign(signing_input.as_bytes())?;
                let sig_b64 = URL_SAFE_NO_PAD.encode(&sig_bytes);
                Ok(format!("{}.{}", signing_input, sig_b64))
            }
        }
    }

    /// Verifies an access JWT issued by this `KeyManager` (used by `/authn/me` and `/authn/logout-all`).
    pub async fn verify_jwt(
        &self,
        app_id: &str,
        token: &str,
        signing_cfg: &AuthSigningConfig,
        #[cfg(feature = "postgres")] pg_pool: Option<&Arc<deadpool_postgres::Pool>>,
    ) -> Result<AccessTokenClaims> {
        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() != 3 {
            return Err(anyhow!("Invalid JWT format"));
        }

        let header_bytes = URL_SAFE_NO_PAD
            .decode(parts[0])
            .map_err(|_| anyhow!("Invalid JWT header base64"))?;
        let header: serde_json::Value = serde_json::from_slice(&header_bytes)
            .map_err(|_| anyhow!("Invalid JWT header JSON"))?;
        let payload_bytes = URL_SAFE_NO_PAD
            .decode(parts[1])
            .map_err(|_| anyhow!("Invalid JWT payload base64"))?;
        let sig_bytes = URL_SAFE_NO_PAD
            .decode(parts[2])
            .map_err(|_| anyhow!("Invalid JWT signature base64"))?;

        let alg_str = header.get("alg").and_then(|v| v.as_str()).unwrap_or("");
        let kid = header.get("kid").and_then(|v| v.as_str());
        let signing_input = format!("{}.{}", parts[0], parts[1]);

        // Security: enforce exact match against the app's configured signing algorithm
        // to prevent HS256 downgrade / algorithm confusion attacks.
        let configured_alg = SigningAlgorithm::from_str(&signing_cfg.alg);
        if alg_str != configured_alg.as_str() {
            return Err(anyhow!(
                "JWT algorithm mismatch: expected '{}', got '{}'",
                configured_alg.as_str(),
                alg_str
            ));
        }

        match configured_alg {
            SigningAlgorithm::Hs256 => {
                let secret = resolve_hs256_secret(app_id, signing_cfg)?;
                let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
                hmac::verify(&key, signing_input.as_bytes(), &sig_bytes)
                    .map_err(|_| anyhow!("HS256 signature verification failed"))?;
            }
            SigningAlgorithm::Rs256 | SigningAlgorithm::EdDsa => {
                // Only load existing keys; never mint a brand-new keypair during verification
                let _ = self
                    .get_or_init_asymmetric_key(
                        app_id,
                        configured_alg,
                        signing_cfg,
                        #[cfg(feature = "postgres")]
                        pg_pool,
                    )
                    .await;
                let guard = self.keys.read().unwrap_or_else(|e| e.into_inner());
                let candidates = guard
                    .get(app_id)
                    .filter(|v| !v.is_empty())
                    .or_else(|| if app_id.is_empty() { guard.get("") } else { None })
                    .ok_or_else(|| anyhow!("No signing keys loaded for app"))?;

                let matched = if let Some(k) = kid {
                    candidates.iter().find(|c| c.kid() == k && c.alg() == configured_alg)
                } else {
                    candidates.iter().find(|c| c.alg() == configured_alg)
                }
                .ok_or_else(|| anyhow!("No matching JWKS key for kid {:?}", kid))?;

                matched.verify(signing_input.as_bytes(), &sig_bytes)?;
            }
        }

        let claims: AccessTokenClaims = serde_json::from_slice(&payload_bytes)
            .map_err(|e| anyhow!("Failed to parse JWT claims: {}", e))?;

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        if now > claims.exp.saturating_add(60) {
            return Err(anyhow!("JWT token has expired"));
        }
        if now.saturating_add(60) < claims.nbf {
            return Err(anyhow!("JWT token not yet valid"));
        }

        // Validate issuer, audience, and app_id to prevent cross-app token replay
        if let Some(ref expected_iss) = signing_cfg.issuer {
            if !expected_iss.trim().is_empty() {
                if claims.iss.as_deref() != Some(expected_iss.as_str()) {
                    return Err(anyhow!("JWT issuer mismatch"));
                }
            }
        }
        if let Some(ref expected_aud) = signing_cfg.audience {
            if !expected_aud.trim().is_empty() {
                if claims.aud.as_deref() != Some(expected_aud.as_str()) {
                    return Err(anyhow!("JWT audience mismatch"));
                }
            }
        }
        if !app_id.trim().is_empty() {
            if claims.app_id.as_deref() != Some(app_id) {
                return Err(anyhow!("JWT app_id mismatch"));
            }
        }

        Ok(claims)
    }
}

/// Resolves the HS256 signing secret for an app with strict isolation & fail-closed behavior:
/// 1. Explicit `signing_cfg.hs256_secret_env`
/// 2. Per-app convention `FLUX_JWT_SECRET_<APP>` (fallback: `SPECTRA_JWT_SECRET_<APP>`)
/// 3. Global `FLUX_JWT_SECRET` (fallback: `SPECTRA_JWT_SECRET`)
/// 4. Fail-closed (returns `Err`; never falls back to a hardcoded secret).
pub fn resolve_hs256_secret(app_id: &str, signing_cfg: &AuthSigningConfig) -> Result<String> {
    if let Some(ref env_name) = signing_cfg.hs256_secret_env {
        if let Ok(val) = std::env::var(env_name) {
            if !val.trim().is_empty() {
                return Ok(val);
            }
        }
    }

    let clean_app: String = app_id
        .trim()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_uppercase() } else { '_' })
        .collect();
    if !clean_app.is_empty() {
        for prefix in ["FLUX_JWT_SECRET_", "SPECTRA_JWT_SECRET_"] {
            let per_app_env = format!("{}{}", prefix, clean_app);
            if let Ok(val) = std::env::var(&per_app_env) {
                if !val.trim().is_empty() {
                    return Ok(val);
                }
            }
        }
    }

    for key in ["FLUX_JWT_SECRET", "SPECTRA_JWT_SECRET"] {
        if let Ok(val) = std::env::var(key) {
            if !val.trim().is_empty() {
                return Ok(val);
            }
        }
    }

    Err(anyhow!(
        "HS256 signing secret not configured for app '{}' (set FLUX_JWT_SECRET_{} or FLUX_JWT_SECRET, or use RS256/EdDSA)",
        if app_id.is_empty() { "default" } else { app_id },
        if clean_app.is_empty() { "DEFAULT" } else { &clean_app }
    ))
}

#[cfg(feature = "postgres")]
async fn load_keys_from_pg(
    pool: &Arc<deadpool_postgres::Pool>,
    app_id: &str,
) -> Result<Vec<AsymmetricSigningKey>> {
    let client = pool.get().await?;
    let rows = client
        .query(
            "SELECT kid, alg, private_key_pem, status FROM auth_signing_keys WHERE app_id = $1 AND status IN ('active', 'retiring') ORDER BY CASE WHEN status = 'active' THEN 0 ELSE 1 END, created_at DESC",
            &[&app_id],
        )
        .await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let kid: String = row.get(0);
        let alg: String = row.get(1);
        let pem: String = row.get(2);
        let status: String = row.get(3);
        let parsed = match alg.as_str() {
            "EdDSA" => AsymmetricSigningKey::from_ed25519_pem(kid, &pem, status),
            _ => AsymmetricSigningKey::from_rsa_pem(kid, &pem, status),
        };
        if let Ok(k) = parsed {
            out.push(k);
        }
    }
    Ok(out)
}

#[cfg(feature = "postgres")]
async fn persist_key_to_pg(
    pool: &Arc<deadpool_postgres::Pool>,
    app_id: &str,
    key: &AsymmetricSigningKey,
) -> Result<()> {
    let client = pool.get().await?;
    client
        .execute(
            "INSERT INTO auth_signing_keys (kid, app_id, alg, public_jwk, private_key_pem, status) VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (kid) DO NOTHING",
            &[
                &key.kid(),
                &app_id,
                &key.alg().as_str(),
                key.public_jwk(),
                &key.pem(),
                &key.status(),
            ],
        )
        .await?;
    Ok(())
}

/// Encodes RSA `(n, e)` into PKCS#1 RSAPublicKey DER (matches `ring::signature::RSA_PKCS1_2048_8192_SHA256`).
fn rsa_components_to_der(n: &[u8], e: &[u8]) -> Vec<u8> {
    fn encode_asn1_int(bytes: &[u8]) -> Vec<u8> {
        let mut stripped = bytes;
        while stripped.len() > 1 && stripped[0] == 0x00 {
            stripped = &stripped[1..];
        }
        let needs_pad = !stripped.is_empty() && (stripped[0] & 0x80) != 0;
        let len = stripped.len() + if needs_pad { 1 } else { 0 };
        let mut out = vec![0x02];
        encode_asn1_len(&mut out, len);
        if needs_pad {
            out.push(0x00);
        }
        out.extend_from_slice(stripped);
        out
    }

    fn encode_asn1_len(out: &mut Vec<u8>, len: usize) {
        if len < 0x80 {
            out.push(len as u8);
        } else if len < 0x100 {
            out.push(0x81);
            out.push(len as u8);
        } else {
            out.push(0x82);
            out.push((len >> 8) as u8);
            out.push((len & 0xff) as u8);
        }
    }

    let n_enc = encode_asn1_int(n);
    let e_enc = encode_asn1_int(e);
    let seq_len = n_enc.len() + e_enc.len();
    let mut seq = vec![0x30];
    encode_asn1_len(&mut seq, seq_len);
    seq.extend_from_slice(&n_enc);
    seq.extend_from_slice(&e_enc);
    seq
}

fn encode_pkcs8_pem(der: &[u8]) -> String {
    use base64::engine::general_purpose::STANDARD;
    let b64 = STANDARD.encode(der);
    let mut out = String::from("-----BEGIN PRIVATE KEY-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push_str("-----END PRIVATE KEY-----\n");
    out
}

fn decode_pem_body(pem: &str) -> Result<Vec<u8>> {
    use base64::engine::general_purpose::STANDARD;
    let body: String = pem
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("-----"))
        .collect();
    STANDARD
        .decode(body)
        .map_err(|e| anyhow!("Invalid PEM base64 body: {}", e))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_claims() -> AccessTokenClaims {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        AccessTokenClaims {
            iss: Some("https://auth.example.com".to_string()),
            sub: Uuid::now_v7().to_string(),
            aud: Some("spectra".to_string()),
            iat: now,
            nbf: now,
            exp: now + 900,
            jti: Uuid::now_v7().to_string(),
            sid: Uuid::now_v7().to_string(),
            email: "alice@example.com".to_string(),
            email_verified: true,
            app_id: Some("demo_app".to_string()),
            org_id: None,
            roles: vec!["member".to_string(), "editor".to_string()],
            permissions: vec!["docs:read".to_string()],
        }
    }

    #[tokio::test]
    async fn test_rs256_eddsa_hs256_mint_verify_and_jwks() {
        let km = KeyManager::new();
        let claims = sample_claims();
        unsafe {
            std::env::set_var("TEST_PHASE1_HS256_SECRET", "super-strong-test-secret-key-32bytes");
        }

        for alg in ["RS256", "EdDSA", "HS256"] {
            let cfg = AuthSigningConfig {
                alg: alg.to_string(),
                hs256_secret_env: Some("TEST_PHASE1_HS256_SECRET".to_string()),
                ..Default::default()
            };
            let jwt = km
                .mint_jwt(
                    "demo_app",
                    &claims,
                    &cfg,
                    #[cfg(feature = "postgres")]
                    None,
                )
                .await
                .expect("mint_jwt should succeed");

            let verified = km
                .verify_jwt(
                    "demo_app",
                    &jwt,
                    &cfg,
                    #[cfg(feature = "postgres")]
                    None,
                )
                .await
                .expect("verify_jwt should succeed");

            assert_eq!(verified.sub, claims.sub);
            assert_eq!(verified.email, "alice@example.com");
            assert_eq!(verified.roles, vec!["member", "editor"]);
            assert_eq!(verified.app_id.as_deref(), Some("demo_app"));

            // Algorithm downgrade / confusion check: token minted with `alg` must fail under a different configured alg
            if alg == "HS256" {
                let rs256_cfg = AuthSigningConfig {
                    alg: "RS256".to_string(),
                    ..Default::default()
                };
                let downgrade_res = km
                    .verify_jwt(
                        "demo_app",
                        &jwt,
                        &rs256_cfg,
                        #[cfg(feature = "postgres")]
                        None,
                    )
                    .await;
                assert!(downgrade_res.is_err(), "HS256 token must be rejected when RS256 is configured");
            }
        }

        let jwks = km
            .get_jwks_json(
                "demo_app",
                &AuthSigningConfig::default(),
                #[cfg(feature = "postgres")]
                None,
            )
            .await;
        let keys = jwks["keys"].as_array().expect("jwks keys array");
        assert!(keys.len() >= 2, "expected RSA and Ed25519 keys in JWKS");
    }

    #[test]
    fn test_per_app_hs256_secret_resolution() {
        let cfg = AuthSigningConfig {
            alg: "HS256".to_string(),
            hs256_secret_env: Some("CUSTOM_APP_TEST_SECRET_UNSET_XYZ".to_string()),
            ..Default::default()
        };
        // Security: fail closed when no HS256 secret is configured (no hardcoded default secret)
        let res = resolve_hs256_secret("my-app-unset", &cfg);
        assert!(res.is_err(), "missing HS256 secret must fail closed");
    }
}
