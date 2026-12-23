//! Lean Runtime Adapter for `fluxcell-authn`
//!
//! Bridges privileged SpectraFlux runtime capabilities (`auth_core`, `internal-storage`,
//! PostgreSQL pool, `KeyManager`, and `mailer`) into the decoupled `fluxcell_authn::host::AuthHost`
//! trait. All HTTP orchestration, DTOs, cookie helpers, OIDC discovery, email templates,
//! and SQL migrations live inside `fluxcells/rust/authn`.

use std::sync::Arc;
use uuid::Uuid;

use fluxcell_authn::dto::{
    AccessTokenClaims as CellClaims, AuthPolicySnapshot, SignupMode as CellSignupMode,
    TokenDeliveryMode as CellDeliveryMode,
};
use fluxcell_authn::host::{
    AuthHost, AuthHostError, AuthUserRecord, CreateUserInput, CreatedSession, IssuedOtp, OtpRecord,
    RateLimitDecision, RefreshOutcome,
};
use fluxcell_authn::templates::{EmailBranding, OtpPurpose as CellOtpPurpose};

use crate::auth_core::jwt::{AccessTokenClaims as HostClaims, KeyManager};
use crate::auth_core::otp::{self, OtpPurpose as HostOtpPurpose};
use crate::auth_core::password;
use crate::auth_core::ratelimit;
use crate::auth_core::repo;
use crate::auth_core::session::{self, RefreshOutcome as HostRefreshOutcome};
use crate::config::{AuthConfig, DebugConfig, SignupMode, TokenDeliveryMode};
use crate::db::DatabaseRegistry;
use crate::dynamic_state::DynamicChassisState;
use crate::http::RouteDefinition;
use crate::mailer::{send_transactional_email_with_debug, MailerConfig};
use crate::storage::FluxStorage;

pub type AuthnHttpResponse = (u16, Vec<(String, String)>, Vec<u8>);

/// Sources the `/authn` route table directly from `fluxcell-authn`.
pub fn authn_routes() -> Vec<RouteDefinition> {
    fluxcell_authn::authn_routes()
        .into_iter()
        .map(|r| RouteDefinition::new(&r.method, &r.path, &r.description))
        .collect()
}

struct RuntimeAuthHost<'a> {
    auth_cfg: AuthConfig,
    internal_storage: Option<&'a Arc<dyn FluxStorage>>,
    #[cfg(feature = "postgres")]
    pg_pool: Option<Arc<deadpool_postgres::Pool>>,
    dynamic_state: Option<&'a Arc<arc_swap::ArcSwap<DynamicChassisState>>>,
    key_manager: &'a KeyManager,
}

impl<'a> RuntimeAuthHost<'a> {
    fn storage(&self) -> Result<&dyn FluxStorage, AuthHostError> {
        self.internal_storage
            .map(|s| s.as_ref())
            .ok_or_else(|| AuthHostError::unavailable("STORAGE_UNAVAILABLE", "internal-storage is not initialized"))
    }

    #[cfg(feature = "postgres")]
    fn pool(&self) -> Result<&deadpool_postgres::Pool, AuthHostError> {
        self.pg_pool
            .as_deref()
            .ok_or_else(|| AuthHostError::unavailable("DATABASE_UNAVAILABLE", "PostgreSQL pool is not configured"))
    }

    fn mailer_cfg(&self, app_id: &str) -> MailerConfig {
        let app_opt = if app_id.is_empty() { None } else { Some(app_id) };
        if let Some(ds) = self.dynamic_state {
            ds.load().mailer_registry.get_config(app_opt).clone()
        } else {
            MailerConfig::from_env()
        }
    }

    fn debug_cfg(&self) -> DebugConfig {
        if let Some(ds) = self.dynamic_state {
            ds.load().config.debug.clone()
        } else {
            DebugConfig::from_env()
        }
    }
}

fn map_purpose(p: CellOtpPurpose) -> HostOtpPurpose {
    match p {
        CellOtpPurpose::VerifyEmail => HostOtpPurpose::VerifyEmail,
        CellOtpPurpose::PasswordReset => HostOtpPurpose::PasswordReset,
        CellOtpPurpose::MagicLogin => HostOtpPurpose::MagicLogin,
    }
}

fn map_purpose_back(p: HostOtpPurpose) -> CellOtpPurpose {
    match p {
        HostOtpPurpose::VerifyEmail => CellOtpPurpose::VerifyEmail,
        HostOtpPurpose::PasswordReset => CellOtpPurpose::PasswordReset,
        HostOtpPurpose::MagicLogin => CellOtpPurpose::MagicLogin,
    }
}

fn to_host_claims(c: &CellClaims) -> HostClaims {
    HostClaims {
        iss: c.iss.clone(),
        sub: c.sub.clone(),
        aud: c.aud.clone(),
        iat: c.iat,
        nbf: c.nbf,
        exp: c.exp,
        jti: c.jti.clone(),
        sid: c.sid.clone(),
        email: c.email.clone(),
        email_verified: c.email_verified,
        app_id: c.app_id.clone(),
        org_id: c.org_id.clone(),
        roles: c.roles.clone(),
        permissions: c.permissions.clone(),
    }
}

fn to_cell_claims(c: HostClaims) -> CellClaims {
    CellClaims {
        iss: c.iss,
        sub: c.sub,
        aud: c.aud,
        iat: c.iat,
        nbf: c.nbf,
        exp: c.exp,
        jti: c.jti,
        sid: c.sid,
        email: c.email,
        email_verified: c.email_verified,
        app_id: c.app_id,
        org_id: c.org_id,
        roles: c.roles,
        permissions: c.permissions,
    }
}

#[async_trait::async_trait]
impl<'a> AuthHost for RuntimeAuthHost<'a> {
    fn is_known_app(&self, app_id: &str) -> bool {
        self.auth_cfg.is_known_app(app_id)
    }

    fn resolve_policy(&self, app_id: Option<&str>) -> AuthPolicySnapshot {
        let p = self.auth_cfg.resolve_for_app(app_id);
        AuthPolicySnapshot {
            app_id: p.app_id,
            signup_mode: match p.signup_mode {
                SignupMode::Open => CellSignupMode::Open,
                SignupMode::InviteOnly => CellSignupMode::InviteOnly,
                SignupMode::Disabled => CellSignupMode::Disabled,
            },
            require_email_verification: p.require_email_verification,
            allow_password_login: p.allow_password_login,
            allow_magic_link_login: p.allow_magic_link_login,
            otp_ttl_secs: p.magic_link_ttl_secs,
            access_ttl_secs: p.access_ttl_secs,
            refresh_ttl_secs: p.refresh_ttl_secs,
            allowed_domains: p.allowed_domains,
            blocked_domains: p.blocked_domains,
            password_min_length: p.password_min_length,
            password_max_length: p.password_max_length,
            default_roles: p.default_roles,
            allowed_roles: p.allowed_roles,
            role_permissions: p.role_permissions,
            delivery_mode: match p.delivery_mode {
                TokenDeliveryMode::Json => CellDeliveryMode::Json,
                TokenDeliveryMode::Cookie => CellDeliveryMode::Cookie,
                TokenDeliveryMode::Dual => CellDeliveryMode::Dual,
            },
            cookie_name: p.cookie_name,
            cookie_same_site: p.cookie_same_site,
            cookie_secure: p.cookie_secure,
            cookie_domain: p.cookie_domain,
            max_failed_logins: p.max_failed_logins,
            lockout_duration_secs: p.lockout_duration_secs,
            issuer: p.signing.issuer,
            audience: p.signing.audience,
            passkeys_enabled: p.passkeys.enabled,
            passkeys_rp_id: p.passkeys.rp_id,
            passkeys_rp_name: p.passkeys.rp_name,
            passkeys_user_verification: p.passkeys.user_verification,
        }
    }

    fn default_base_url(&self) -> String {
        std::env::var("FLUX_BASE_URL")
            .or_else(|_| std::env::var("FLUX__BASE_URL"))
            .unwrap_or_else(|_| "http://127.0.0.1:8081".to_string())
    }

    fn app_branding(&self, app_id: &str) -> EmailBranding {
        let cfg = self.mailer_cfg(app_id);
        EmailBranding {
            app_name: cfg.app_name,
            logo_url: cfg.logo_url,
            accent_color: cfg.accent_color,
            base_url: cfg.base_url,
        }
    }

    fn now_unix_secs(&self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    async fn hash_password(&self, pw: String) -> Result<String, AuthHostError> {
        password::hash_password(pw)
            .await
            .map_err(|e| AuthHostError::internal(e.to_string()))
    }

    async fn verify_password_ct(&self, pw: String, stored_hash: Option<String>) -> Result<bool, AuthHostError> {
        password::verify_password_constant_time(pw, stored_hash)
            .await
            .map_err(|e| AuthHostError::internal(e.to_string()))
    }

    async fn mint_jwt(&self, app_id: &str, claims: &CellClaims) -> Result<String, AuthHostError> {
        let policy = self.auth_cfg.resolve_for_app(if app_id.is_empty() { None } else { Some(app_id) });
        self.key_manager
            .mint_jwt(
                app_id,
                &to_host_claims(claims),
                &policy.signing,
                #[cfg(feature = "postgres")]
                self.pg_pool.as_ref(),
            )
            .await
            .map_err(|e| AuthHostError::new(500, "TOKEN_SIGNING_ERROR", e.to_string()))
    }

    async fn verify_jwt(&self, app_id: &str, token: &str) -> Result<CellClaims, AuthHostError> {
        let policy = self.auth_cfg.resolve_for_app(if app_id.is_empty() { None } else { Some(app_id) });
        let claims = self.key_manager
            .verify_jwt(
                app_id,
                token,
                &policy.signing,
                #[cfg(feature = "postgres")]
                self.pg_pool.as_ref(),
            )
            .await
            .map(to_cell_claims)
            .map_err(|e| AuthHostError::new(401, "INVALID_TOKEN", e.to_string()))?;

        if !claims.sid.is_empty() {
            if let Ok(storage) = self.storage() {
                let sess_key = format!("authn:session:{}", claims.sid);
                if let Ok(None) = storage.get(&sess_key).await {
                    crate::auth_core::detections::FluxSecurityDetections::global()
                        .record_forged_jwt_suspected(
                            app_id,
                            "valid JWT references unknown or expired session id (sid)",
                        );
                }
            }
        }
        Ok(claims)
    }

    async fn get_jwks(&self, app_id: &str) -> serde_json::Value {
        let policy = self.auth_cfg.resolve_for_app(if app_id.is_empty() { None } else { Some(app_id) });
        self.key_manager
            .get_jwks_json(
                &policy.app_id,
                &policy.signing,
                #[cfg(feature = "postgres")]
                self.pg_pool.as_ref(),
            )
            .await
    }

    async fn check_rate_limit(&self, scope: &str, app_id: &str, subject: &str, limit: u64, window_secs: u64) -> Result<RateLimitDecision, AuthHostError> {
        let res = ratelimit::check_rate_limit(self.storage()?, scope, app_id, subject, limit, window_secs)
            .await
            .map_err(|e| {
                log::error!("[authn] check_rate_limit failed (scope='{}', app='{}'): {}", scope, app_id, e);
                AuthHostError::internal(e.to_string())
            })?;
        if !res.allowed {
            crate::auth_core::detections::FluxSecurityDetections::global()
                .record_rate_limit_hit(scope, app_id);
            if self.debug_cfg().auth_enabled() {
                log::info!(
                    "[DEBUG:auth] Rate limit BLOCKED: scope='{}' app='{}' subject='{}' retry_after={}s",
                    scope,
                    app_id,
                    subject,
                    res.retry_after_secs
                );
            }
        }
        Ok(RateLimitDecision { allowed: res.allowed, retry_after_secs: res.retry_after_secs })
    }

    async fn issue_otp(&self, app_id: &str, user_id: Option<String>, email: &str, purpose: CellOtpPurpose, redirect_uri: Option<String>, ttl_secs: u64) -> Result<IssuedOtp, AuthHostError> {
        let res = otp::issue_otp(self.storage()?, app_id, user_id.clone(), email, map_purpose(purpose), redirect_uri, ttl_secs)
            .await
            .map_err(|e| {
                log::error!("[authn] issue_otp failed (app='{}', email='{}', purpose={:?}): {}", app_id, email, purpose, e);
                AuthHostError::internal(e.to_string())
            })?;
        if self.debug_cfg().auth_enabled() {
            log::info!(
                "[DEBUG:auth] Issued OTP: app='{}' email='{}' existing_user={} purpose={:?} ttl={}s",
                app_id,
                email,
                user_id.is_some(),
                purpose,
                res.ttl_secs
            );
        }
        Ok(IssuedOtp { token: res.token, code: res.code, ttl_secs: res.ttl_secs })
    }

    async fn redeem_otp_token(&self, app_id: &str, purpose: CellOtpPurpose, token: &str) -> Result<Option<OtpRecord>, AuthHostError> {
        let res = otp::redeem_otp_token(self.storage()?, app_id, map_purpose(purpose), token)
            .await
            .map_err(|e| AuthHostError::internal(e.to_string()))?;
        Ok(res.map(|r| OtpRecord { app_id: r.app_id, user_id: r.user_id, email: r.email, purpose: map_purpose_back(r.purpose) }))
    }

    async fn redeem_otp_code(&self, app_id: &str, purpose: CellOtpPurpose, email: &str, code: &str, ttl_secs: u64) -> Result<Option<OtpRecord>, AuthHostError> {
        let res = otp::redeem_otp_code(self.storage()?, app_id, map_purpose(purpose), email, code, ttl_secs)
            .await
            .map_err(|e| AuthHostError::internal(e.to_string()))?;
        Ok(res.map(|r| OtpRecord { app_id: r.app_id, user_id: r.user_id, email: r.email, purpose: map_purpose_back(r.purpose) }))
    }

    async fn create_session(&self, app_id: &str, user_id: &str, ttl_secs: u64, ip: Option<String>, ua: Option<String>) -> Result<CreatedSession, AuthHostError> {
        let s = session::create_session(self.storage()?, app_id, user_id, ttl_secs, ip, ua)
            .await
            .map_err(|e| AuthHostError::new(500, "SESSION_ERROR", e.to_string()))?;
        Ok(CreatedSession { session_id: s.session_id, family_id: s.family_id, refresh_token: s.refresh_token })
    }

    async fn rotate_refresh(&self, app_id: &str, token: &str, ttl_secs: u64) -> Result<RefreshOutcome, AuthHostError> {
        match session::rotate_refresh_token(self.storage()?, app_id, token, ttl_secs)
            .await
            .map_err(|e| AuthHostError::internal(e.to_string()))?
        {
            HostRefreshOutcome::Rotated { session_id, user_id, new_refresh_token, .. } => {
                Ok(RefreshOutcome::Rotated { session_id, user_id, new_refresh_token })
            }
            HostRefreshOutcome::ReusedCompromised { .. } => {
                crate::auth_core::detections::FluxSecurityDetections::global()
                    .record_refresh_reuse_compromised(app_id);
                Ok(RefreshOutcome::ReusedCompromised)
            }
            HostRefreshOutcome::Invalid => Ok(RefreshOutcome::Invalid),
        }
    }

    async fn revoke_refresh(&self, app_id: &str, token: &str) -> Result<(), AuthHostError> {
        let _ = session::revoke_by_refresh_token(self.storage()?, app_id, token).await;
        crate::auth_core::detections::FluxSecurityDetections::global().record_session_revoked();
        Ok(())
    }

    async fn revoke_all_sessions(&self, app_id: &str, user_id: &str) -> Result<usize, AuthHostError> {
        let count = session::revoke_all_user_sessions(self.storage()?, app_id, user_id)
            .await
            .map_err(|e| AuthHostError::internal(e.to_string()))?;
        if count > 0 {
            crate::auth_core::detections::FluxSecurityDetections::global().record_session_revoked();
        }
        Ok(count)
    }

    async fn find_user_by_email(&self, app_id: &str, email: &str) -> Result<Option<AuthUserRecord>, AuthHostError> {
        #[cfg(feature = "postgres")]
        {
            let pool = match self.pool() {
                Ok(p) => p,
                Err(e) => {
                    log::error!(
                        "[authn] find_user_by_email failed (app='{}', email='{}'): {}",
                        app_id,
                        email,
                        e.message
                    );
                    return Err(e);
                }
            };
            let u = repo::find_user_by_email(pool, app_id, email)
                .await
                .map_err(|e| {
                    log::error!(
                        "[authn] find_user_by_email DB error (app='{}', email='{}'): {}",
                        app_id,
                        email,
                        e
                    );
                    AuthHostError::internal(e.to_string())
                })?;
            if self.debug_cfg().auth_enabled() {
                log::info!(
                    "[DEBUG:auth] find_user_by_email: app='{}' email='{}' found={} status={:?}",
                    app_id,
                    email,
                    u.is_some(),
                    u.as_ref().map(|x| x.status.as_str())
                );
            }
            Ok(u.map(|u| AuthUserRecord {
                id: u.id.to_string(),
                app_id: u.app_id.clone(),
                email: u.email.clone(),
                password_hash: u.password_hash.clone(),
                email_verified: u.is_verified(),
                status: u.status.clone(),
                is_locked: u.is_locked(),
                org_id: u.org_id(),
            }))
        }
        #[cfg(not(feature = "postgres"))]
        {
            let _ = (app_id, email);
            Err(AuthHostError::unavailable("POSTGRES_REQUIRED", "PostgreSQL feature is required"))
        }
    }

    async fn find_user_by_id(&self, app_id: &str, user_id: &str) -> Result<Option<AuthUserRecord>, AuthHostError> {
        #[cfg(feature = "postgres")]
        {
            let Ok(uid) = Uuid::parse_str(user_id) else { return Ok(None); };
            let u = repo::find_user_by_id(self.pool()?, app_id, uid)
                .await
                .map_err(|e| AuthHostError::internal(e.to_string()))?;
            Ok(u.map(|u| AuthUserRecord {
                id: u.id.to_string(),
                app_id: u.app_id.clone(),
                email: u.email.clone(),
                password_hash: u.password_hash.clone(),
                email_verified: u.is_verified(),
                status: u.status.clone(),
                is_locked: u.is_locked(),
                org_id: u.org_id(),
            }))
        }
        #[cfg(not(feature = "postgres"))]
        {
            let _ = (app_id, user_id);
            Err(AuthHostError::unavailable("POSTGRES_REQUIRED", "PostgreSQL feature is required"))
        }
    }

    async fn create_user(&self, input: CreateUserInput) -> Result<AuthUserRecord, AuthHostError> {
        #[cfg(feature = "postgres")]
        {
            let u = repo::create_user(
                self.pool()?,
                &input.app_id,
                &input.email,
                input.password_hash.as_deref(),
                &input.status,
                input.verified,
                &input.default_roles,
                &[],
            )
            .await
            .map_err(|e| AuthHostError::new(500, "USER_CREATE_ERROR", e.to_string()))?;
            Ok(AuthUserRecord {
                id: u.id.to_string(),
                app_id: u.app_id.clone(),
                email: u.email.clone(),
                password_hash: u.password_hash.clone(),
                email_verified: u.is_verified(),
                status: u.status.clone(),
                is_locked: u.is_locked(),
                org_id: u.org_id(),
            })
        }
        #[cfg(not(feature = "postgres"))]
        {
            let _ = input;
            Err(AuthHostError::unavailable("POSTGRES_REQUIRED", "PostgreSQL feature is required"))
        }
    }

    async fn load_user_roles(&self, app_id: &str, user_id: &str, default_roles: &[String]) -> Result<(Vec<String>, Vec<String>), AuthHostError> {
        #[cfg(feature = "postgres")]
        {
            let rp = repo::load_user_roles(self.pool()?, app_id, user_id, default_roles)
                .await
                .map_err(|e| AuthHostError::internal(e.to_string()))?;
            Ok((rp.roles, rp.permissions))
        }
        #[cfg(not(feature = "postgres"))]
        {
            let _ = (app_id, user_id);
            Ok((default_roles.to_vec(), Vec::new()))
        }
    }

    async fn record_failed_login(&self, user_id: &str, max_attempts: u32, lockout_secs: u64) -> Result<(), AuthHostError> {
        #[cfg(feature = "postgres")]
        if let Ok(uid) = Uuid::parse_str(user_id) {
            let _ = repo::record_failed_login(self.pool()?, uid, max_attempts, lockout_secs).await;
        }
        Ok(())
    }

    async fn reset_failed_logins(&self, user_id: &str) -> Result<(), AuthHostError> {
        #[cfg(feature = "postgres")]
        if let Ok(uid) = Uuid::parse_str(user_id) {
            let _ = repo::reset_failed_logins(self.pool()?, uid).await;
        }
        Ok(())
    }

    async fn mark_email_verified(&self, user_id: &str) -> Result<(), AuthHostError> {
        #[cfg(feature = "postgres")]
        if let Ok(uid) = Uuid::parse_str(user_id) {
            let _ = repo::mark_email_verified(self.pool()?, uid).await;
        }
        Ok(())
    }

    async fn update_password(&self, user_id: &str, new_hash: &str) -> Result<(), AuthHostError> {
        #[cfg(feature = "postgres")]
        if let Ok(uid) = Uuid::parse_str(user_id) {
            repo::update_password(self.pool()?, uid, new_hash)
                .await
                .map_err(|e| AuthHostError::internal(e.to_string()))?;
        }
        Ok(())
    }

    async fn send_email(&self, app_id: &str, to: &str, subject: &str, html: &str, text: &str) -> Result<(), AuthHostError> {
        let cfg = self.mailer_cfg(app_id);
        let debug = self.debug_cfg();
        if debug.auth_enabled() {
            log::info!(
                "[DEBUG:auth] send_email: app='{}' to='{}' subject='{}' provider={:?} from='{}' api_key_configured={}",
                app_id,
                to,
                subject,
                cfg.provider,
                cfg.from_email,
                cfg.api_key.is_some()
            );
        }
        send_transactional_email_with_debug(&cfg, to, subject, html, text, debug.mailer_enabled())
            .await
            .map_err(|e| AuthHostError::internal(e))
    }

    async fn passkey_register_start(&self, app_id: &str, user_id: &str, email: &str) -> Result<serde_json::Value, AuthHostError> {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine;

        let policy = self.auth_cfg.resolve_for_app(if app_id.is_empty() { None } else { Some(app_id) });
        let rp_id = policy.passkeys.rp_id.clone().unwrap_or_else(|| "localhost".to_string());
        let rp_name = policy.passkeys.rp_name.clone().unwrap_or_else(|| self.mailer_cfg(app_id).app_name);
        let challenge = crate::auth_core::generate_opaque_token();
        let ch_key = format!("authn:webauthn:challenge:{}", crate::auth_core::sha256_hex(&challenge));
        let ch_val = serde_json::json!({
            "app_id": app_id,
            "user_id": user_id,
            "flow": "register",
            "challenge": challenge,
        })
        .to_string();
        self.storage()?
            .set(&ch_key, &ch_val, 300)
            .await
            .map_err(|e| AuthHostError::internal(e.to_string()))?;

        #[cfg(feature = "postgres")]
        let exclude: Vec<serde_json::Value> = if let Ok(uid) = Uuid::parse_str(user_id) {
            repo::list_user_passkeys(self.pool()?, app_id, uid)
                .await
                .unwrap_or_default()
                .into_iter()
                .map(|p| serde_json::json!({
                    "type": "public-key",
                    "id": URL_SAFE_NO_PAD.encode(&p.credential_id),
                }))
                .collect()
        } else {
            Vec::new()
        };
        #[cfg(not(feature = "postgres"))]
        let exclude: Vec<serde_json::Value> = Vec::new();

        Ok(serde_json::json!({
            "challenge": challenge,
            "rp": { "id": rp_id, "name": rp_name },
            "user": {
                "id": URL_SAFE_NO_PAD.encode(user_id.as_bytes()),
                "name": email,
                "displayName": email,
            },
            "pubKeyCredParams": [
                { "type": "public-key", "alg": -7 },
                { "type": "public-key", "alg": -8 },
                { "type": "public-key", "alg": -257 }
            ],
            "timeout": 300000,
            "attestation": "none",
            "excludeCredentials": exclude,
            "authenticatorSelection": {
                "residentKey": "preferred",
                "userVerification": policy.passkeys.user_verification,
            }
        }))
    }

    async fn passkey_register_finish(&self, app_id: &str, user_id: &str, payload: &serde_json::Value) -> Result<serde_json::Value, AuthHostError> {
        #[cfg(not(feature = "postgres"))]
        {
            let _ = (app_id, user_id, payload);
            return Err(AuthHostError::unavailable("POSTGRES_REQUIRED", "PostgreSQL required for passkeys"));
        }
        #[cfg(feature = "postgres")]
        {
            let challenge = payload.get("challenge").and_then(|v| v.as_str()).unwrap_or("");
            let client_data_b64 = payload
                .pointer("/response/clientDataJSON")
                .or_else(|| payload.get("clientDataJSON"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| AuthHostError::new(400, "INVALID_PAYLOAD", "Missing clientDataJSON"))?;
            let att_obj_b64 = payload
                .pointer("/response/attestationObject")
                .or_else(|| payload.get("attestationObject"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| AuthHostError::new(400, "INVALID_PAYLOAD", "Missing attestationObject"))?;

            let ch_key = format!("authn:webauthn:challenge:{}", crate::auth_core::sha256_hex(challenge));
            let Some(raw_ch) = self.storage()?.get_del(&ch_key).await.map_err(|e| AuthHostError::internal(e.to_string()))? else {
                return Err(AuthHostError::new(401, "INVALID_OR_EXPIRED_CHALLENGE", "WebAuthn challenge invalid or expired"));
            };
            let ch_json: serde_json::Value = serde_json::from_str(&raw_ch).map_err(|e| AuthHostError::internal(e.to_string()))?;
            if ch_json.get("flow").and_then(|v| v.as_str()) != Some("register")
                || ch_json.get("app_id").and_then(|v| v.as_str()) != Some(app_id)
                || ch_json.get("user_id").and_then(|v| v.as_str()) != Some(user_id)
            {
                return Err(AuthHostError::new(401, "CHALLENGE_MISMATCH", "Challenge does not match registration session"));
            }

            let policy = self.auth_cfg.resolve_for_app(if app_id.is_empty() { None } else { Some(app_id) });
            let rp_id = policy.passkeys.rp_id.clone().unwrap_or_else(|| "localhost".to_string());
            let require_uv = policy.passkeys.user_verification.eq_ignore_ascii_case("required");

            let verified = crate::auth_core::passkeys::verify_registration(
                client_data_b64,
                att_obj_b64,
                challenge,
                &rp_id,
                &policy.passkeys.allowed_origins,
                require_uv,
            )
            .map_err(|e| AuthHostError::new(400, "WEBAUTHN_VERIFY_FAILED", e.to_string()))?;

            let uid = Uuid::parse_str(user_id).map_err(|_| AuthHostError::new(400, "INVALID_USER_ID", "Invalid UUID"))?;
            let transports: Vec<String> = payload
                .pointer("/response/transports")
                .or_else(|| payload.get("transports"))
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|s| s.as_str().map(|x| x.to_string())).collect())
                .unwrap_or_default();
            let device_name = payload.get("device_name").and_then(|v| v.as_str());

            let pk_id = repo::insert_passkey(
                self.pool()?,
                uid,
                app_id,
                &verified.credential_id,
                &verified.public_key_cose,
                verified.sign_count,
                &transports,
                Some(&verified.aaguid),
                device_name,
                verified.backup_eligible,
                verified.backup_state,
            )
            .await
            .map_err(|e| AuthHostError::internal(e.to_string()))?;

            Ok(serde_json::json!({
                "status": "PASSKEY_REGISTERED",
                "id": pk_id.to_string(),
                "aaguid": verified.aaguid,
                "backup_eligible": verified.backup_eligible,
            }))
        }
    }

    async fn passkey_login_start(&self, app_id: &str, email: Option<&str>) -> Result<serde_json::Value, AuthHostError> {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine;

        let policy = self.auth_cfg.resolve_for_app(if app_id.is_empty() { None } else { Some(app_id) });
        let rp_id = policy.passkeys.rp_id.clone().unwrap_or_else(|| "localhost".to_string());
        let challenge = crate::auth_core::generate_opaque_token();
        let ch_key = format!("authn:webauthn:challenge:{}", crate::auth_core::sha256_hex(&challenge));
        let ch_val = serde_json::json!({
            "app_id": app_id,
            "flow": "login",
            "challenge": challenge,
        })
        .to_string();
        self.storage()?
            .set(&ch_key, &ch_val, 300)
            .await
            .map_err(|e| AuthHostError::internal(e.to_string()))?;

        #[cfg(feature = "postgres")]
        let allow_credentials: Vec<serde_json::Value> = if let Some(em) = email {
            if let Ok(Some(user)) = repo::find_user_by_email(self.pool()?, app_id, em).await {
                repo::list_user_passkeys(self.pool()?, app_id, user.id)
                    .await
                    .unwrap_or_default()
                    .into_iter()
                    .map(|p| serde_json::json!({
                        "type": "public-key",
                        "id": URL_SAFE_NO_PAD.encode(&p.credential_id),
                        "transports": p.transports,
                    }))
                    .collect()
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };
        #[cfg(not(feature = "postgres"))]
        let allow_credentials: Vec<serde_json::Value> = {
            let _ = email;
            Vec::new()
        };

        Ok(serde_json::json!({
            "challenge": challenge,
            "rpId": rp_id,
            "timeout": 300000,
            "userVerification": policy.passkeys.user_verification,
            "allowCredentials": allow_credentials,
        }))
    }

    async fn passkey_login_finish(&self, app_id: &str, payload: &serde_json::Value) -> Result<AuthUserRecord, AuthHostError> {
        #[cfg(not(feature = "postgres"))]
        {
            let _ = (app_id, payload);
            return Err(AuthHostError::unavailable("POSTGRES_REQUIRED", "PostgreSQL required for passkeys"));
        }
        #[cfg(feature = "postgres")]
        {
            let challenge = payload.get("challenge").and_then(|v| v.as_str()).unwrap_or("");
            let cred_id_b64 = payload
                .get("rawId")
                .or_else(|| payload.get("id"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| AuthHostError::new(400, "INVALID_PAYLOAD", "Missing credential id"))?;
            let client_data_b64 = payload
                .pointer("/response/clientDataJSON")
                .or_else(|| payload.get("clientDataJSON"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| AuthHostError::new(400, "INVALID_PAYLOAD", "Missing clientDataJSON"))?;
            let auth_data_b64 = payload
                .pointer("/response/authenticatorData")
                .or_else(|| payload.get("authenticatorData"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| AuthHostError::new(400, "INVALID_PAYLOAD", "Missing authenticatorData"))?;
            let sig_b64 = payload
                .pointer("/response/signature")
                .or_else(|| payload.get("signature"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| AuthHostError::new(400, "INVALID_PAYLOAD", "Missing signature"))?;

            let ch_key = format!("authn:webauthn:challenge:{}", crate::auth_core::sha256_hex(challenge));
            let Some(raw_ch) = self.storage()?.get_del(&ch_key).await.map_err(|e| AuthHostError::internal(e.to_string()))? else {
                return Err(AuthHostError::new(401, "INVALID_OR_EXPIRED_CHALLENGE", "WebAuthn challenge invalid or expired"));
            };
            let ch_json: serde_json::Value = serde_json::from_str(&raw_ch).map_err(|e| AuthHostError::internal(e.to_string()))?;
            if ch_json.get("flow").and_then(|v| v.as_str()) != Some("login")
                || ch_json.get("app_id").and_then(|v| v.as_str()) != Some(app_id)
            {
                return Err(AuthHostError::new(401, "CHALLENGE_MISMATCH", "Challenge does not match login app"));
            }

            let cred_id = crate::auth_core::passkeys::decode_b64url(cred_id_b64)
                .map_err(|e| AuthHostError::new(400, "INVALID_CREDENTIAL_ID", e.to_string()))?;

            let Some(pk) = repo::find_passkey_by_credential_id(self.pool()?, app_id, &cred_id)
                .await
                .map_err(|e| AuthHostError::internal(e.to_string()))?
            else {
                return Err(AuthHostError::new(401, "INVALID_CREDENTIALS", "Unknown passkey credential"));
            };

            let policy = self.auth_cfg.resolve_for_app(if app_id.is_empty() { None } else { Some(app_id) });
            let rp_id = policy.passkeys.rp_id.clone().unwrap_or_else(|| "localhost".to_string());
            let require_uv = policy.passkeys.user_verification.eq_ignore_ascii_case("required");

            let verified = crate::auth_core::passkeys::verify_assertion(
                client_data_b64,
                auth_data_b64,
                sig_b64,
                &pk.public_key_cose,
                pk.sign_count as u32,
                pk.backup_eligible,
                challenge,
                &rp_id,
                &policy.passkeys.allowed_origins,
                require_uv,
            )
            .map_err(|e| AuthHostError::new(401, "WEBAUTHN_ASSERTION_FAILED", e.to_string()))?;

            let _ = repo::update_passkey_usage(self.pool()?, pk.id, verified.new_sign_count, verified.backup_state).await;

            let Some(user) = repo::find_user_by_id(self.pool()?, app_id, pk.user_id)
                .await
                .map_err(|e| AuthHostError::internal(e.to_string()))?
            else {
                return Err(AuthHostError::new(401, "INVALID_CREDENTIALS", "Account not found"));
            };

            Ok(AuthUserRecord {
                id: user.id.to_string(),
                app_id: user.app_id.clone(),
                email: user.email.clone(),
                password_hash: user.password_hash.clone(),
                email_verified: user.is_verified(),
                status: user.status.clone(),
                is_locked: user.is_locked(),
                org_id: user.org_id(),
            })
        }
    }

    async fn passkey_list(&self, app_id: &str, user_id: &str) -> Result<serde_json::Value, AuthHostError> {
        #[cfg(not(feature = "postgres"))]
        {
            let _ = (app_id, user_id);
            return Err(AuthHostError::unavailable("POSTGRES_REQUIRED", "PostgreSQL required for passkeys"));
        }
        #[cfg(feature = "postgres")]
        {
            let uid = Uuid::parse_str(user_id).map_err(|_| AuthHostError::new(400, "INVALID_USER_ID", "Invalid UUID"))?;
            let list = repo::list_user_passkeys(self.pool()?, app_id, uid)
                .await
                .map_err(|e| AuthHostError::internal(e.to_string()))?;
            let items: Vec<serde_json::Value> = list
                .into_iter()
                .map(|p| serde_json::json!({
                    "id": p.id.to_string(),
                    "device_name": p.device_name,
                    "aaguid": p.aaguid,
                    "transports": p.transports,
                    "backup_eligible": p.backup_eligible,
                    "backup_state": p.backup_state,
                    "created_at": p.created_at.to_rfc3339(),
                    "last_used_at": p.last_used_at.map(|t| t.to_rfc3339()),
                }))
                .collect();
            Ok(serde_json::json!({ "passkeys": items }))
        }
    }

    async fn passkey_delete(&self, app_id: &str, user_id: &str, passkey_id: &str) -> Result<bool, AuthHostError> {
        #[cfg(not(feature = "postgres"))]
        {
            let _ = (app_id, user_id, passkey_id);
            return Err(AuthHostError::unavailable("POSTGRES_REQUIRED", "PostgreSQL required for passkeys"));
        }
        #[cfg(feature = "postgres")]
        {
            let uid = Uuid::parse_str(user_id).map_err(|_| AuthHostError::new(400, "INVALID_USER_ID", "Invalid UUID"))?;
            let pk_id = Uuid::parse_str(passkey_id).map_err(|_| AuthHostError::new(400, "INVALID_PASSKEY_ID", "Invalid UUID"))?;
            repo::delete_user_passkey(self.pool()?, app_id, uid, pk_id)
                .await
                .map_err(|e| AuthHostError::internal(e.to_string()))
        }
    }
}

/// Entrypoint invoked by `WasmHost::dispatch_builtin("authn", ...)` when no `.wasm` override is loaded.
#[allow(clippy::too_many_arguments)]
pub async fn handle_authn_http(
    method: &str,
    relative_path: &str,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    internal_storage: Option<&Arc<dyn FluxStorage>>,
    db_registry: Option<&Arc<DatabaseRegistry>>,
    dynamic_state: Option<&Arc<arc_swap::ArcSwap<DynamicChassisState>>>,
    key_manager: &KeyManager,
) -> AuthnHttpResponse {
    let auth_cfg = if let Some(ds) = dynamic_state {
        ds.load().config.auth.clone()
    } else {
        AuthConfig::default()
    };

    let host = RuntimeAuthHost {
        auth_cfg,
        internal_storage,
        #[cfg(feature = "postgres")]
        pg_pool: db_registry.and_then(|r| r.default_pg_pool()),
        dynamic_state,
        key_manager,
    };

    let debug_auth = host.debug_cfg().auth_enabled();
    if debug_auth {
        log::info!("[DEBUG:auth] Handling authn HTTP request: {} {}", method, relative_path);
    }
    let resp = fluxcell_authn::handlers::handle_http(&host, method, relative_path, headers, body).await;
    if debug_auth {
        log::info!(
            "[DEBUG:auth] Completed authn HTTP request: {} {} -> status={}",
            method,
            relative_path,
            resp.0
        );
    }
    resp
}
