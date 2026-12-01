//! Decoupled `AuthHost` Capability Trait
//!
//! Represents the privileged host capabilities (native Argon2id, JWT/JWKS signing,
//! `internal-storage` / KV primitives, PostgreSQL user/role queries, and outbound mailer)
//! so `fluxcell-authn` stays 100% decoupled from `runtime` internals and unit-testable
//! in isolation with a mock host.

use crate::dto::{AccessTokenClaims, AuthPolicySnapshot};
use crate::templates::{EmailBranding, OtpPurpose};

#[derive(Debug, Clone)]
pub struct AuthHostError {
    pub status: u16,
    pub code: String,
    pub message: String,
}

impl AuthHostError {
    pub fn new(status: u16, code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            status,
            code: code.into(),
            message: message.into(),
        }
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(500, "INTERNAL_ERROR", message)
    }

    pub fn unavailable(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(503, code, message)
    }
}

#[derive(Debug, Clone)]
pub struct AuthUserRecord {
    pub id: String,
    pub app_id: String,
    pub email: String,
    pub password_hash: Option<String>,
    pub email_verified: bool,
    pub status: String,
    pub is_locked: bool,
    pub org_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CreateUserInput {
    pub app_id: String,
    pub email: String,
    pub password_hash: Option<String>,
    pub status: String,
    pub verified: bool,
    pub default_roles: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct RateLimitDecision {
    pub allowed: bool,
    pub retry_after_secs: u64,
}

#[derive(Debug, Clone)]
pub struct IssuedOtp {
    pub token: String,
    pub code: String,
    pub ttl_secs: u64,
}

#[derive(Debug, Clone)]
pub struct OtpRecord {
    pub app_id: String,
    pub user_id: Option<String>,
    pub email: String,
    pub purpose: OtpPurpose,
}

#[derive(Debug, Clone)]
pub struct CreatedSession {
    pub session_id: String,
    pub family_id: String,
    pub refresh_token: String,
}

#[derive(Debug, Clone)]
pub enum RefreshOutcome {
    Rotated {
        session_id: String,
        user_id: String,
        new_refresh_token: String,
    },
    Invalid,
    ReusedCompromised,
}

#[async_trait::async_trait]
pub trait AuthHost: Send + Sync {
    fn is_known_app(&self, app_id: &str) -> bool;
    fn resolve_policy(&self, app_id: Option<&str>) -> AuthPolicySnapshot;
    fn default_base_url(&self) -> String;
    fn app_branding(&self, app_id: &str) -> EmailBranding;
    fn now_unix_secs(&self) -> u64;

    // Privileged crypto (Argon2id + JWT/JWKS)
    async fn hash_password(&self, password: String) -> Result<String, AuthHostError>;
    async fn verify_password_ct(
        &self,
        password: String,
        stored_hash: Option<String>,
    ) -> Result<bool, AuthHostError>;
    async fn mint_jwt(
        &self,
        app_id: &str,
        claims: &AccessTokenClaims,
    ) -> Result<String, AuthHostError>;
    async fn verify_jwt(
        &self,
        app_id: &str,
        token: &str,
    ) -> Result<AccessTokenClaims, AuthHostError>;
    async fn get_jwks(&self, app_id: &str) -> serde_json::Value;

    // Ephemeral state (rate-limits, OTPs, refresh sessions)
    async fn check_rate_limit(
        &self,
        scope: &str,
        app_id: &str,
        subject: &str,
        limit: u64,
        window_secs: u64,
    ) -> Result<RateLimitDecision, AuthHostError>;
    async fn issue_otp(
        &self,
        app_id: &str,
        user_id: Option<String>,
        email: &str,
        purpose: OtpPurpose,
        redirect_uri: Option<String>,
        ttl_secs: u64,
    ) -> Result<IssuedOtp, AuthHostError>;
    async fn redeem_otp_token(
        &self,
        app_id: &str,
        purpose: OtpPurpose,
        token: &str,
    ) -> Result<Option<OtpRecord>, AuthHostError>;
    async fn redeem_otp_code(
        &self,
        app_id: &str,
        purpose: OtpPurpose,
        email: &str,
        code: &str,
        ttl_secs: u64,
    ) -> Result<Option<OtpRecord>, AuthHostError>;
    async fn create_session(
        &self,
        app_id: &str,
        user_id: &str,
        ttl_secs: u64,
        ip: Option<String>,
        user_agent: Option<String>,
    ) -> Result<CreatedSession, AuthHostError>;
    async fn rotate_refresh(
        &self,
        app_id: &str,
        token: &str,
        ttl_secs: u64,
    ) -> Result<RefreshOutcome, AuthHostError>;
    async fn revoke_refresh(&self, app_id: &str, token: &str) -> Result<(), AuthHostError>;
    async fn revoke_all_sessions(&self, app_id: &str, user_id: &str) -> Result<usize, AuthHostError>;

    // Durable PostgreSQL identity & RBAC
    async fn find_user_by_email(
        &self,
        app_id: &str,
        email: &str,
    ) -> Result<Option<AuthUserRecord>, AuthHostError>;
    async fn find_user_by_id(
        &self,
        app_id: &str,
        user_id: &str,
    ) -> Result<Option<AuthUserRecord>, AuthHostError>;
    async fn create_user(&self, input: CreateUserInput) -> Result<AuthUserRecord, AuthHostError>;
    async fn load_user_roles(
        &self,
        app_id: &str,
        user_id: &str,
        default_roles: &[String],
    ) -> Result<(Vec<String>, Vec<String>), AuthHostError>;
    async fn record_failed_login(
        &self,
        user_id: &str,
        max_attempts: u32,
        lockout_secs: u64,
    ) -> Result<(), AuthHostError>;
    async fn reset_failed_logins(&self, user_id: &str) -> Result<(), AuthHostError>;
    async fn mark_email_verified(&self, user_id: &str) -> Result<(), AuthHostError>;
    async fn update_password(&self, user_id: &str, new_hash: &str) -> Result<(), AuthHostError>;

    // Outbound mailer
    async fn send_email(
        &self,
        app_id: &str,
        to: &str,
        subject: &str,
        html: &str,
        text: &str,
    ) -> Result<(), AuthHostError>;

    // WebAuthn / Passkeys (iPhone Face ID / MacBook Touch ID / iCloud Keychain)
    async fn passkey_register_start(
        &self,
        _app_id: &str,
        _user_id: &str,
        _email: &str,
    ) -> Result<serde_json::Value, AuthHostError> {
        Err(AuthHostError::new(501, "PASSKEYS_NOT_SUPPORTED", "Passkeys are not enabled on this host"))
    }

    async fn passkey_register_finish(
        &self,
        _app_id: &str,
        _user_id: &str,
        _payload: &serde_json::Value,
    ) -> Result<serde_json::Value, AuthHostError> {
        Err(AuthHostError::new(501, "PASSKEYS_NOT_SUPPORTED", "Passkeys are not enabled on this host"))
    }

    async fn passkey_login_start(
        &self,
        _app_id: &str,
        _email: Option<&str>,
    ) -> Result<serde_json::Value, AuthHostError> {
        Err(AuthHostError::new(501, "PASSKEYS_NOT_SUPPORTED", "Passkeys are not enabled on this host"))
    }

    async fn passkey_login_finish(
        &self,
        _app_id: &str,
        _payload: &serde_json::Value,
    ) -> Result<AuthUserRecord, AuthHostError> {
        Err(AuthHostError::new(501, "PASSKEYS_NOT_SUPPORTED", "Passkeys are not enabled on this host"))
    }

    async fn passkey_list(
        &self,
        _app_id: &str,
        _user_id: &str,
    ) -> Result<serde_json::Value, AuthHostError> {
        Err(AuthHostError::new(501, "PASSKEYS_NOT_SUPPORTED", "Passkeys are not enabled on this host"))
    }

    async fn passkey_delete(
        &self,
        _app_id: &str,
        _user_id: &str,
        _passkey_id: &str,
    ) -> Result<bool, AuthHostError> {
        Err(AuthHostError::new(501, "PASSKEYS_NOT_SUPPORTED", "Passkeys are not enabled on this host"))
    }
}
