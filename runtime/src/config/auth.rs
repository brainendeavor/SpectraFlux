use serde::{Deserialize, Serialize};
use std::collections::HashMap;

fn default_magic_link_ttl_secs() -> u64 {
    900 // 15 minutes
}

fn default_session_ttl_secs() -> u64 {
    86_400 // 24 hours
}

fn default_access_ttl_secs() -> u64 {
    900 // 15 minutes
}

fn default_refresh_ttl_secs() -> u64 {
    2_592_000 // 30 days
}

fn default_password_min_length() -> usize {
    12
}

fn default_password_max_length() -> usize {
    128
}

fn default_max_failed_logins() -> u32 {
    5
}

fn default_lockout_duration_secs() -> u64 {
    900 // 15 minutes
}

fn default_cookie_name() -> String {
    "spectra_refresh".to_string()
}

fn default_cookie_same_site() -> String {
    "Lax".to_string()
}

fn default_signing_alg() -> String {
    "RS256".to_string()
}

fn default_true_bool() -> bool {
    true
}

/// Signup policy mode for an app
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SignupMode {
    #[default]
    Open,
    InviteOnly,
    Disabled,
}

/// Token delivery mode for login / refresh / magic-link responses
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TokenDeliveryMode {
    #[default]
    Json,
    Cookie,
    Dual,
}

/// JWT signing configuration (global or per-app override)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthSigningConfig {
    #[serde(default = "default_signing_alg")]
    pub alg: String,
    #[serde(default)]
    pub issuer: Option<String>,
    #[serde(default)]
    pub audience: Option<String>,
    #[serde(default)]
    pub private_key_env: Option<String>,
    #[serde(default)]
    pub hs256_secret_env: Option<String>,
}

impl Default for AuthSigningConfig {
    fn default() -> Self {
        Self {
            alg: default_signing_alg(),
            issuer: None,
            audience: None,
            private_key_env: None,
            hs256_secret_env: None,
        }
    }
}

/// Per-app signing override (all fields optional)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct AuthSigningOverride {
    #[serde(default)]
    pub alg: Option<String>,
    #[serde(default)]
    pub issuer: Option<String>,
    #[serde(default)]
    pub audience: Option<String>,
    #[serde(default)]
    pub private_key_env: Option<String>,
    #[serde(default)]
    pub hs256_secret_env: Option<String>,
}

fn default_passkey_uv() -> String {
    "preferred".to_string()
}

/// WebAuthn / Passkey Relying Party configuration (global or per-app)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub rp_id: Option<String>,
    #[serde(default)]
    pub rp_name: Option<String>,
    #[serde(default)]
    pub allowed_origins: Vec<String>,
    #[serde(default = "default_passkey_uv")]
    pub user_verification: String,
}

impl Default for PasskeyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            rp_id: None,
            rp_name: None,
            allowed_origins: Vec::new(),
            user_verification: default_passkey_uv(),
        }
    }
}

/// Per-app WebAuthn / Passkey override
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct PasskeyOverride {
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub rp_id: Option<String>,
    #[serde(default)]
    pub rp_name: Option<String>,
    #[serde(default)]
    pub allowed_origins: Option<Vec<String>>,
    #[serde(default)]
    pub user_verification: Option<String>,
}

/// App-specific authentication policy overrides (mirrors `[mailer.apps.<app_id>]`)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct AuthAppConfig {
    #[serde(default)]
    pub signup_mode: Option<SignupMode>,
    #[serde(default)]
    pub require_email_verification: Option<bool>,
    #[serde(default)]
    pub allow_password_login: Option<bool>,
    #[serde(default)]
    pub allow_magic_link_login: Option<bool>,
    #[serde(default, alias = "otp_ttl_secs")]
    pub magic_link_ttl_secs: Option<u64>,
    #[serde(default)]
    pub session_ttl_secs: Option<u64>,
    #[serde(default)]
    pub access_ttl_secs: Option<u64>,
    #[serde(default)]
    pub refresh_ttl_secs: Option<u64>,
    #[serde(default, alias = "allowed_email_domains")]
    pub allowed_domains: Option<Vec<String>>,
    #[serde(default, alias = "blocked_email_domains")]
    pub blocked_domains: Option<Vec<String>>,
    #[serde(default)]
    pub password_min_length: Option<usize>,
    #[serde(default)]
    pub password_max_length: Option<usize>,
    #[serde(default)]
    pub default_roles: Option<Vec<String>>,
    #[serde(default)]
    pub allowed_roles: Option<Vec<String>>,
    #[serde(default)]
    pub role_permissions: Option<HashMap<String, Vec<String>>>,
    #[serde(default)]
    pub delivery_mode: Option<TokenDeliveryMode>,
    #[serde(default)]
    pub cookie_name: Option<String>,
    #[serde(default)]
    pub cookie_same_site: Option<String>,
    #[serde(default)]
    pub cookie_secure: Option<bool>,
    #[serde(default)]
    pub cookie_domain: Option<String>,
    #[serde(default)]
    pub max_failed_logins: Option<u32>,
    #[serde(default)]
    pub lockout_duration_secs: Option<u64>,
    #[serde(default)]
    pub signing: Option<AuthSigningOverride>,
    #[serde(default)]
    pub passkeys: Option<PasskeyOverride>,
}

/// Backwards-compatible alias for `AuthAppConfig`
pub type AuthTenantConfig = AuthAppConfig;

/// Resolved authentication policy for a specific app (or global default)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedAuthPolicy {
    pub app_id: String,
    pub signup_mode: SignupMode,
    pub require_email_verification: bool,
    pub allow_password_login: bool,
    pub allow_magic_link_login: bool,
    pub magic_link_ttl_secs: u64,
    pub session_ttl_secs: u64,
    pub access_ttl_secs: u64,
    pub refresh_ttl_secs: u64,
    pub allowed_domains: Vec<String>,
    pub blocked_domains: Vec<String>,
    pub password_min_length: usize,
    pub password_max_length: usize,
    pub default_roles: Vec<String>,
    pub allowed_roles: Vec<String>,
    pub role_permissions: HashMap<String, Vec<String>>,
    pub delivery_mode: TokenDeliveryMode,
    pub cookie_name: String,
    pub cookie_same_site: String,
    pub cookie_secure: bool,
    pub cookie_domain: Option<String>,
    pub max_failed_logins: u32,
    pub lockout_duration_secs: u64,
    pub signing: AuthSigningConfig,
    pub passkeys: PasskeyConfig,
}

impl ResolvedAuthPolicy {
    /// Validate basic email syntax and (if configured) domain allowlist/blocklist.
    pub fn validate_email(&self, email: &str) -> std::result::Result<(), &'static str> {
        let trimmed = email.trim();
        if trimmed.is_empty() || trimmed.len() > 254 {
            return Err("Email address is empty or exceeds maximum length");
        }
        if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err("Email address contains invalid whitespace or control characters");
        }
        let mut parts = trimmed.split('@');
        let local = parts.next().unwrap_or("");
        let domain = parts.next().unwrap_or("");
        if local.is_empty() || domain.is_empty() || parts.next().is_some() {
            return Err("Email address must contain a single '@' separating local and domain parts");
        }
        if !domain.contains('.') || domain.starts_with('.') || domain.ends_with('.') {
            return Err("Email domain must contain a valid dot-separated hostname");
        }
        let domain_lower = domain.to_ascii_lowercase();
        if self.blocked_domains.iter().any(|blocked| {
            let b = blocked.trim().trim_start_matches('@').to_ascii_lowercase();
            !b.is_empty() && domain_lower == b
        }) {
            return Err("Email domain is blocked by policy for this app");
        }
        if !self.allowed_domains.is_empty() {
            let permitted = self.allowed_domains.iter().any(|allowed| {
                let a = allowed.trim().trim_start_matches('@').to_ascii_lowercase();
                !a.is_empty() && domain_lower == a
            });
            if !permitted {
                return Err("Email domain is not in the allowed_domains policy for this app");
            }
        }
        Ok(())
    }

    /// Validate password length policy.
    pub fn validate_password(&self, password: &str) -> std::result::Result<(), String> {
        let len = password.chars().count();
        if len < self.password_min_length {
            return Err(format!(
                "Password must be at least {} characters",
                self.password_min_length
            ));
        }
        if len > self.password_max_length {
            return Err(format!(
                "Password must not exceed {} characters",
                self.password_max_length
            ));
        }
        Ok(())
    }
}

/// Global authentication configuration section with per-app overrides
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthConfig {
    #[serde(default)]
    pub signup_mode: SignupMode,
    #[serde(default = "default_true_bool")]
    pub require_email_verification: bool,
    #[serde(default = "default_true_bool")]
    pub allow_password_login: bool,
    #[serde(default = "default_true_bool")]
    pub allow_magic_link_login: bool,
    #[serde(default = "default_magic_link_ttl_secs", alias = "otp_ttl_secs")]
    pub magic_link_ttl_secs: u64,
    #[serde(default = "default_session_ttl_secs")]
    pub session_ttl_secs: u64,
    #[serde(default = "default_access_ttl_secs")]
    pub access_ttl_secs: u64,
    #[serde(default = "default_refresh_ttl_secs")]
    pub refresh_ttl_secs: u64,
    #[serde(default, alias = "allowed_email_domains")]
    pub allowed_domains: Vec<String>,
    #[serde(default, alias = "blocked_email_domains")]
    pub blocked_domains: Vec<String>,
    #[serde(default = "default_password_min_length")]
    pub password_min_length: usize,
    #[serde(default = "default_password_max_length")]
    pub password_max_length: usize,
    #[serde(default)]
    pub default_roles: Vec<String>,
    #[serde(default)]
    pub allowed_roles: Vec<String>,
    #[serde(default)]
    pub role_permissions: HashMap<String, Vec<String>>,
    #[serde(default)]
    pub delivery_mode: TokenDeliveryMode,
    #[serde(default = "default_cookie_name")]
    pub cookie_name: String,
    #[serde(default = "default_cookie_same_site")]
    pub cookie_same_site: String,
    #[serde(default = "default_true_bool")]
    pub cookie_secure: bool,
    #[serde(default)]
    pub cookie_domain: Option<String>,
    #[serde(default = "default_max_failed_logins")]
    pub max_failed_logins: u32,
    #[serde(default = "default_lockout_duration_secs")]
    pub lockout_duration_secs: u64,
    #[serde(default)]
    pub signing: AuthSigningConfig,
    #[serde(default)]
    pub passkeys: PasskeyConfig,
    #[serde(default, alias = "tenants")]
    pub apps: HashMap<String, AuthAppConfig>,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            signup_mode: SignupMode::default(),
            require_email_verification: true,
            allow_password_login: true,
            allow_magic_link_login: true,
            magic_link_ttl_secs: default_magic_link_ttl_secs(),
            session_ttl_secs: default_session_ttl_secs(),
            access_ttl_secs: default_access_ttl_secs(),
            refresh_ttl_secs: default_refresh_ttl_secs(),
            allowed_domains: Vec::new(),
            blocked_domains: Vec::new(),
            password_min_length: default_password_min_length(),
            password_max_length: default_password_max_length(),
            default_roles: Vec::new(),
            allowed_roles: Vec::new(),
            role_permissions: HashMap::new(),
            delivery_mode: TokenDeliveryMode::default(),
            cookie_name: default_cookie_name(),
            cookie_same_site: default_cookie_same_site(),
            cookie_secure: true,
            cookie_domain: None,
            max_failed_logins: default_max_failed_logins(),
            lockout_duration_secs: default_lockout_duration_secs(),
            signing: AuthSigningConfig::default(),
            passkeys: PasskeyConfig::default(),
            apps: HashMap::new(),
        }
    }
}

impl AuthConfig {
    /// Checks whether an explicitly requested app_id is known (or if no apps are registered / global mode).
    pub fn is_known_app(&self, app_id: &str) -> bool {
        let key = app_id.trim();
        if key.is_empty() || self.apps.is_empty() {
            return true;
        }
        self.apps.contains_key(key)
            || self
                .apps
                .keys()
                .any(|k| k.eq_ignore_ascii_case(key))
    }

    pub fn resolve_for_app(&self, app_id: Option<&str>) -> ResolvedAuthPolicy {
        let resolved_app_id = app_id
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_default();

        let override_cfg = if resolved_app_id.is_empty() {
            None
        } else {
            self.apps.get(&resolved_app_id).or_else(|| {
                let lower = resolved_app_id.to_ascii_lowercase();
                self.apps
                    .iter()
                    .find(|(k, _)| k.to_ascii_lowercase() == lower)
                    .map(|(_, v)| v)
            })
        };

        let mut signing = self.signing.clone();
        if let Some(ov_sig) = override_cfg.and_then(|ov| ov.signing.as_ref()) {
            if let Some(ref alg) = ov_sig.alg {
                signing.alg = alg.clone();
            }
            if ov_sig.issuer.is_some() {
                signing.issuer = ov_sig.issuer.clone();
            }
            if ov_sig.audience.is_some() {
                signing.audience = ov_sig.audience.clone();
            }
            if ov_sig.private_key_env.is_some() {
                signing.private_key_env = ov_sig.private_key_env.clone();
            }
            if ov_sig.hs256_secret_env.is_some() {
                signing.hs256_secret_env = ov_sig.hs256_secret_env.clone();
            }
        }

        let mut passkeys = self.passkeys.clone();
        if let Some(ov_pk) = override_cfg.and_then(|ov| ov.passkeys.as_ref()) {
            if let Some(en) = ov_pk.enabled {
                passkeys.enabled = en;
            }
            if ov_pk.rp_id.is_some() {
                passkeys.rp_id = ov_pk.rp_id.clone();
            }
            if ov_pk.rp_name.is_some() {
                passkeys.rp_name = ov_pk.rp_name.clone();
            }
            if let Some(ref origins) = ov_pk.allowed_origins {
                passkeys.allowed_origins = origins.clone();
            }
            if let Some(ref uv) = ov_pk.user_verification {
                passkeys.user_verification = uv.clone();
            }
        }

        match override_cfg {
            Some(ov) => ResolvedAuthPolicy {
                app_id: resolved_app_id,
                signup_mode: ov.signup_mode.unwrap_or(self.signup_mode),
                require_email_verification: ov
                    .require_email_verification
                    .unwrap_or(self.require_email_verification),
                allow_password_login: ov.allow_password_login.unwrap_or(self.allow_password_login),
                allow_magic_link_login: ov
                    .allow_magic_link_login
                    .unwrap_or(self.allow_magic_link_login),
                magic_link_ttl_secs: ov.magic_link_ttl_secs.unwrap_or(self.magic_link_ttl_secs).max(1),
                session_ttl_secs: ov.session_ttl_secs.unwrap_or(self.session_ttl_secs).max(1),
                access_ttl_secs: ov.access_ttl_secs.unwrap_or(self.access_ttl_secs).max(1),
                refresh_ttl_secs: ov.refresh_ttl_secs.unwrap_or(self.refresh_ttl_secs).max(1),
                allowed_domains: ov
                    .allowed_domains
                    .clone()
                    .unwrap_or_else(|| self.allowed_domains.clone()),
                blocked_domains: ov
                    .blocked_domains
                    .clone()
                    .unwrap_or_else(|| self.blocked_domains.clone()),
                password_min_length: ov
                    .password_min_length
                    .unwrap_or(self.password_min_length)
                    .max(8),
                password_max_length: ov
                    .password_max_length
                    .unwrap_or(self.password_max_length)
                    .max(16),
                default_roles: ov
                    .default_roles
                    .clone()
                    .unwrap_or_else(|| self.default_roles.clone()),
                allowed_roles: ov
                    .allowed_roles
                    .clone()
                    .unwrap_or_else(|| self.allowed_roles.clone()),
                role_permissions: ov
                    .role_permissions
                    .clone()
                    .unwrap_or_else(|| self.role_permissions.clone()),
                delivery_mode: ov.delivery_mode.unwrap_or(self.delivery_mode),
                cookie_name: ov
                    .cookie_name
                    .clone()
                    .unwrap_or_else(|| self.cookie_name.clone()),
                cookie_same_site: ov
                    .cookie_same_site
                    .clone()
                    .unwrap_or_else(|| self.cookie_same_site.clone()),
                cookie_secure: ov.cookie_secure.unwrap_or(self.cookie_secure),
                cookie_domain: ov.cookie_domain.clone().or_else(|| self.cookie_domain.clone()),
                max_failed_logins: ov.max_failed_logins.unwrap_or(self.max_failed_logins).max(1),
                lockout_duration_secs: ov
                    .lockout_duration_secs
                    .unwrap_or(self.lockout_duration_secs)
                    .max(1),
                signing,
                passkeys,
            },
            None => ResolvedAuthPolicy {
                app_id: resolved_app_id,
                signup_mode: self.signup_mode,
                require_email_verification: self.require_email_verification,
                allow_password_login: self.allow_password_login,
                allow_magic_link_login: self.allow_magic_link_login,
                magic_link_ttl_secs: self.magic_link_ttl_secs.max(1),
                session_ttl_secs: self.session_ttl_secs.max(1),
                access_ttl_secs: self.access_ttl_secs.max(1),
                refresh_ttl_secs: self.refresh_ttl_secs.max(1),
                allowed_domains: self.allowed_domains.clone(),
                blocked_domains: self.blocked_domains.clone(),
                password_min_length: self.password_min_length.max(8),
                password_max_length: self.password_max_length.max(16),
                default_roles: self.default_roles.clone(),
                allowed_roles: self.allowed_roles.clone(),
                role_permissions: self.role_permissions.clone(),
                delivery_mode: self.delivery_mode,
                cookie_name: self.cookie_name.clone(),
                cookie_same_site: self.cookie_same_site.clone(),
                cookie_secure: self.cookie_secure,
                cookie_domain: self.cookie_domain.clone(),
                max_failed_logins: self.max_failed_logins.max(1),
                lockout_duration_secs: self.lockout_duration_secs.max(1),
                signing,
                passkeys,
            },
        }
    }

    /// Backwards-compatible alias for `resolve_for_app`
    pub fn resolve_for_tenant(&self, tenant: Option<&str>) -> ResolvedAuthPolicy {
        self.resolve_for_app(tenant)
    }
}
