//! Request/Response DTOs, Policy Snapshots & Dual-Mode Cookie Helpers

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SignupMode {
    #[default]
    Open,
    InviteOnly,
    Disabled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TokenDeliveryMode {
    #[default]
    Json,
    Cookie,
    Dual,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthPolicySnapshot {
    pub app_id: String,
    pub signup_mode: SignupMode,
    pub require_email_verification: bool,
    pub allow_password_login: bool,
    pub allow_magic_link_login: bool,
    pub otp_ttl_secs: u64,
    pub access_ttl_secs: u64,
    pub refresh_ttl_secs: u64,
    pub allowed_domains: Vec<String>,
    pub blocked_domains: Vec<String>,
    pub password_min_length: usize,
    pub password_max_length: usize,
    pub default_roles: Vec<String>,
    #[serde(default)]
    pub allowed_roles: Vec<String>,
    #[serde(default)]
    pub role_permissions: HashMap<String, Vec<String>>,
    pub delivery_mode: TokenDeliveryMode,
    pub cookie_name: String,
    pub cookie_same_site: String,
    pub cookie_secure: bool,
    pub cookie_domain: Option<String>,
    pub max_failed_logins: u32,
    pub lockout_duration_secs: u64,
    pub issuer: Option<String>,
    pub audience: Option<String>,
    #[serde(default)]
    pub passkeys_enabled: bool,
    #[serde(default)]
    pub passkeys_rp_id: Option<String>,
    #[serde(default)]
    pub passkeys_rp_name: Option<String>,
    #[serde(default)]
    pub passkeys_user_verification: String,
}

impl AuthPolicySnapshot {
    /// Expands `roles` using `role_permissions` and merges with explicit permissions (deduplicated).
    pub fn expand_permissions(&self, roles: &[String], explicit_perms: Vec<String>) -> Vec<String> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for p in explicit_perms {
            if seen.insert(p.clone()) {
                out.push(p);
            }
        }
        for role in roles {
            if let Some(mapped) = self.role_permissions.get(role) {
                for p in mapped {
                    if seen.insert(p.clone()) {
                        out.push(p.clone());
                    }
                }
            }
        }
        out
    }
    pub fn validate_email(&self, email: &str) -> Result<(), &'static str> {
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
        if self.blocked_domains.iter().any(|b| {
            let b = b.trim().trim_start_matches('@').to_ascii_lowercase();
            !b.is_empty() && domain_lower == b
        }) {
            return Err("Email domain is blocked by policy for this app");
        }
        if !self.allowed_domains.is_empty() {
            let permitted = self.allowed_domains.iter().any(|a| {
                let a = a.trim().trim_start_matches('@').to_ascii_lowercase();
                !a.is_empty() && domain_lower == a
            });
            if !permitted {
                return Err("Email domain is not in the allowed_domains policy for this app");
            }
        }
        Ok(())
    }

    pub fn validate_password(&self, password: &str) -> Result<(), String> {
        let len = password.chars().count();
        if len < self.password_min_length {
            return Err(format!("Password must be at least {} characters", self.password_min_length));
        }
        if len > self.password_max_length {
            return Err(format!("Password must not exceed {} characters", self.password_max_length));
        }
        Ok(())
    }
}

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

pub fn should_set_refresh_cookie(
    policy: &AuthPolicySnapshot,
    headers: &[(String, String)],
) -> bool {
    match policy.delivery_mode {
        TokenDeliveryMode::Cookie => true,
        TokenDeliveryMode::Dual => headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("x-auth-mode") && v.trim().eq_ignore_ascii_case("cookie")),
        TokenDeliveryMode::Json => false,
    }
}

pub fn build_refresh_set_cookie(
    policy: &AuthPolicySnapshot,
    refresh_token: &str,
    mount_path: &str,
) -> String {
    let path = if mount_path.is_empty() { "/authn" } else { mount_path };
    let mut cookie = format!(
        "{}={}; HttpOnly; Path={}; Max-Age={}; SameSite={}",
        policy.cookie_name, refresh_token, path, policy.refresh_ttl_secs, policy.cookie_same_site
    );
    if policy.cookie_secure {
        cookie.push_str("; Secure");
    }
    if let Some(ref domain) = policy.cookie_domain {
        if !domain.trim().is_empty() {
            cookie.push_str(&format!("; Domain={}", domain.trim()));
        }
    }
    cookie
}

pub fn build_clear_refresh_cookie(policy: &AuthPolicySnapshot, mount_path: &str) -> String {
    let path = if mount_path.is_empty() { "/authn" } else { mount_path };
    let mut cookie = format!(
        "{}=; HttpOnly; Path={}; Max-Age=0; SameSite={}",
        policy.cookie_name, path, policy.cookie_same_site
    );
    if policy.cookie_secure {
        cookie.push_str("; Secure");
    }
    if let Some(ref domain) = policy.cookie_domain {
        if !domain.trim().is_empty() {
            cookie.push_str(&format!("; Domain={}", domain.trim()));
        }
    }
    cookie
}

pub fn extract_cookie_value(headers: &[(String, String)], cookie_name: &str) -> Option<String> {
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("cookie") {
            for part in v.split(';') {
                if let Some((name, val)) = part.trim().split_once('=') {
                    if name.trim() == cookie_name {
                        let trimmed = val.trim();
                        if !trimmed.is_empty() {
                            return Some(trimmed.to_string());
                        }
                    }
                }
            }
        }
    }
    None
}
