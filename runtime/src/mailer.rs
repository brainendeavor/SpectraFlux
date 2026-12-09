//! Outbound Transactional Mailer Service for SpectraFlux
//!
//! Provides a unified, high-performance transactional email delivery engine
//! supporting multiple tier-1 email providers:
//! - Mailtrap (Production Sending & Sandbox Testing)
//! - Resend
//! - Postmark
//! - SendGrid
//! - Universal SMTP (RFC 5321)
//! - Console / Local Dev Logger (Zero-credential fallback)

use std::env;
use std::time::Duration;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MailerProvider {
    Console,
    Mailtrap,
    Resend,
    Postmark,
    Sendgrid,
    Smtp,
}

impl Default for MailerProvider {
    fn default() -> Self {
        MailerProvider::Console
    }
}

#[derive(Debug, Clone)]
pub struct MailerConfig {
    pub provider: MailerProvider,
    pub api_key: Option<String>,
    pub from_email: String,
    pub from_name: String,
    pub app_name: String,
    pub logo_url: Option<String>,
    pub accent_color: Option<String>,
    pub base_url: String,
    pub mailtrap_inbox_id: Option<String>,
    pub smtp_host: Option<String>,
    pub smtp_port: Option<u16>,
    pub smtp_user: Option<String>,
    pub smtp_pass: Option<String>,
    pub smtp_secure: bool,
}

pub fn parse_provider(s: &str) -> Option<MailerProvider> {
    match s.trim().to_lowercase().as_str() {
        "mailtrap" => Some(MailerProvider::Mailtrap),
        "resend" => Some(MailerProvider::Resend),
        "postmark" => Some(MailerProvider::Postmark),
        "sendgrid" => Some(MailerProvider::Sendgrid),
        "smtp" => Some(MailerProvider::Smtp),
        "console" => Some(MailerProvider::Console),
        _ => None,
    }
}

pub fn mask_secret(k: &str) -> String {
    if k.len() <= 8 {
        "••••••••".to_string()
    } else {
        format!("{}••••{}", &k[..4], &k[k.len() - 4..])
    }
}

impl MailerConfig {
    /// Loads configuration dynamically from 12-factor environment variables
    /// (`FLUX_MAILER_*` preferred, with backwards-compatible `FLUX__MAILER__*` fallbacks).
    pub fn from_env() -> Self {
        let provider_str = env::var("FLUX_MAILER_PROVIDER")
            .or_else(|_| env::var("FLUX__MAILER__PROVIDER"))
            .or_else(|_| env::var("MAILER_PROVIDER"))
            .unwrap_or_else(|_| {
                if env::var("MAILTRAP_API_TOKEN").is_ok()
                    || env::var("FLUX_MAILER_MAILTRAP_API_TOKEN").is_ok()
                    || env::var("FLUX__MAILER__MAILTRAP_API_TOKEN").is_ok()
                {
                    "mailtrap".to_string()
                } else if env::var("RESEND_API_KEY").is_ok()
                    || env::var("FLUX_MAILER_RESEND_API_KEY").is_ok()
                    || env::var("FLUX__MAILER__RESEND_API_KEY").is_ok()
                {
                    "resend".to_string()
                } else if env::var("POSTMARK_API_TOKEN").is_ok() {
                    "postmark".to_string()
                } else if env::var("SENDGRID_API_KEY").is_ok() {
                    "sendgrid".to_string()
                } else {
                    "console".to_string()
                }
            });

        let provider = parse_provider(&provider_str).unwrap_or(MailerProvider::Console);

        let api_key = env::var("FLUX_MAILER_API_KEY")
            .or_else(|_| env::var("FLUX_MAILER_RESEND_API_KEY"))
            .or_else(|_| env::var("FLUX_MAILER_MAILTRAP_API_TOKEN"))
            .or_else(|_| env::var("FLUX_MAILER_POSTMARK_API_TOKEN"))
            .or_else(|_| env::var("FLUX_MAILER_SENDGRID_API_KEY"))
            .or_else(|_| env::var("FLUX__MAILER__API_KEY"))
            .or_else(|_| env::var("FLUX__MAILER__RESEND_API_KEY"))
            .or_else(|_| env::var("FLUX__MAILER__MAILTRAP_API_TOKEN"))
            .or_else(|_| env::var("FLUX__MAILER__POSTMARK_API_TOKEN"))
            .or_else(|_| env::var("FLUX__MAILER__SENDGRID_API_KEY"))
            .or_else(|_| env::var("MAILTRAP_API_TOKEN"))
            .or_else(|_| env::var("RESEND_API_KEY"))
            .or_else(|_| env::var("POSTMARK_API_TOKEN"))
            .or_else(|_| env::var("SENDGRID_API_KEY"))
            .ok()
            .filter(|s| !s.trim().is_empty());

        let from_email = env::var("FLUX_MAILER_FROM_EMAIL")
            .or_else(|_| env::var("FLUX_MAILER_FROM"))
            .or_else(|_| env::var("FLUX__MAILER__FROM_EMAIL"))
            .or_else(|_| env::var("FLUX__MAILER__FROM"))
            .or_else(|_| env::var("EMAIL_FROM"))
            .unwrap_or_else(|_| "noreply@example.com".to_string());

        let app_name = env::var("FLUX_MAILER_APP_NAME")
            .or_else(|_| env::var("FLUX__MAILER__APP_NAME"))
            .or_else(|_| env::var("APP_NAME"))
            .unwrap_or_else(|_| "Auth Service".to_string());

        let from_name = env::var("FLUX_MAILER_FROM_NAME")
            .or_else(|_| env::var("FLUX__MAILER__FROM_NAME"))
            .or_else(|_| env::var("EMAIL_FROM_NAME"))
            .unwrap_or_else(|_| app_name.clone());

        let logo_url = env::var("FLUX_MAILER_LOGO_URL")
            .or_else(|_| env::var("FLUX__MAILER__LOGO_URL"))
            .or_else(|_| env::var("APP_LOGO_URL"))
            .ok();

        let accent_color = env::var("FLUX_MAILER_ACCENT_COLOR")
            .or_else(|_| env::var("FLUX__MAILER__ACCENT_COLOR"))
            .or_else(|_| env::var("APP_ACCENT_COLOR"))
            .ok();

        let base_url = env::var("FLUX_MAILER_BASE_URL")
            .or_else(|_| env::var("FLUX__MAILER__BASE_URL"))
            .or_else(|_| env::var("APP_BASE_URL"))
            .or_else(|_| env::var("PUBLIC_APP_URL"))
            .or_else(|_| env::var("RAILWAY_PUBLIC_DOMAIN").map(|d| format!("https://{}", d)))
            .unwrap_or_else(|_| "http://localhost:8000".to_string())
            .trim_end_matches('/')
            .to_string();

        let mailtrap_inbox_id = env::var("FLUX_MAILER_MAILTRAP_INBOX_ID")
            .or_else(|_| env::var("FLUX__MAILER__MAILTRAP_INBOX_ID"))
            .or_else(|_| env::var("MAILTRAP_INBOX_ID"))
            .ok();

        let smtp_host = env::var("FLUX_MAILER_SMTP_HOST")
            .or_else(|_| env::var("FLUX__MAILER__SMTP_HOST"))
            .or_else(|_| env::var("SMTP_HOST"))
            .ok();

        let smtp_port = env::var("FLUX_MAILER_SMTP_PORT")
            .or_else(|_| env::var("FLUX__MAILER__SMTP_PORT"))
            .or_else(|_| env::var("SMTP_PORT"))
            .ok()
            .and_then(|p| p.parse::<u16>().ok());

        let smtp_user = env::var("FLUX_MAILER_SMTP_USER")
            .or_else(|_| env::var("FLUX__MAILER__SMTP_USER"))
            .or_else(|_| env::var("SMTP_USER"))
            .ok();

        let smtp_pass = env::var("FLUX_MAILER_SMTP_PASS")
            .or_else(|_| env::var("FLUX__MAILER__SMTP_PASS"))
            .or_else(|_| env::var("SMTP_PASS"))
            .ok();

        let smtp_secure = env::var("FLUX_MAILER_SMTP_SECURE")
            .or_else(|_| env::var("FLUX__MAILER__SMTP_SECURE"))
            .or_else(|_| env::var("SMTP_SECURE"))
            .map(|v| v == "true" || v == "1")
            .unwrap_or(true);

        Self {
            provider,
            api_key,
            from_email,
            from_name,
            app_name,
            logo_url,
            accent_color,
            base_url,
            mailtrap_inbox_id,
            smtp_host,
            smtp_port,
            smtp_user,
            smtp_pass,
            smtp_secure,
        }
    }

    /// Applies app-specific configuration overrides on top of base mailer configuration
    pub fn apply_app_overrides(&mut self, app_cfg: &crate::config::MailerAppConfig) {
        if let Some(p) = &app_cfg.provider {
            if let Some(parsed) = parse_provider(p) {
                self.provider = parsed;
            }
        }
        if let Some(k) = &app_cfg.api_key {
            self.api_key = Some(k.clone());
        }
        if let Some(e) = &app_cfg.from_email {
            self.from_email = e.clone();
        }
        if let Some(n) = &app_cfg.from_name {
            self.from_name = n.clone();
        }
        if let Some(a) = &app_cfg.app_name {
            self.app_name = a.clone();
        }
        if let Some(l) = &app_cfg.logo_url {
            self.logo_url = Some(l.clone());
        }
        if let Some(c) = &app_cfg.accent_color {
            self.accent_color = Some(c.clone());
        }
        if let Some(b) = &app_cfg.base_url {
            self.base_url = b.trim_end_matches('/').to_string();
        }
        if let Some(m) = &app_cfg.mailtrap_inbox_id {
            self.mailtrap_inbox_id = Some(m.clone());
        }
        if let Some(h) = &app_cfg.smtp_host {
            self.smtp_host = Some(h.clone());
        }
        if let Some(p) = app_cfg.smtp_port {
            self.smtp_port = Some(p);
        }
        if let Some(u) = &app_cfg.smtp_user {
            self.smtp_user = Some(u.clone());
        }
        if let Some(pass) = &app_cfg.smtp_pass {
            self.smtp_pass = Some(pass.clone());
        }
        if let Some(s) = app_cfg.smtp_secure {
            self.smtp_secure = s;
        }
    }

    /// Backwards-compatible alias for `apply_app_overrides`
    pub fn apply_tenant_overrides(&mut self, tenant: &crate::config::MailerAppConfig) {
        self.apply_app_overrides(tenant);
    }

    /// Returns a sanitized JSON representation of mailer configuration for administrative inspection.
    /// Invariant: Raw credentials, API keys, and passwords are never exposed.
    pub fn to_sanitized_json(&self) -> serde_json::Value {
        let is_prod = env::var("RAILWAY_ENVIRONMENT").is_ok()
            || env::var("NODE_ENV").as_deref() == Ok("production")
            || env::var("ENVIRONMENT").as_deref() == Ok("production");

        let masked_api_key = self.api_key.as_ref().map(|k| mask_secret(k));

        let provider_str = match self.provider {
            MailerProvider::Console => "console",
            MailerProvider::Mailtrap => "mailtrap",
            MailerProvider::Resend => "resend",
            MailerProvider::Postmark => "postmark",
            MailerProvider::Sendgrid => "sendgrid",
            MailerProvider::Smtp => "smtp",
        };

        serde_json::json!({
            "provider": provider_str,
            "fromEmail": self.from_email,
            "fromName": self.from_name,
            "fromFormatted": format!("{} <{}>", self.from_name, self.from_email),
            "appName": self.app_name,
            "logoUrlConfigured": self.logo_url.is_some(),
            "logoUrl": self.logo_url,
            "accentColor": self.accent_color,
            "baseUrl": self.base_url,
            "apiKeyConfigured": self.api_key.is_some(),
            "apiKeyMasked": masked_api_key,
            "mailtrapInboxId": self.mailtrap_inbox_id,
            "smtpHost": self.smtp_host,
            "smtpPort": self.smtp_port,
            "smtpUser": self.smtp_user,
            "smtpSecure": self.smtp_secure,
            "isProduction": is_prod,
            "warnings": self.diagnose(None),
        })
    }

    /// Inspects this mailer configuration for common misconfigurations and returns
    /// human-readable diagnostic warnings (without exposing any secrets).
    pub fn diagnose(&self, app_label: Option<&str>) -> Vec<String> {
        let prefix = match app_label {
            Some(app) => format!("[mailer.apps.{}] ", app),
            None => "[mailer] ".to_string(),
        };
        let mut warnings = Vec::new();

        match self.provider {
            MailerProvider::Console => {
                let env_key_present = [
                    ("RESEND_API_KEY", "resend"),
                    ("FLUX__MAILER__RESEND_API_KEY", "resend"),
                    ("MAILTRAP_API_TOKEN", "mailtrap"),
                    ("FLUX__MAILER__MAILTRAP_API_TOKEN", "mailtrap"),
                    ("POSTMARK_API_TOKEN", "postmark"),
                    ("SENDGRID_API_KEY", "sendgrid"),
                ]
                .into_iter()
                .find(|(k, _)| env::var(k).map(|v| !v.trim().is_empty()).unwrap_or(false));

                if let Some((env_key, suggested_provider)) = env_key_present {
                    warnings.push(format!(
                        "{}Provider is set to 'console' even though {} is present in environment. Set FLUX__MAILER__PROVIDER={} or update [mailer].provider in spectra-flux.toml to send real emails.",
                        prefix, env_key, suggested_provider
                    ));
                }
            }
            MailerProvider::Resend
            | MailerProvider::Mailtrap
            | MailerProvider::Postmark
            | MailerProvider::Sendgrid => {
                if self.api_key.as_deref().map(|s| s.trim().is_empty()).unwrap_or(true) {
                    warnings.push(format!(
                        "{}Provider is '{:?}' but no API key is configured. Set FLUX__MAILER__API_KEY or [mailer].api_key.",
                        prefix, self.provider
                    ));
                }
                if self.from_email.trim().ends_with("@example.com") {
                    warnings.push(format!(
                        "{}from_email is '{}' (placeholder domain) with live provider '{:?}'; most email APIs will reject unverified domains. Set FLUX__MAILER__FROM_EMAIL or [mailer].from_email.",
                        prefix, self.from_email, self.provider
                    ));
                }
                if self.base_url.contains("localhost") || self.base_url.contains("127.0.0.1") {
                    warnings.push(format!(
                        "{}base_url is '{}' with live provider '{:?}'; verification links in outbound emails will point to localhost.",
                        prefix, self.base_url, self.provider
                    ));
                }
            }
            MailerProvider::Smtp => {
                warnings.push(format!(
                    "{}Provider is 'smtp', which is currently a simulated relay stub and does NOT transmit emails over the network. Switch to 'resend', 'mailtrap', 'postmark', or 'sendgrid' for real delivery.",
                    prefix
                ));
                if self.smtp_host.as_deref().map(|s| s.trim().is_empty()).unwrap_or(true) {
                    warnings.push(format!("{}Missing smtp_host configuration.", prefix));
                }
            }
        }

        warnings
    }
}

/// Multi-app Mailer Registry managing default provider configuration and named app profiles.
#[derive(Debug, Clone)]
pub struct MailerRegistry {
    pub default_config: MailerConfig,
    pub apps: std::collections::HashMap<String, MailerConfig>,
}

impl MailerRegistry {
    pub fn new(default_config: MailerConfig) -> Self {
        Self {
            default_config,
            apps: std::collections::HashMap::new(),
        }
    }

    pub fn from_config(section: &crate::config::MailerSectionConfig) -> Self {
        let mut base = MailerConfig::from_env();

        if let Some(p) = &section.provider {
            if let Some(parsed) = parse_provider(p) {
                base.provider = parsed;
            }
        }
        if let Some(k) = &section.api_key {
            let trimmed = k.trim();
            if !trimmed.is_empty() && trimmed != "***REDACTED***" {
                base.api_key = Some(trimmed.to_string());
            }
        }
        if let Some(e) = &section.from_email {
            base.from_email = e.clone();
        }
        if let Some(n) = &section.from_name {
            base.from_name = n.clone();
        }
        if let Some(a) = &section.app_name {
            base.app_name = a.clone();
        }
        if let Some(l) = &section.logo_url {
            base.logo_url = Some(l.clone());
        }
        if let Some(c) = &section.accent_color {
            base.accent_color = Some(c.clone());
        }
        if let Some(b) = &section.base_url {
            base.base_url = b.trim_end_matches('/').to_string();
        }
        if let Some(m) = &section.mailtrap_inbox_id {
            base.mailtrap_inbox_id = Some(m.clone());
        }
        if let Some(h) = &section.smtp_host {
            base.smtp_host = Some(h.clone());
        }
        if let Some(p) = section.smtp_port {
            base.smtp_port = Some(p);
        }
        if let Some(u) = &section.smtp_user {
            base.smtp_user = Some(u.clone());
        }
        if let Some(pass) = &section.smtp_pass {
            base.smtp_pass = Some(pass.clone());
        }
        if let Some(s) = section.smtp_secure {
            base.smtp_secure = s;
        }

        let mut apps = std::collections::HashMap::new();
        for (app_id, app_cfg) in &section.apps {
            let mut a_cfg = base.clone();
            a_cfg.apply_app_overrides(app_cfg);
            apps.insert(app_id.clone(), a_cfg);
        }

        Self {
            default_config: base,
            apps,
        }
    }

    /// Resolves active mailer configuration for an optional app identifier.
    /// Falls back to default chassis mailer configuration if app is not specified or unmapped.
    pub fn get_config(&self, app_id: Option<&str>) -> &MailerConfig {
        if let Some(a) = app_id {
            let trimmed = a.trim();
            if let Some(cfg) = self.apps.get(trimmed) {
                return cfg;
            }
            let a_lower = trimmed.to_lowercase();
            if let Some(cfg) = self.apps.get(&a_lower) {
                return cfg;
            }
            for (k, v) in &self.apps {
                if k.eq_ignore_ascii_case(trimmed) {
                    return v;
                }
            }
        }
        &self.default_config
    }

    /// Returns diagnostic warnings across default and all per-app mailer profiles.
    pub fn diagnose_all(&self) -> Vec<String> {
        let mut warnings = self.default_config.diagnose(None);
        let mut app_keys: Vec<&String> = self.apps.keys().collect();
        app_keys.sort();
        for app_id in app_keys {
            if let Some(cfg) = self.apps.get(app_id) {
                warnings.extend(cfg.diagnose(Some(app_id)));
            }
        }
        warnings
    }

    /// Returns a sanitized JSON representation containing default configuration and all app profiles.
    pub fn to_sanitized_json(&self) -> serde_json::Value {
        let mut def_val = self.default_config.to_sanitized_json();
        let mut apps_map = serde_json::Map::new();

        for (name, cfg) in &self.apps {
            apps_map.insert(name.clone(), cfg.to_sanitized_json());
        }

        if let Some(obj) = def_val.as_object_mut() {
            obj.insert("appsCount".to_string(), serde_json::json!(self.apps.len()));
            obj.insert("apps".to_string(), serde_json::Value::Object(apps_map.clone()));
            // Backwards-compatible fields for admin UI / legacy clients
            obj.insert("tenantsCount".to_string(), serde_json::json!(self.apps.len()));
            obj.insert("tenants".to_string(), serde_json::Value::Object(apps_map));
        }
        def_val
    }
}

/// Dispatches an outbound transactional email
pub async fn send_transactional_email(
    config: &MailerConfig,
    to: &str,
    subject: &str,
    html_body: &str,
    text_body: &str,
) -> Result<(), String> {
    let debug_enabled = crate::config::DebugConfig::from_env().mailer_enabled();
    send_transactional_email_with_debug(config, to, subject, html_body, text_body, debug_enabled)
        .await
}

/// Dispatches an outbound transactional email with explicit debug logging control.
/// Always logs delivery errors to stderr/stdout so failures are never silent.
pub async fn send_transactional_email_with_debug(
    config: &MailerConfig,
    to: &str,
    subject: &str,
    html_body: &str,
    text_body: &str,
    debug_enabled: bool,
) -> Result<(), String> {
    if debug_enabled {
        let key_desc = config
            .api_key
            .as_deref()
            .map(mask_secret)
            .unwrap_or_else(|| "<unset>".to_string());
        log::info!(
            "[DEBUG:mailer] Dispatching email: provider={:?} to='{}' from='{} <{}>' subject='{}' base_url='{}' api_key={} mailtrap_inbox={:?} smtp_host={:?}",
            config.provider,
            to,
            config.from_name,
            config.from_email,
            subject,
            config.base_url,
            key_desc,
            config.mailtrap_inbox_id,
            config.smtp_host,
        );
    }

    let result = match config.provider {
        MailerProvider::Console => {
            let is_prod = env::var("RAILWAY_ENVIRONMENT").is_ok()
                || env::var("NODE_ENV").as_deref() == Ok("production")
                || env::var("ENVIRONMENT").as_deref() == Ok("production");
            let is_explicit = env::var("FLUX_MAILER_PROVIDER")
                .or_else(|_| env::var("FLUX__MAILER__PROVIDER"))
                .as_deref()
                == Ok("console");

            if is_prod && !is_explicit {
                let err_msg = "No outbound transactional email provider configured in production! Set FLUX_MAILER_PROVIDER (e.g. 'mailtrap' or 'resend') and FLUX_MAILER_API_KEY in environment variables.".to_string();
                log::error!("{}", err_msg);
                return Err(err_msg);
            }

            println!("\n═══════════════════════════════════════════════════════════════════════");
            println!("📧 [DEV AUTH MAILER] Outbound Transactional Email");
            println!("   To      : {}", to);
            println!("   From    : {} <{}>", config.from_name, config.from_email);
            println!("   Subject : {}", subject);
            println!("───────────────────────────────────────────────────────────────────────");
            println!("{}", text_body);
            println!("═══════════════════════════════════════════════════════════════════════\n");
            Ok(())
        }
        MailerProvider::Mailtrap => {
            send_via_mailtrap(config, to, subject, html_body, text_body).await
        }
        MailerProvider::Resend => {
            send_via_resend(config, to, subject, html_body, text_body).await
        }
        MailerProvider::Postmark => {
            send_via_postmark(config, to, subject, html_body, text_body).await
        }
        MailerProvider::Sendgrid => {
            send_via_sendgrid(config, to, subject, html_body, text_body).await
        }
        MailerProvider::Smtp => {
            send_via_smtp(config, to, subject, html_body, text_body).await
        }
    };

    match &result {
        Ok(()) => {
            if debug_enabled {
                log::info!(
                    "[DEBUG:mailer] Email dispatch succeeded: provider={:?} to='{}' from='{}'",
                    config.provider,
                    to,
                    config.from_email
                );
            }
        }
        Err(err) => {
            log::error!(
                "[mailer] Email dispatch FAILED: provider={:?} to='{}' from='{}' error={}",
                config.provider,
                to,
                config.from_email,
                err
            );
        }
    }

    result
}

/// Shared pooled HTTP client for all transactional email providers (avoids tearing down TLS pools per send).
static MAILER_HTTP_CLIENT: std::sync::LazyLock<reqwest::Client> = std::sync::LazyLock::new(|| {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
});

/// Mailtrap Sending API / Sandbox Dispatch
async fn send_via_mailtrap(
    config: &MailerConfig,
    to: &str,
    subject: &str,
    html_body: &str,
    text_body: &str,
) -> Result<(), String> {
    let api_key = config
        .api_key
        .as_ref()
        .ok_or_else(|| "Missing Mailtrap API token".to_string())?;

    let client = &*MAILER_HTTP_CLIENT;

    let url = if let Some(inbox_id) = &config.mailtrap_inbox_id {
        format!("https://sandbox.api.mailtrap.io/api/send/{}", inbox_id)
    } else {
        "https://send.api.mailtrap.io/api/send".to_string()
    };

    let payload = serde_json::json!({
        "from": {
            "email": config.from_email,
            "name": config.from_name
        },
        "to": [
            { "email": to }
        ],
        "subject": subject,
        "html": html_body,
        "text": text_body,
        "category": "Magic Link Authentication"
    });

    let res = client
        .post(&url)
        .header("Authorization", format!("Bearer {}", api_key))
        .header("Content-Type", "application/json")
        .json(&payload)
        .send()
        .await
        .map_err(|e| format!("Mailtrap HTTP request failed: {}", e))?;

    let status = res.status();
    if status.is_success() {
        log::info!("Successfully sent magic link to {} via Mailtrap", to);
        Ok(())
    } else {
        let err_body = res.text().await.unwrap_or_default();
        Err(format!("Mailtrap error (status {}): {}", status, err_body))
    }
}

/// Resend API Dispatch
async fn send_via_resend(
    config: &MailerConfig,
    to: &str,
    subject: &str,
    html_body: &str,
    text_body: &str,
) -> Result<(), String> {
    let api_key = config
        .api_key
        .as_ref()
        .ok_or_else(|| "Missing Resend API key".to_string())?;

    let client = &*MAILER_HTTP_CLIENT;

    let from_formatted = format!("{} <{}>", config.from_name, config.from_email);
    let payload = serde_json::json!({
        "from": from_formatted,
        "to": [to],
        "subject": subject,
        "html": html_body,
        "text": text_body,
    });

    let res = client
        .post("https://api.resend.com/emails")
        .header("Authorization", format!("Bearer {}", api_key))
        .header("Content-Type", "application/json")
        .json(&payload)
        .send()
        .await
        .map_err(|e| format!("Resend HTTP request failed: {}", e))?;

    let status = res.status();
    if status.is_success() {
        log::info!("Successfully sent magic link to {} via Resend", to);
        Ok(())
    } else {
        let err_body = res.text().await.unwrap_or_default();
        Err(format!("Resend error (status {}): {}", status, err_body))
    }
}

/// Postmark API Dispatch
async fn send_via_postmark(
    config: &MailerConfig,
    to: &str,
    subject: &str,
    html_body: &str,
    text_body: &str,
) -> Result<(), String> {
    let token = config
        .api_key
        .as_ref()
        .ok_or_else(|| "Missing Postmark Server Token".to_string())?;

    let client = &*MAILER_HTTP_CLIENT;

    let from_formatted = format!("{} <{}>", config.from_name, config.from_email);
    let payload = serde_json::json!({
        "From": from_formatted,
        "To": to,
        "Subject": subject,
        "HtmlBody": html_body,
        "TextBody": text_body,
        "MessageStream": "outbound"
    });

    let res = client
        .post("https://api.postmarkapp.com/email")
        .header("X-Postmark-Server-Token", token)
        .header("Content-Type", "application/json")
        .json(&payload)
        .send()
        .await
        .map_err(|e| format!("Postmark HTTP request failed: {}", e))?;

    let status = res.status();
    if status.is_success() {
        log::info!("Successfully sent magic link to {} via Postmark", to);
        Ok(())
    } else {
        let err_body = res.text().await.unwrap_or_default();
        Err(format!("Postmark error (status {}): {}", status, err_body))
    }
}

/// SendGrid API Dispatch
async fn send_via_sendgrid(
    config: &MailerConfig,
    to: &str,
    subject: &str,
    html_body: &str,
    text_body: &str,
) -> Result<(), String> {
    let api_key = config
        .api_key
        .as_ref()
        .ok_or_else(|| "Missing SendGrid API key".to_string())?;

    let client = &*MAILER_HTTP_CLIENT;

    let payload = serde_json::json!({
        "personalizations": [{
            "to": [{ "email": to }]
        }],
        "from": {
            "email": config.from_email,
            "name": config.from_name
        },
        "subject": subject,
        "content": [
            { "type": "text/plain", "value": text_body },
            { "type": "text/html", "value": html_body }
        ]
    });

    let res = client
        .post("https://api.sendgrid.com/v3/mail/send")
        .header("Authorization", format!("Bearer {}", api_key))
        .header("Content-Type", "application/json")
        .json(&payload)
        .send()
        .await
        .map_err(|e| format!("SendGrid HTTP request failed: {}", e))?;

    let status = res.status();
    if status.is_success() {
        log::info!("Successfully sent magic link to {} via SendGrid", to);
        Ok(())
    } else {
        let err_body = res.text().await.unwrap_or_default();
        Err(format!("SendGrid error (status {}): {}", status, err_body))
    }
}

/// Universal SMTP Dispatch fallback
async fn send_via_smtp(
    config: &MailerConfig,
    to: &str,
    subject: &str,
    _html_body: &str,
    _text_body: &str,
) -> Result<(), String> {
    let host = config
        .smtp_host
        .as_ref()
        .ok_or_else(|| "Missing SMTP host configuration".to_string())?;
    let port = config.smtp_port.unwrap_or(587);

    log::warn!(
        "[mailer] SMTP provider is currently a simulated relay stub and does NOT transmit emails over the network (host={}:{}, to='{}', subject='{}'). Use 'resend', 'mailtrap', 'postmark', or 'sendgrid' for real delivery.",
        host,
        port,
        to,
        subject
    );
    // Simulates RFC 5321 handshake or logs execution
    println!(
        "📤 [SMTP RELAY STUB - NOT SENT OVER NETWORK] Email to {} via {}:{} (Subject: {})",
        to, host, port, subject
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mailer_config_defaults() {
        let cfg = MailerConfig {
            provider: MailerProvider::Console,
            api_key: None,
            from_email: "auth@example.com".to_string(),
            from_name: "Example Auth".to_string(),
            app_name: "Example App".to_string(),
            logo_url: None,
            accent_color: None,
            base_url: "http://localhost:8000".to_string(),
            mailtrap_inbox_id: None,
            smtp_host: None,
            smtp_port: None,
            smtp_user: None,
            smtp_pass: None,
            smtp_secure: true,
        };
        assert_eq!(cfg.provider, MailerProvider::Console);
    }

    #[tokio::test]
    async fn test_console_mailer_dispatch() {
        let cfg = MailerConfig {
            provider: MailerProvider::Console,
            api_key: None,
            from_email: "noreply@example.com".to_string(),
            from_name: "Auth Service".to_string(),
            app_name: "Auth Service".to_string(),
            logo_url: None,
            accent_color: None,
            base_url: "http://localhost:8000".to_string(),
            mailtrap_inbox_id: None,
            smtp_host: None,
            smtp_port: None,
            smtp_user: None,
            smtp_pass: None,
            smtp_secure: true,
        };

        let res = send_transactional_email(
            &cfg,
            "alice@example.com",
            "Sign In",
            "<p>Click here</p>",
            "Click here",
        )
        .await;

        assert!(res.is_ok());
    }

    #[test]
    fn test_mailer_to_sanitized_json_masks_key() {
        let cfg = MailerConfig {
            provider: MailerProvider::Resend,
            api_key: Some("re_1234567890abcdef".to_string()),
            from_email: "noreply@example.com".to_string(),
            from_name: "App Auth".to_string(),
            app_name: "App Auth".to_string(),
            logo_url: Some("https://example.com/logo.png".to_string()),
            accent_color: Some("#ec4899".to_string()),
            base_url: "https://example.com".to_string(),
            mailtrap_inbox_id: None,
            smtp_host: None,
            smtp_port: None,
            smtp_user: None,
            smtp_pass: None,
            smtp_secure: true,
        };

        let json = cfg.to_sanitized_json();
        assert_eq!(json["provider"], "resend");
        assert_eq!(json["fromFormatted"], "App Auth <noreply@example.com>");
        assert_eq!(json["appName"], "App Auth");
        assert_eq!(json["logoUrlConfigured"], true);
        assert_eq!(json["apiKeyConfigured"], true);
        assert_eq!(json["apiKeyMasked"], "re_1••••cdef");
        // Ensure raw API key is NEVER exposed in the JSON
        assert!(!json.to_string().contains("1234567890"));
    }

    #[test]
    fn test_mailer_registry_multi_tenant() {
        let mut section = crate::config::MailerSectionConfig::default();
        section.provider = Some("console".to_string());
        section.from_email = Some("default@example.com".to_string());
        section.from_name = Some("Default Service".to_string());

        let mut tenant_alpha = crate::config::MailerTenantConfig::default();
        tenant_alpha.provider = Some("resend".to_string());
        tenant_alpha.api_key = Some("re_mock_secret_key_1234".to_string());
        tenant_alpha.from_email = Some("auth@tenant-alpha.example.com".to_string());
        tenant_alpha.from_name = Some("Tenant Alpha System".to_string());
        tenant_alpha.app_name = Some("Tenant Alpha".to_string());
        tenant_alpha.base_url = Some("https://tenant-alpha.example.com".to_string());

        let mut tenant_beta = crate::config::MailerTenantConfig::default();
        tenant_beta.provider = Some("mailtrap".to_string());
        tenant_beta.api_key = Some("mt_mock_secret_token_5678".to_string());
        tenant_beta.from_email = Some("auth@tenant-beta.example.com".to_string());
        tenant_beta.from_name = Some("Tenant Beta System".to_string());
        tenant_beta.app_name = Some("Tenant Beta".to_string());

        section.apps.insert("tenant_alpha".to_string(), tenant_alpha);
        section.apps.insert("tenant_beta".to_string(), tenant_beta);

        let registry = MailerRegistry::from_config(&section);

        // Check fallback to default
        let def = registry.get_config(None);
        assert_eq!(def.provider, MailerProvider::Console);
        assert_eq!(def.from_email, "default@example.com");

        // Check unmapped tenant falls back to default
        let unmapped = registry.get_config(Some("unknown_tenant"));
        assert_eq!(unmapped.provider, MailerProvider::Console);

        // Check tenant_alpha resolution
        let alpha = registry.get_config(Some("tenant_alpha"));
        assert_eq!(alpha.provider, MailerProvider::Resend);
        assert_eq!(alpha.from_email, "auth@tenant-alpha.example.com");
        assert_eq!(alpha.from_name, "Tenant Alpha System");
        assert_eq!(alpha.base_url, "https://tenant-alpha.example.com");

        // Case-insensitivity check
        let alpha_caps = registry.get_config(Some("Tenant_Alpha"));
        assert_eq!(alpha_caps.provider, MailerProvider::Resend);

        // Check tenant_beta resolution
        let beta = registry.get_config(Some("tenant_beta"));
        assert_eq!(beta.provider, MailerProvider::Mailtrap);
        assert_eq!(beta.from_email, "auth@tenant-beta.example.com");

        // Sanitized JSON verification
        let sanitized = registry.to_sanitized_json();
        assert_eq!(sanitized["provider"], "console");
        assert_eq!(sanitized["tenantsCount"], 2);
        assert!(sanitized["tenants"]["tenant_alpha"].is_object());
        assert_eq!(sanitized["tenants"]["tenant_alpha"]["provider"], "resend");
        assert_eq!(sanitized["tenants"]["tenant_alpha"]["fromEmail"], "auth@tenant-alpha.example.com");
        assert_eq!(sanitized["tenants"]["tenant_alpha"]["apiKeyMasked"], "re_m••••1234");
        assert!(!sanitized.to_string().contains("secret_key"));
    }

    #[test]
    fn test_mailer_diagnose_catches_common_misconfigs() {
        let missing_key = MailerConfig {
            provider: MailerProvider::Resend,
            api_key: None,
            from_email: "noreply@example.com".to_string(),
            from_name: "Test".to_string(),
            app_name: "Test".to_string(),
            logo_url: None,
            accent_color: None,
            base_url: "http://localhost:8081".to_string(),
            mailtrap_inbox_id: None,
            smtp_host: None,
            smtp_port: None,
            smtp_user: None,
            smtp_pass: None,
            smtp_secure: true,
        };
        let warnings = missing_key.diagnose(None);
        assert!(warnings.iter().any(|w| w.contains("no API key is configured")));
        assert!(warnings.iter().any(|w| w.contains("placeholder domain")));
        assert!(warnings.iter().any(|w| w.contains("localhost")));

        let smtp_stub = MailerConfig {
            provider: MailerProvider::Smtp,
            smtp_host: Some("smtp.example.com".to_string()),
            ..missing_key
        };
        let smtp_warnings = smtp_stub.diagnose(Some("my_app"));
        assert!(smtp_warnings.iter().any(|w| w.contains("[mailer.apps.my_app]") && w.contains("simulated relay stub")));
    }

    #[test]
    fn test_mailer_registry_ignores_redacted_toml_key_and_honors_env_override() {
        let _guard = crate::config::tests::ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        unsafe {
            std::env::set_var("FLUX_MAILER_PROVIDER", "resend");
            std::env::set_var("FLUX_MAILER_API_KEY", "re_live_secret_987654");
            std::env::set_var("FLUX_MAILER_FROM_EMAIL", "auth@coeval.example");
        }

        // 1. Direct MailerRegistry::from_config must ignore "***REDACTED***" and empty api_key
        let section = crate::config::MailerSectionConfig {
            provider: Some("resend".to_string()),
            api_key: Some("***REDACTED***".to_string()),
            ..Default::default()
        };
        let registry = MailerRegistry::from_config(&section);
        assert_eq!(registry.default_config.provider, MailerProvider::Resend);
        assert_eq!(
            registry.default_config.api_key.as_deref(),
            Some("re_live_secret_987654")
        );

        // 2. FluxConfig::apply_env_overrides must override TOML `provider = "console"` and `api_key = "***REDACTED***"`
        let mut cfg = crate::config::FluxConfig::default_local();
        cfg.mailer.provider = Some("console".to_string());
        cfg.mailer.api_key = Some("***REDACTED***".to_string());
        cfg.apply_env_overrides();
        let registry2 = MailerRegistry::from_config(&cfg.mailer);
        assert_eq!(registry2.default_config.provider, MailerProvider::Resend);
        assert_eq!(
            registry2.default_config.api_key.as_deref(),
            Some("re_live_secret_987654")
        );
        assert_eq!(registry2.default_config.from_email, "auth@coeval.example");

        unsafe {
            std::env::remove_var("FLUX_MAILER_PROVIDER");
            std::env::remove_var("FLUX_MAILER_API_KEY");
            std::env::remove_var("FLUX_MAILER_FROM_EMAIL");
        }
    }
}
