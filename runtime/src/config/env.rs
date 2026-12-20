//! Curated single-underscore (`FLUX_*`) 12-factor environment variable overrides.
//!
//! Precedence order:
//! 1. Canonical single-underscore `FLUX_*` env vars (e.g. `FLUX_ADMIN_BIND_ADDR`, `FLUX_BROKER_ADDR`)
//! 2. Legacy double-underscore `FLUX__*` env vars (backwards-compatible fallback)
//! 3. Standard PaaS fallbacks (`PORT`, `DATABASE_URL`, `REDIS_URL`, `VALKEY_URL`, `NATS_URL`, `SPECTRA_ADMIN_URL`, `SPECTRA_ADMIN_TOKEN`)
//! 4. TOML configuration file / built-in defaults

use super::FluxConfig;

fn env_non_empty(keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Ok(val) = std::env::var(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn env_bool(keys: &[&str]) -> Option<bool> {
    let raw = env_non_empty(keys)?;
    match raw.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn env_u16(keys: &[&str]) -> Option<u16> {
    env_non_empty(keys)?.parse::<u16>().ok()
}

fn env_u64(keys: &[&str]) -> Option<u64> {
    env_non_empty(keys)?.parse::<u64>().ok()
}

fn env_usize(keys: &[&str]) -> Option<usize> {
    env_non_empty(keys)?.parse::<usize>().ok()
}

impl FluxConfig {
    /// Applies all canonical single-underscore `FLUX_*` environment variable overrides
    /// (with backwards-compatible `FLUX__*` and standard PaaS fallbacks).
    pub fn apply_env_overrides(&mut self) {
        // 1. Primary HTTP Listener
        if let Some(h) = env_non_empty(&["FLUX_HOST", "FLUX__HOST"]) {
            self.host = h;
        }
        if let Some(p) = env_u16(&["FLUX_PORT", "FLUX__PORT", "PORT"]) {
            self.port = p;
        }

        // 2. Admin / Control-Plane Listener
        if let Some(b) = env_bool(&["FLUX_ADMIN_ENABLED", "FLUX__ADMIN__ENABLED"]) {
            self.admin.enabled = b;
        }
        if let Some(addr) = env_non_empty(&["FLUX_ADMIN_BIND_ADDR", "FLUX__ADMIN__BIND_ADDR"]) {
            self.admin.bind_addr = addr;
        }
        if let Some(b) = env_bool(&["FLUX_ADMIN_ENABLE_UI", "FLUX__ADMIN__ENABLE_UI"]) {
            self.admin.enable_ui = b;
        }

        // 3. Broker
        if let Some(m) = env_non_empty(&["FLUX_BROKER_METHOD", "FLUX__BROKER__METHOD"]) {
            self.broker.method = m;
        }
        if let Some(a) = env_non_empty(&["FLUX_BROKER_ADDR", "FLUX__BROKER__ADDR", "NATS_URL"]) {
            self.broker.addr = a;
        }
        if let Some(g) = env_non_empty(&[
            "FLUX_BROKER_CONSUMER_GROUP",
            "FLUX__BROKER__CONSUMER_GROUP",
        ]) {
            self.broker.consumer_group = g;
        }

        // 4. Relational Database (PostgreSQL)
        if let Some(db_url) = env_non_empty(&[
            "FLUX_DATABASE_URL",
            "FLUX__DATABASE__URL",
            "DATABASE_URL",
        ]) {
            self.database.url = Some(db_url);
        }
        if let Some(n) = env_usize(&[
            "FLUX_DATABASE_MAX_CONNECTIONS",
            "FLUX__DATABASE__MAX_CONNECTIONS",
        ]) {
            if n > 0 {
                self.database.max_connections = n;
            }
        }
        if let Some(b) = env_bool(&[
            "FLUX_DATABASE_AUTO_MIGRATE",
            "FLUX__DATABASE__AUTO_MIGRATE",
        ]) {
            self.database.auto_migrate = b;
        }

        // 5. Decoupled Storage Tiers (`internal-storage` & `fluxcell-storage`)
        if let Some(u) = env_non_empty(&[
            "FLUX_INTERNAL_STORAGE_URL",
            "FLUX__INTERNAL_STORAGE__URL",
        ]) {
            self.internal_storage.url = u;
        }
        if let Some(u) = env_non_empty(&[
            "FLUX_FLUXCELL_STORAGE_URL",
            "FLUX__FLUXCELL_STORAGE__URL",
            "REDIS_URL",
            "VALKEY_URL",
        ]) {
            self.fluxcell_storage.url = u;
        }

        // 6. Gateway Admin URL & Token (SPECTRA_ADMIN_URL / SPECTRA_ADMIN_TOKEN standard)
        if let Some(url) = env_non_empty(&[
            "FLUX_GATEWAY_ADMIN_URL",
            "FLUX__GATEWAY_ADMIN_URL",
            "SPECTRA_ADMIN_URL",
        ]) {
            self.gateway_admin_url = Some(url);
        }
        if let Some(token) = env_non_empty(&[
            "FLUX_GATEWAY_ADMIN_TOKEN",
            "FLUX__GATEWAY_ADMIN_TOKEN",
            "SPECTRA_ADMIN_TOKEN",
        ]) {
            self.gateway_admin_token = Some(token);
        }

        // 7. Deployer Subsystem
        if let Some(b) = env_bool(&["FLUX_DEPLOYER_ENABLED", "FLUX__DEPLOYER__ENABLED"]) {
            self.deployer.enabled = b;
        }
        if let Some(dir) = env_non_empty(&[
            "FLUX_DEPLOYER_STORAGE_DIR",
            "FLUX__DEPLOYER__STORAGE_DIR",
            "FLUX_STORAGE_DIR",
            "FLUXCELLS_DIR",
        ]) {
            self.deployer.storage_dir = dir;
        }
        if let Some(b) = env_bool(&[
            "FLUX_DEPLOYER_DEV_UPLOAD_ENABLED",
            "FLUX__DEPLOYER__DEV_UPLOAD_ENABLED",
        ]) {
            self.deployer.dev_upload_enabled = b;
        }
        if let Some(b) = env_bool(&[
            "FLUX_DEPLOYER_EXTERNAL_DEPLOY_ENABLED",
            "FLUX__DEPLOYER__EXTERNAL_DEPLOY_ENABLED",
        ]) {
            self.deployer.external_deploy_enabled = b;
        }
        if let Some(b) = env_bool(&[
            "FLUX_DEPLOYER_REQUIRE_HTTPS",
            "FLUX__DEPLOYER__REQUIRE_HTTPS",
        ]) {
            self.deployer.require_https = b;
        }
        if let Some(b) = env_bool(&[
            "FLUX_DEPLOYER_ALLOW_GUEST_MIGRATIONS",
            "FLUX__DEPLOYER__ALLOW_GUEST_MIGRATIONS",
        ]) {
            self.deployer.allow_guest_migrations = b;
        }

        // 8. Auth TTL Overrides
        if let Some(secs) = env_u64(&[
            "FLUX_AUTH_MAGIC_LINK_TTL_SECS",
            "FLUX__AUTH__MAGIC_LINK_TTL_SECS",
        ]) {
            if secs > 0 {
                self.auth.magic_link_ttl_secs = secs;
            }
        }
        if let Some(secs) = env_u64(&[
            "FLUX_AUTH_SESSION_TTL_SECS",
            "FLUX__AUTH__SESSION_TTL_SECS",
        ]) {
            if secs > 0 {
                self.auth.session_ttl_secs = secs;
            }
        }

        // 9. Outbound Transactional Mailer (`FLUX_MAILER_*` overrides TOML `[mailer]`)
        if let Some(p) = env_non_empty(&["FLUX_MAILER_PROVIDER", "FLUX__MAILER__PROVIDER", "MAILER_PROVIDER"]) {
            self.mailer.provider = Some(p);
        }
        if let Some(k) = env_non_empty(&[
            "FLUX_MAILER_API_KEY",
            "FLUX_MAILER_RESEND_API_KEY",
            "FLUX_MAILER_MAILTRAP_API_TOKEN",
            "FLUX_MAILER_POSTMARK_API_TOKEN",
            "FLUX_MAILER_SENDGRID_API_KEY",
            "FLUX__MAILER__API_KEY",
            "FLUX__MAILER__RESEND_API_KEY",
            "FLUX__MAILER__MAILTRAP_API_TOKEN",
            "FLUX__MAILER__POSTMARK_API_TOKEN",
            "FLUX__MAILER__SENDGRID_API_KEY",
            "RESEND_API_KEY",
            "MAILTRAP_API_TOKEN",
            "POSTMARK_API_TOKEN",
            "SENDGRID_API_KEY",
        ]) {
            self.mailer.api_key = Some(k);
        }
        if let Some(e) = env_non_empty(&[
            "FLUX_MAILER_FROM_EMAIL",
            "FLUX_MAILER_FROM",
            "FLUX__MAILER__FROM_EMAIL",
            "FLUX__MAILER__FROM",
            "EMAIL_FROM",
        ]) {
            self.mailer.from_email = Some(e);
        }
        if let Some(n) = env_non_empty(&[
            "FLUX_MAILER_FROM_NAME",
            "FLUX__MAILER__FROM_NAME",
            "EMAIL_FROM_NAME",
        ]) {
            self.mailer.from_name = Some(n);
        }
        if let Some(a) = env_non_empty(&["FLUX_MAILER_APP_NAME", "FLUX__MAILER__APP_NAME", "APP_NAME"]) {
            self.mailer.app_name = Some(a);
        }
        if let Some(l) = env_non_empty(&["FLUX_MAILER_LOGO_URL", "FLUX__MAILER__LOGO_URL", "APP_LOGO_URL"]) {
            self.mailer.logo_url = Some(l);
        }
        if let Some(c) = env_non_empty(&[
            "FLUX_MAILER_ACCENT_COLOR",
            "FLUX__MAILER__ACCENT_COLOR",
            "APP_ACCENT_COLOR",
        ]) {
            self.mailer.accent_color = Some(c);
        }
        if let Some(b) = env_non_empty(&[
            "FLUX_MAILER_BASE_URL",
            "FLUX__MAILER__BASE_URL",
            "APP_BASE_URL",
            "PUBLIC_APP_URL",
        ]) {
            self.mailer.base_url = Some(b);
        }
        if let Some(m) = env_non_empty(&[
            "FLUX_MAILER_MAILTRAP_INBOX_ID",
            "FLUX__MAILER__MAILTRAP_INBOX_ID",
            "MAILTRAP_INBOX_ID",
        ]) {
            self.mailer.mailtrap_inbox_id = Some(m);
        }
        if let Some(h) = env_non_empty(&["FLUX_MAILER_SMTP_HOST", "FLUX__MAILER__SMTP_HOST", "SMTP_HOST"]) {
            self.mailer.smtp_host = Some(h);
        }
        if let Some(p) = env_u16(&["FLUX_MAILER_SMTP_PORT", "FLUX__MAILER__SMTP_PORT", "SMTP_PORT"]) {
            self.mailer.smtp_port = Some(p);
        }
        if let Some(u) = env_non_empty(&["FLUX_MAILER_SMTP_USER", "FLUX__MAILER__SMTP_USER", "SMTP_USER"]) {
            self.mailer.smtp_user = Some(u);
        }
        if let Some(pass) = env_non_empty(&["FLUX_MAILER_SMTP_PASS", "FLUX__MAILER__SMTP_PASS", "SMTP_PASS"]) {
            self.mailer.smtp_pass = Some(pass);
        }
        if let Some(sec) = env_bool(&["FLUX_MAILER_SMTP_SECURE", "FLUX__MAILER__SMTP_SECURE", "SMTP_SECURE"]) {
            self.mailer.smtp_secure = Some(sec);
        }

        // 10. General-purpose shared fluxcell config overrides: FLUX_CONFIG_<KEY> (or legacy FLUX__CONFIG__<KEY>)
        for (k, v) in std::env::vars() {
            if let Some(rest) = k
                .strip_prefix("FLUX_CONFIG_")
                .or_else(|| k.strip_prefix("FLUX__CONFIG__"))
            {
                if !rest.is_empty() {
                    self.config.insert(rest.to_lowercase(), v);
                }
            }
        }

        // 11. Trace payload redaction mode & boot-time ceiling
        if let Some(v) = env_non_empty(&[
            "FLUX_TRACE_PAYLOAD_MODE",
            "FLUX__TELEMETRY__TRACE_PAYLOAD_MODE",
        ]) {
            if let Some(mode) = crate::telemetry::TracePayloadMode::from_str_lossy(&v) {
                self.telemetry.trace_payload_mode = mode;
            }
        }
        if let Some(v) = env_non_empty(&[
            "FLUX_MAX_TRACE_PAYLOAD_MODE",
            "FLUX__TELEMETRY__MAX_TRACE_PAYLOAD_MODE",
        ]) {
            if let Some(mode) = crate::telemetry::TracePayloadMode::from_str_lossy(&v) {
                self.telemetry.max_trace_payload_mode = mode;
            }
        }

        // 12. Debug toggles & storage-tier synchronization
        self.debug.apply_env_overrides();
        self.sync_storage_tiers();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_single_underscore_env_vars_override_and_take_precedence_over_double() {
        let _guard = super::super::tests::ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let vars = [
            ("FLUX_HOST", "0.0.0.0"),
            ("FLUX_PORT", "9091"),
            ("FLUX_ADMIN_ENABLED", "true"),
            ("FLUX_ADMIN_BIND_ADDR", "0.0.0.0:9091"),
            ("FLUX__ADMIN__BIND_ADDR", "127.0.0.1:3001"),
            ("FLUX_ADMIN_ENABLE_UI", "false"),
            ("FLUX_BROKER_METHOD", "nats"),
            ("FLUX_BROKER_ADDR", "nats://nats.railway.internal:4222"),
            ("FLUX_DATABASE_URL", "postgres://user:pass@pg:5432/app"),
            ("FLUX_DEPLOYER_ENABLED", "true"),
            ("FLUX_DEPLOYER_DEV_UPLOAD_ENABLED", "true"),
            ("FLUX_DEPLOYER_EXTERNAL_DEPLOY_ENABLED", "true"),
            ("FLUX_INTERNAL_STORAGE_URL", "kevy://embedded"),
            ("FLUX_FLUXCELL_STORAGE_URL", "redis://redis:6379"),
            ("FLUX_MAILER_PROVIDER", "resend"),
            ("FLUX_MAILER_API_KEY", "re_test_key_12345"),
            ("FLUX_MAILER_FROM_EMAIL", "auth@example.org"),
        ];
        unsafe {
            for (k, v) in vars {
                std::env::set_var(k, v);
            }
        }

        let mut cfg = FluxConfig::default_local();
        // Simulate spectra-flux.toml having `provider = "console"`
        cfg.mailer.provider = Some("console".to_string());
        cfg.apply_env_overrides();

        assert_eq!(cfg.host, "0.0.0.0");
        assert_eq!(cfg.port, 9091);
        assert!(cfg.admin.enabled);
        assert_eq!(cfg.admin.bind_addr, "0.0.0.0:9091");
        assert!(!cfg.admin.enable_ui);
        assert_eq!(cfg.broker.method, "nats");
        assert_eq!(cfg.broker.addr, "nats://nats.railway.internal:4222");
        assert_eq!(
            cfg.database.url.as_deref(),
            Some("postgres://user:pass@pg:5432/app")
        );
        assert!(cfg.deployer.enabled);
        assert!(cfg.deployer.dev_upload_enabled);
        assert!(cfg.deployer.external_deploy_enabled);
        assert_eq!(cfg.internal_storage.url, "kevy://embedded");
        assert_eq!(cfg.fluxcell_storage.url, "redis://redis:6379");
        assert_eq!(cfg.mailer.provider.as_deref(), Some("resend"));
        assert_eq!(cfg.mailer.api_key.as_deref(), Some("re_test_key_12345"));
        assert_eq!(cfg.mailer.from_email.as_deref(), Some("auth@example.org"));

        let registry = crate::mailer::MailerRegistry::from_config(&cfg.mailer);
        assert_eq!(registry.default_config.provider, crate::mailer::MailerProvider::Resend);
        assert_eq!(registry.default_config.api_key.as_deref(), Some("re_test_key_12345"));
        assert_eq!(registry.default_config.from_email, "auth@example.org");

        unsafe {
            for (k, _) in vars {
                std::env::remove_var(k);
            }
        }
    }

    #[test]
    fn test_gateway_admin_token_env_loading_and_redaction() {
        let _guard = super::super::tests::ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        unsafe {
            std::env::remove_var("FLUX_GATEWAY_ADMIN_TOKEN");
            std::env::remove_var("FLUX__GATEWAY_ADMIN_TOKEN");
            std::env::set_var("SPECTRA_ADMIN_TOKEN", "super-secret-admin-token");
        }

        let mut cfg = FluxConfig::default_local();
        cfg.apply_env_overrides();
        assert_eq!(
            cfg.gateway_admin_token.as_deref(),
            Some("super-secret-admin-token")
        );

        // Secret must be redacted in Debug output and omitted from sanitized JSON
        let debug_str = format!("{:?}", cfg);
        assert!(!debug_str.contains("super-secret-admin-token"));
        assert!(debug_str.contains("[REDACTED]"));

        let sanitized = cfg.to_sanitized_json("test");
        let sanitized_str = sanitized.to_string();
        assert!(!sanitized_str.contains("super-secret-admin-token"));
        assert_eq!(sanitized["gatewayAdminTokenConfigured"], serde_json::json!(true));

        // Canonical FLUX_GATEWAY_ADMIN_TOKEN overrides SPECTRA_ADMIN_TOKEN
        unsafe {
            std::env::set_var("FLUX_GATEWAY_ADMIN_TOKEN", "flux-specific-token");
        }
        cfg.apply_env_overrides();
        assert_eq!(
            cfg.gateway_admin_token.as_deref(),
            Some("flux-specific-token")
        );

        unsafe {
            std::env::remove_var("FLUX_GATEWAY_ADMIN_TOKEN");
            std::env::remove_var("FLUX__GATEWAY_ADMIN_TOKEN");
            std::env::remove_var("SPECTRA_ADMIN_TOKEN");
        }
    }
}
