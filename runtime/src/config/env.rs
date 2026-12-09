//! Curated single-underscore (`FLUX_*`) 12-factor environment variable overrides.
//!
//! Precedence order:
//! 1. Canonical single-underscore `FLUX_*` env vars (e.g. `FLUX_ADMIN_BIND_ADDR`, `FLUX_BROKER_ADDR`)
//! 2. Legacy double-underscore `FLUX__*` env vars (backwards-compatible fallback)
//! 3. Standard PaaS fallbacks (`PORT`, `DATABASE_URL`, `REDIS_URL`, `VALKEY_URL`, `NATS_URL`, `SPECTRA_ADMIN_URL`)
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

        // 6. Gateway Admin URL (SPECTRA_ADMIN_URL standard)
        if let Some(url) = env_non_empty(&[
            "FLUX_GATEWAY_ADMIN_URL",
            "FLUX__GATEWAY_ADMIN_URL",
            "SPECTRA_ADMIN_URL",
        ]) {
            self.gateway_admin_url = Some(url);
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

        // 9. General-purpose shared fluxcell config overrides: FLUX_CONFIG_<KEY> (or legacy FLUX__CONFIG__<KEY>)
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

        // 10. Debug toggles & storage-tier synchronization
        self.debug.apply_env_overrides();
        self.sync_storage_tiers();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    static ENV_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn test_single_underscore_env_vars_override_and_take_precedence_over_double() {
        let _guard = ENV_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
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
        ];
        unsafe {
            for (k, v) in vars {
                std::env::set_var(k, v);
            }
        }

        let mut cfg = FluxConfig::default_local();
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

        unsafe {
            for (k, _) in vars {
                std::env::remove_var(k);
            }
        }
    }
}
