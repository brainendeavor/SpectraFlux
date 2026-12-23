use crate::config::FluxConfig;
use crate::mailer::MailerRegistry;
use sha2::Digest;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

/// Lock-free, dynamically swappable chassis state for SpectraFlux.
/// Enables line-rate zero-lock request reads with atomic hot-reloading of configuration,
/// multi-tenant mailer credentials, execution profiles, and topology settings.
#[derive(Clone, Debug)]
pub struct DynamicChassisState {
    pub version: u64,
    pub updated_at_epoch_ms: u64,
    pub config_hash: String,
    pub config_path: String,
    pub seed_config_path: String,
    pub seed_raw_config: Arc<String>,
    pub using_override: bool,
    pub local_store: Arc<dyn crate::config::PersistentConfigStore>,
    pub shared_store: Option<Arc<dyn crate::config::PersistentConfigStore>>,
    pub raw_config: Arc<String>,
    pub config: Arc<FluxConfig>,
    pub mailer_registry: Arc<MailerRegistry>,
    pub service_registry: Arc<crate::services::ServiceRegistry>,
    pub config_store: Arc<crate::config::ConfigStore>,
    pub broker_registry: Arc<crate::broker::BrokerRegistry>,
}

impl DynamicChassisState {
    pub fn new(
        config: FluxConfig,
        raw_config: String,
        config_path: String,
        version: u64,
    ) -> Self {
        let hash = format!("{:x}", sha2::Sha256::digest(raw_config.as_bytes()));
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let mailer_registry = Arc::new(MailerRegistry::from_config(&config.mailer));
        let service_registry = Arc::new(
            crate::services::ServiceRegistry::from_config(&config.services)
                .unwrap_or_default(),
        );
        let config_store = Arc::new(crate::config::ConfigStore::new(config.config.clone()));
        let mut broker_reg = crate::broker::BrokerRegistry::new();
        if config.broker.method == "in_memory" || config.broker.method == "memory" {
            let (b, _) = crate::broker::InMemoryBroker::new(1024);
            broker_reg.register("default", Arc::new(b), true);
        }
        let broker_registry = Arc::new(broker_reg);

        let local_store: Arc<dyn crate::config::PersistentConfigStore> =
            if !config_path.is_empty()
                && config_path != "built-in default (in-memory)"
                && config_path != "environment overrides"
            {
                Arc::new(crate::config::FileConfigStore::new(&config_path))
            } else {
                Arc::new(crate::config::MemoryConfigStore::new(None))
            };
        let raw_arc = Arc::new(raw_config);

        Self {
            version,
            updated_at_epoch_ms: now_ms,
            config_hash: hash,
            seed_config_path: config_path.clone(),
            config_path,
            seed_raw_config: raw_arc.clone(),
            using_override: false,
            local_store,
            shared_store: None,
            raw_config: raw_arc,
            config: Arc::new(config),
            mailer_registry,
            service_registry,
            config_store,
            broker_registry,
        }
    }

    pub fn with_broker_registry(mut self, registry: Arc<crate::broker::BrokerRegistry>) -> Self {
        self.broker_registry = registry;
        self
    }

    pub fn with_config_stores(
        mut self,
        seed_config_path: String,
        seed_raw_config: Arc<String>,
        using_override: bool,
        local_store: Arc<dyn crate::config::PersistentConfigStore>,
        shared_store: Option<Arc<dyn crate::config::PersistentConfigStore>>,
    ) -> Self {
        self.seed_config_path = seed_config_path;
        self.seed_raw_config = seed_raw_config;
        self.using_override = using_override;
        self.local_store = local_store;
        self.shared_store = shared_store;
        self
    }

    pub fn new_from_toml(
        toml_str: &str,
        config_path: String,
        version: u64,
    ) -> anyhow::Result<Self> {
        let cfg = FluxConfig::from_toml_str(toml_str)?;
        Ok(Self::new(cfg, toml_str.to_string(), config_path, version))
    }
}

impl Default for DynamicChassisState {
    fn default() -> Self {
        Self::new(
            FluxConfig::default_local(),
            String::new(),
            "spectra-flux.toml".to_string(),
            1,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dynamic_chassis_state_lifecycle() {
        let toml_content = r#"
            port = 8085
            host = "127.0.0.1"

            [mailer]
            provider = "resend"
            api_key = "re_test_key"
            from_email = "root@example.com"

            [mailer.tenants.tenant_alpha]
            provider = "resend"
            api_key = "re_tenant_alpha_key"
            from_email = "auth@tenant-alpha.example.com"
        "#;

        let state = DynamicChassisState::new_from_toml(
            toml_content,
            "test-flux.toml".to_string(),
            1,
        )
        .expect("Valid state parsing");

        assert_eq!(state.version, 1);
        assert_eq!(state.config.port, 8085);
        assert!(!state.config_hash.is_empty());

        let alpha_cfg = state.mailer_registry.get_config(Some("tenant_alpha"));
        assert_eq!(alpha_cfg.from_email, "auth@tenant-alpha.example.com");

        let default_cfg = state.mailer_registry.get_config(None);
        assert_eq!(default_cfg.from_email, "root@example.com");
    }
}
