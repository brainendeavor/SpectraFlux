use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Deserialize)]
pub struct BrokerConfig {
    #[serde(default = "default_broker_method")]
    pub method: String,
    #[serde(default = "default_broker_addr")]
    pub addr: String,
    #[serde(default)]
    pub stream: Option<String>,
    #[serde(default = "default_consumer_group")]
    pub consumer_group: String,
}

fn default_broker_method() -> String {
    "in_memory".to_string()
}

fn default_broker_addr() -> String {
    "localhost".to_string()
}

fn default_consumer_group() -> String {
    "spectra-flux-workers".to_string()
}

impl Default for BrokerConfig {
    fn default() -> Self {
        Self {
            method: default_broker_method(),
            addr: default_broker_addr(),
            stream: None,
            consumer_group: default_consumer_group(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InternalStorageConfig {
    #[serde(default = "default_internal_storage_url")]
    pub url: String,
}

pub fn default_internal_storage_url() -> String {
    "kevy://embedded".to_string()
}

impl Default for InternalStorageConfig {
    fn default() -> Self {
        Self {
            url: default_internal_storage_url(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FluxcellStorageConfig {
    #[serde(default = "default_fluxcell_storage_url")]
    pub url: String,
}

pub fn default_fluxcell_storage_url() -> String {
    "kevy:///data/fluxcell-storage.kevy".to_string()
}

impl Default for FluxcellStorageConfig {
    fn default() -> Self {
        Self {
            url: default_fluxcell_storage_url(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct StorageConfig {
    #[serde(default = "default_storage_backend")]
    pub backend: String,
    #[serde(default)]
    pub addr: Option<String>,
}

pub(super) fn default_storage_backend() -> String {
    "embedded_kevy".to_string()
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            backend: default_storage_backend(),
            addr: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct DatabaseInstanceConfig {
    pub url: String,
    #[serde(default = "default_db_max_connections")]
    pub max_connections: usize,
    #[serde(default)]
    pub driver: Option<String>,
    #[serde(default = "default_auto_migrate")]
    pub auto_migrate: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DatabaseConfig {
    pub url: Option<String>,
    #[serde(default = "default_db_max_connections")]
    pub max_connections: usize,
    #[serde(default = "default_auto_migrate")]
    pub auto_migrate: bool,
}

fn default_db_max_connections() -> usize {
    16
}

fn default_auto_migrate() -> bool {
    true
}

impl Default for DatabaseConfig {
    fn default() -> Self {
        Self {
            url: std::env::var("FLUX_DATABASE_URL")
                .or_else(|_| std::env::var("FLUX__DATABASE__URL"))
                .or_else(|_| std::env::var("DATABASE_URL"))
                .ok(),
            max_connections: default_db_max_connections(),
            auto_migrate: std::env::var("FLUX_DATABASE_AUTO_MIGRATE")
                .or_else(|_| std::env::var("FLUX__DATABASE__AUTO_MIGRATE"))
                .map(|v| v != "false" && v != "0")
                .unwrap_or(true),
        }
    }
}

/// In-memory read-only shared configuration store for sandboxed fluxcells
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConfigStore {
    entries: HashMap<String, String>,
}

impl ConfigStore {
    pub fn new(entries: HashMap<String, String>) -> Self {
        Self { entries }
    }

    pub fn get(&self, key: &str) -> Option<String> {
        self.entries.get(key).cloned()
    }

    pub fn list(&self) -> HashMap<String, String> {
        self.entries.clone()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}
