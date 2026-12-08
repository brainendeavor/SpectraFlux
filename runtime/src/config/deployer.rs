use super::{default_false, default_true};
use serde::{Deserialize, Serialize};

fn default_max_wasm_size() -> usize {
    20 * 1024 * 1024 // 20 MB
}

fn default_storage_dir() -> String {
    "fluxcells".to_string()
}

#[derive(Debug, Clone, Deserialize)]
pub struct DeployerConfig {
    #[serde(default = "default_false")]
    pub enabled: bool,
    #[serde(default = "default_false")]
    pub external_deploy_enabled: bool,
    #[serde(default = "default_false")]
    pub dev_upload_enabled: bool,
    #[serde(default = "default_false")]
    pub auto_activate: bool,
    #[serde(default)]
    pub allowed_artifact_hosts: Vec<String>,
    #[serde(default = "default_true")]
    pub require_https: bool,
    #[serde(default = "default_true")]
    pub block_private_networks: bool,
    #[serde(default = "default_max_wasm_size")]
    pub max_wasm_size_bytes: usize,
    #[serde(default = "default_storage_dir")]
    pub storage_dir: String,
    /// Fail-safe default: uploaded guest `.wasm` modules cannot execute DDL migrations unless opted in.
    #[serde(default = "default_false")]
    pub allow_guest_migrations: bool,
}

impl Default for DeployerConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            external_deploy_enabled: false,
            dev_upload_enabled: false,
            auto_activate: false,
            allowed_artifact_hosts: Vec::new(),
            require_https: true,
            block_private_networks: true,
            max_wasm_size_bytes: default_max_wasm_size(),
            storage_dir: default_storage_dir(),
            allow_guest_migrations: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResilienceConfig {
    #[serde(default = "default_max_retries")]
    pub max_retries: u32,
    #[serde(default = "default_backoff_initial_ms")]
    pub backoff_initial_ms: u64,
    #[serde(default = "default_backoff_max_ms")]
    pub backoff_max_ms: u64,
    #[serde(default = "default_dlq_topic_prefix")]
    pub dlq_topic_prefix: String,
    #[serde(default = "default_dlq_enabled")]
    pub dlq_enabled: bool,
}

fn default_max_retries() -> u32 {
    3
}

fn default_backoff_initial_ms() -> u64 {
    200
}

fn default_backoff_max_ms() -> u64 {
    10_000
}

fn default_dlq_topic_prefix() -> String {
    "dlq.".to_string()
}

fn default_dlq_enabled() -> bool {
    true
}

impl Default for ResilienceConfig {
    fn default() -> Self {
        Self {
            max_retries: default_max_retries(),
            backoff_initial_ms: default_backoff_initial_ms(),
            backoff_max_ms: default_backoff_max_ms(),
            dlq_topic_prefix: default_dlq_topic_prefix(),
            dlq_enabled: default_dlq_enabled(),
        }
    }
}
