use super::{default_true, MAX_TIMEOUT_MS, MIN_TIMEOUT_MS};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedExecutionConfig {
    pub profile: String,
    pub timeout_ms: u64,
    pub max_instances: usize,
    pub offload: OffloadStrategy,
    pub max_memory_bytes: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OffloadStrategy {
    BlockingPool,
    DedicatedWorker,
    Inline,
}

impl Default for OffloadStrategy {
    fn default() -> Self {
        Self::BlockingPool
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct ExecutionProfileConfig {
    pub timeout_ms: u64,
    #[serde(default = "default_max_instances")]
    pub max_instances: usize,
    #[serde(default)]
    pub offload: OffloadStrategy,
    #[serde(default)]
    pub max_memory_mb: Option<usize>,
}

fn default_max_instances() -> usize {
    16
}

impl ExecutionProfileConfig {
    pub fn validate(&self, name: &str) -> Result<()> {
        if self.timeout_ms < MIN_TIMEOUT_MS || self.timeout_ms > MAX_TIMEOUT_MS {
            return Err(anyhow::anyhow!(
                "Execution profile '{}' timeout_ms ({}) out of bounds: must be between {}ms and {}ms",
                name,
                self.timeout_ms,
                MIN_TIMEOUT_MS,
                MAX_TIMEOUT_MS
            ));
        }
        if self.max_instances == 0 {
            return Err(anyhow::anyhow!(
                "Execution profile '{}' max_instances must be greater than 0",
                name
            ));
        }
        Ok(())
    }
}

pub fn default_profiles() -> HashMap<String, ExecutionProfileConfig> {
    let mut m = HashMap::new();
    m.insert(
        "standard".to_string(),
        ExecutionProfileConfig {
            timeout_ms: 10_000,
            max_instances: 12,
            offload: OffloadStrategy::BlockingPool,
            max_memory_mb: Some(32),
        },
    );
    m.insert(
        "extended".to_string(),
        ExecutionProfileConfig {
            timeout_ms: 120_000,
            max_instances: 8,
            offload: OffloadStrategy::BlockingPool,
            max_memory_mb: Some(64),
        },
    );
    m.insert(
        "batch".to_string(),
        ExecutionProfileConfig {
            timeout_ms: 300_000,
            max_instances: 1,
            offload: OffloadStrategy::DedicatedWorker,
            max_memory_mb: Some(128),
        },
    );
    m
}

#[derive(Debug, Clone, Deserialize)]
pub struct FluxcellConfig {
    pub wasm_module: String,
    pub mount_path: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub subscriptions: Option<Vec<String>>,
    #[serde(default)]
    pub profile: Option<String>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub max_memory_mb: Option<usize>,
    #[serde(default)]
    pub max_instances: Option<usize>,
    /// Explicit host capability allowlist (e.g. ["db", "kv", "mailer", "crypto.password", "crypto.jwt", "migrations"]).
    #[serde(default)]
    pub capabilities: Option<Vec<String>>,
    /// Generic fluxcell-scoped configuration (`[fluxcells.<name>.config]`).
    #[serde(default = "default_empty_json_obj")]
    pub config: serde_json::Value,
    /// Per-app configuration overrides (`[fluxcells.<name>.apps.<app_id>]`).
    #[serde(default, alias = "tenants")]
    pub apps: HashMap<String, serde_json::Value>,
}

fn default_empty_json_obj() -> serde_json::Value {
    serde_json::json!({})
}

impl FluxcellConfig {
    /// Returns the effective capability set for this fluxcell.
    /// Privileged capabilities (`crypto.password`, `crypto.jwt`, `mailer`, `migrations`)
    /// are NEVER granted implicitly and must be explicitly listed.
    pub fn effective_capabilities(&self) -> std::collections::HashSet<String> {
        match &self.capabilities {
            Some(list) => list.iter().map(|s| s.trim().to_ascii_lowercase()).collect(),
            None => ["kv", "config", "broker", "db", "services"]
                .into_iter()
                .map(|s| s.to_string())
                .collect(),
        }
    }

    /// Merges `[fluxcells.<name>.config]` with `[fluxcells.<name>.apps.<app_id>]` (shallow/deep JSON object merge).
    pub fn resolve_app_config(&self, app_id: Option<&str>) -> serde_json::Value {
        let mut merged = if self.config.is_object() {
            self.config.clone()
        } else {
            serde_json::json!({})
        };

        if let Some(id) = app_id.map(str::trim).filter(|s| !s.is_empty()) {
            let app_ov = self.apps.get(id).or_else(|| {
                let lower = id.to_ascii_lowercase();
                self.apps
                    .iter()
                    .find(|(k, _)| k.to_ascii_lowercase() == lower)
                    .map(|(_, v)| v)
            });
            if let Some(ov) = app_ov {
                merge_json_objects(&mut merged, ov);
            }
        }
        merged
    }
}

fn merge_json_objects(base: &mut serde_json::Value, overlay: &serde_json::Value) {
    match (base, overlay) {
        (serde_json::Value::Object(b), serde_json::Value::Object(o)) => {
            for (k, v) in o {
                match b.get_mut(k) {
                    Some(existing) if existing.is_object() && v.is_object() => {
                        merge_json_objects(existing, v);
                    }
                    _ => {
                        b.insert(k.clone(), v.clone());
                    }
                }
            }
        }
        (b, o) => {
            *b = o.clone();
        }
    }
}
