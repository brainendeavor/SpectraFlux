use super::{FluxcellWasmConfig, WasmCircuitBreaker};
use std::collections::HashMap;
use std::sync::Arc;
use wasmtime::{InstancePre, Module, StoreLimits};

/// Lightweight synchronous semaphore enforcing hard `max_instances` concurrency bounds
/// across both Tokio blocking threads and synchronous callers (zero runtime dependency).
pub(in crate::wasm) struct ConcurrencyLimiter {
    state: std::sync::Mutex<usize>,
    cvar: std::sync::Condvar,
}

pub(in crate::wasm) struct ConcurrencyPermit<'a> {
    limiter: &'a ConcurrencyLimiter,
}

impl ConcurrencyLimiter {
    pub(in crate::wasm) fn new(max_permits: usize) -> Self {
        Self {
            state: std::sync::Mutex::new(max_permits.max(1)),
            cvar: std::sync::Condvar::new(),
        }
    }

    pub(in crate::wasm) fn acquire(&self) -> ConcurrencyPermit<'_> {
        let mut avail = self.state.lock().unwrap_or_else(|e| e.into_inner());
        while *avail == 0 {
            avail = self.cvar.wait(avail).unwrap_or_else(|e| e.into_inner());
        }
        *avail -= 1;
        ConcurrencyPermit { limiter: self }
    }
}

impl Drop for ConcurrencyPermit<'_> {
    fn drop(&mut self) {
        let mut avail = self.limiter.state.lock().unwrap_or_else(|e| e.into_inner());
        *avail += 1;
        self.limiter.cvar.notify_one();
    }
}

pub(in crate::wasm) struct RegisteredFluxcell {
    #[allow(dead_code)]
    pub(in crate::wasm) name: String,
    #[allow(dead_code)]
    pub(in crate::wasm) module: Arc<Module>,
    pub(in crate::wasm) instance_pre: InstancePre<HostState>,
    pub(in crate::wasm) config: FluxcellWasmConfig,
    pub(in crate::wasm) circuit_breaker: Arc<WasmCircuitBreaker>,
    pub(in crate::wasm) subscriptions: Vec<String>,
    pub(in crate::wasm) routes: Vec<crate::http::RouteDefinition>,
    pub(in crate::wasm) migrations: Vec<crate::db::migrations::MigrationSpec>,
    pub(in crate::wasm) concurrency: ConcurrencyLimiter,
}

pub(in crate::wasm) struct HostState {
    pub(in crate::wasm) limits: StoreLimits,
    pub(in crate::wasm) fluxcell_name: String,
    pub(in crate::wasm) internal_storage: Option<Arc<dyn crate::storage::FluxStorage>>,
    pub(in crate::wasm) fluxcell_storage: Option<Arc<dyn crate::storage::FluxStorage>>,
    pub(in crate::wasm) db_registry: Option<Arc<crate::db::DatabaseRegistry>>,
    pub(in crate::wasm) broker: Option<Arc<dyn crate::broker::BrokerConsumerAdapter>>,
    pub(in crate::wasm) broker_registry: Option<Arc<crate::broker::BrokerRegistry>>,
    pub(in crate::wasm) service_registry: Option<Arc<crate::services::ServiceRegistry>>,
    pub(in crate::wasm) config_store: Option<Arc<crate::config::ConfigStore>>,
    pub(in crate::wasm) dynamic_state: Option<Arc<arc_swap::ArcSwap<crate::dynamic_state::DynamicChassisState>>>,
    pub(in crate::wasm) key_manager: crate::auth_core::jwt::KeyManager,
    pub(in crate::wasm) active_transactions: HashMap<u64, Box<dyn crate::db::FluxTx>>,
    pub(in crate::wasm) next_tx_id: u64,
    pub(in crate::wasm) current_command_id: Option<String>,
    pub(in crate::wasm) active_host_spans: Vec<crate::telemetry::HostCallSpan>,
}

impl HostState {
    /// Checks whether this fluxcell has been granted a given host capability.
    /// Privileged capabilities (`crypto.password`, `crypto.jwt`, `mailer`, `migrations`)
    /// must be explicitly listed in `[fluxcells.<name>].capabilities`.
    pub fn has_capability(&self, cap: &str) -> bool {
        let cap_lower = cap.trim().to_ascii_lowercase();
        if let Some(ref ds) = self.dynamic_state {
            let state = ds.load();
            if let Some(cell_cfg) = state.config.fluxcells.get(&self.fluxcell_name) {
                return cell_cfg.effective_capabilities().contains(&cap_lower);
            }
        }
        // Safe baseline when no dynamic_state / config entry is attached (unit tests)
        matches!(cap_lower.as_str(), "kv" | "config" | "broker" | "db" | "services")
    }

    /// Namespaces guest `fluxcell-storage` keys as `cell:<fluxcell_name>:<key>` to prevent
    /// cross-fluxcell key collision or snooping.
    pub fn scoped_kv_key(&self, raw_key: &str) -> String {
        if self.fluxcell_name.is_empty() {
            raw_key.to_string()
        } else {
            format!("cell:{}:{}", self.fluxcell_name, raw_key)
        }
    }

    /// Resolves merged `[fluxcells.<name>.config]` + `[fluxcells.<name>.apps.<app_id>]` JSON.
    pub fn get_scoped_app_config(&self, app_id: Option<&str>) -> serde_json::Value {
        if let Some(ref ds) = self.dynamic_state {
            let state = ds.load();
            if let Some(cell_cfg) = state.config.fluxcells.get(&self.fluxcell_name) {
                return cell_cfg.resolve_app_config(app_id);
            }
        }
        serde_json::json!({})
    }
    pub fn get_config(&self, key: &str) -> Option<String> {
        if let Some(ref ds) = self.dynamic_state {
            let state = ds.load();
            if let Some(val) = state.config_store.get(key) {
                return Some(val);
            }
        }
        self.config_store.as_ref().and_then(|cs| cs.get(key))
    }

    pub fn get_service_registry(&self) -> Option<Arc<crate::services::ServiceRegistry>> {
        if let Some(ref ds) = self.dynamic_state {
            return Some(ds.load().service_registry.clone());
        }
        self.service_registry.clone()
    }

    pub fn get_broker_registry(&self) -> Option<Arc<crate::broker::BrokerRegistry>> {
        if let Some(ref ds) = self.dynamic_state {
            return Some(ds.load().broker_registry.clone());
        }
        self.broker_registry.clone()
    }
}
