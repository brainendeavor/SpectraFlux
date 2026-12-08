mod abi;
mod bindings;
mod builtins;
mod circuit_breaker;
mod host_state;

pub use circuit_breaker::{
    CircuitBreakerConfig, CircuitPermission, CircuitState, WasmCircuitBreaker,
};

use host_state::{HostState, RegisteredFluxcell};

use anyhow::{anyhow, Context, Result};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use wasmtime::*;

#[derive(Debug, Clone)]
pub struct FluxcellWasmConfig {
    pub profile: String,
    pub timeout_ms: u64,
    pub max_memory_bytes: usize,
    pub max_instances: usize,
    pub offload: crate::config::OffloadStrategy,
    pub circuit_breaker: CircuitBreakerConfig,
}

impl Default for FluxcellWasmConfig {
    fn default() -> Self {
        Self {
            profile: "standard".to_string(),
            timeout_ms: 10_000,
            max_memory_bytes: 16 * 1024 * 1024, // 16 MB
            max_instances: 16,
            offload: crate::config::OffloadStrategy::BlockingPool,
            circuit_breaker: CircuitBreakerConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct GuestMetadata {
    pub subscriptions: Vec<String>,
    pub routes: Vec<crate::http::RouteDefinition>,
    pub migrations: Vec<crate::db::migrations::MigrationSpec>,
    pub version: Option<String>,
    pub git_hash: Option<String>,
    pub build_time: Option<String>,
    pub profile: Option<String>,
    pub timeout_ms: Option<u64>,
    pub max_memory_mb: Option<usize>,
}

#[derive(Clone)]
pub struct WasmHost {
    engine: Engine,
    linker: Arc<Linker<HostState>>,
    epoch_tick_interval_ms: u64,
    ticker_running: Arc<AtomicBool>,
    fluxcells: Arc<RwLock<HashMap<String, Arc<RegisteredFluxcell>>>>,
    #[allow(dead_code)]
    internal_storage: Option<Arc<dyn crate::storage::FluxStorage>>,
    #[allow(dead_code)]
    fluxcell_storage: Option<Arc<dyn crate::storage::FluxStorage>>,
    db_registry: Option<Arc<crate::db::DatabaseRegistry>>,
    broker: Option<Arc<dyn crate::broker::BrokerConsumerAdapter>>,
    broker_registry: Option<Arc<crate::broker::BrokerRegistry>>,
    service_registry: Option<Arc<crate::services::ServiceRegistry>>,
    config_store: Option<Arc<crate::config::ConfigStore>>,
    dynamic_state: Option<Arc<arc_swap::ArcSwap<crate::dynamic_state::DynamicChassisState>>>,
    key_manager: crate::auth_core::jwt::KeyManager,
}

impl WasmHost {
    pub fn new(
        epoch_tick_interval_ms: u64,
        storage: Option<Arc<dyn crate::storage::FluxStorage>>,
    ) -> Result<Self> {
        Self::with_db(epoch_tick_interval_ms, storage, None)
    }

    pub fn with_db(
        epoch_tick_interval_ms: u64,
        storage: Option<Arc<dyn crate::storage::FluxStorage>>,
        db_registry: Option<Arc<crate::db::DatabaseRegistry>>,
    ) -> Result<Self> {
        Self::with_dual_storage(epoch_tick_interval_ms, storage.clone(), storage, db_registry)
    }

    pub fn with_dual_storage(
        epoch_tick_interval_ms: u64,
        internal_storage: Option<Arc<dyn crate::storage::FluxStorage>>,
        fluxcell_storage: Option<Arc<dyn crate::storage::FluxStorage>>,
        db_registry: Option<Arc<crate::db::DatabaseRegistry>>,
    ) -> Result<Self> {
        Self::with_capabilities(epoch_tick_interval_ms, internal_storage, fluxcell_storage, db_registry, None)
    }

    pub fn with_capabilities(
        epoch_tick_interval_ms: u64,
        internal_storage: Option<Arc<dyn crate::storage::FluxStorage>>,
        fluxcell_storage: Option<Arc<dyn crate::storage::FluxStorage>>,
        db_registry: Option<Arc<crate::db::DatabaseRegistry>>,
        broker: Option<Arc<dyn crate::broker::BrokerConsumerAdapter>>,
    ) -> Result<Self> {
        let mut config = Config::new();
        config.epoch_interruption(true);
        config.cranelift_opt_level(OptLevel::Speed);

        // Enable Wasmtime's high-velocity Pooling Allocator for fast, clean per-request instantiation
        let mut pooling = PoolingAllocationConfig::default();
        pooling.total_core_instances(256);
        pooling.total_memories(256);
        pooling.total_tables(256);
        pooling.total_stacks(256);
        pooling.max_memory_size(128 * 1024 * 1024); // Supports up to `batch` profile (128 MB)
        pooling.table_elements(10_000);
        config.allocation_strategy(InstanceAllocationStrategy::Pooling(pooling));

        let engine = match Engine::new(&config) {
            Ok(e) => e,
            Err(pool_err) => {
                log::warn!(
                    "Wasmtime pooling allocator unavailable ({:#}); falling back to on-demand allocator",
                    pool_err
                );
                let mut fallback = Config::new();
                fallback.epoch_interruption(true);
                fallback.cranelift_opt_level(OptLevel::Speed);
                Engine::new(&fallback)
                    .map_err(|e| anyhow!("{:#}", e))
                    .context("Failed to initialize Wasmtime Engine with epoch interruption")?
            }
        };

        let ticker_running = Arc::new(AtomicBool::new(true));
        let running_clone = Arc::clone(&ticker_running);
        let engine_clone = engine.clone();
        let tick_interval = Duration::from_millis(epoch_tick_interval_ms.max(1));

        std::thread::Builder::new()
            .name("spectra-flux-epoch-ticker".to_string())
            .spawn(move || {
                while running_clone.load(Ordering::Relaxed) {
                    std::thread::sleep(tick_interval);
                    engine_clone.increment_epoch();
                }
            })
            .context("Failed to spawn epoch ticker thread")?;

        let mut host = Self {
            engine: engine.clone(),
            linker: Arc::new(Linker::new(&engine)),
            epoch_tick_interval_ms,
            ticker_running,
            fluxcells: Arc::new(RwLock::new(HashMap::new())),
            internal_storage,
            fluxcell_storage,
            db_registry,
            broker,
            broker_registry: None,
            service_registry: None,
            config_store: None,
            dynamic_state: None,
            key_manager: crate::auth_core::jwt::KeyManager::new(),
        };
        // Pre-bind all 10 host ABI modules once on the shared Linker
        let shared_linker = host.create_linker()?;
        host.linker = Arc::new(shared_linker);
        Ok(host)
    }

    pub fn internal_storage(&self) -> Option<Arc<dyn crate::storage::FluxStorage>> {
        self.internal_storage.clone()
    }

    pub fn fluxcell_storage(&self) -> Option<Arc<dyn crate::storage::FluxStorage>> {
        self.fluxcell_storage.clone()
    }

    #[cfg(feature = "postgres")]
    pub fn default_pg_pool(&self) -> Option<Arc<deadpool_postgres::Pool>> {
        self.db_registry.as_ref().and_then(|r| r.default_pg_pool())
    }

    pub fn with_broker(mut self, broker: Option<Arc<dyn crate::broker::BrokerConsumerAdapter>>) -> Self {
        self.broker = broker;
        self
    }

    pub fn with_broker_registry(mut self, registry: Option<Arc<crate::broker::BrokerRegistry>>) -> Self {
        self.broker_registry = registry;
        self
    }

    pub fn with_service_registry(mut self, registry: Option<Arc<crate::services::ServiceRegistry>>) -> Self {
        self.service_registry = registry;
        self
    }

    pub fn with_config_store(mut self, config_store: Option<Arc<crate::config::ConfigStore>>) -> Self {
        self.config_store = config_store;
        self
    }

    pub fn with_dynamic_state(mut self, dynamic_state: Option<Arc<arc_swap::ArcSwap<crate::dynamic_state::DynamicChassisState>>>) -> Self {
        self.dynamic_state = dynamic_state;
        self
    }

    pub fn engine(&self) -> &Engine {
        &self.engine
    }

    pub fn register_wat(
        &self,
        name: &str,
        wat_str: &str,
        config: FluxcellWasmConfig,
    ) -> Result<()> {
        let bytes = wat::parse_str(wat_str)
            .context("Failed to parse WebAssembly text format (WAT)")?;
        self.register_wasm_bytes(name, &bytes, config)
    }

    pub fn register_wasm_bytes(
        &self,
        name: &str,
        bytes: &[u8],
        config: FluxcellWasmConfig,
    ) -> Result<()> {
        self.register_wasm_bytes_with_subs(name, bytes, config, None)
    }

    pub fn register_wasm_bytes_with_subs(
        &self,
        name: &str,
        bytes: &[u8],
        config: FluxcellWasmConfig,
        subscriptions_override: Option<Vec<String>>,
    ) -> Result<()> {
        let module = Module::new(&self.engine, bytes)
            .map_err(|e| anyhow!("{:#}", e))
            .with_context(|| format!("Failed to compile WASM module for fluxcell '{}'", name))?;

        let cb = Arc::new(WasmCircuitBreaker::new(config.circuit_breaker.clone()));

        // Query guest exports for routes, subscriptions & migrations if available
        let guest_meta = self.inspect_guest_metadata(&module, &config)?;
        let subscriptions = subscriptions_override.unwrap_or(guest_meta.subscriptions);
        let routes = guest_meta.routes;
        let migrations = guest_meta.migrations;

        // Pre-link the module once via the shared Linker (avoids rebuilding Linker per request)
        let instance_pre = self
            .linker
            .instantiate_pre(&module)
            .map_err(|e| anyhow!("{:#}", e))
            .with_context(|| format!("Failed to pre-instantiate WASM module for fluxcell '{}'", name))?;

        let max_instances = config.max_instances.max(1);
        let reg = RegisteredFluxcell {
            name: name.to_string(),
            module: Arc::new(module),
            instance_pre,
            config,
            circuit_breaker: cb,
            subscriptions,
            routes,
            migrations,
            semaphore: Arc::new(tokio::sync::Semaphore::new(max_instances)),
        };

        self.fluxcells
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(name.to_string(), Arc::new(reg));
        Ok(())
    }

    pub fn inspect_guest_metadata(
        &self,
        module: &Module,
        config: &FluxcellWasmConfig,
    ) -> Result<GuestMetadata> {
        abi::run_async(self.inspect_guest_metadata_async(module, config))
    }

    pub async fn inspect_guest_metadata_async(
        &self,
        module: &Module,
        config: &FluxcellWasmConfig,
    ) -> Result<GuestMetadata> {
        let mut meta = GuestMetadata::default();

        let limits = StoreLimitsBuilder::new()
            .memory_size(config.max_memory_bytes)
            .table_elements(10_000)
            .tables(16)
            .memories(4)
            .build();
        let host_state = HostState {
            limits,
            fluxcell_name: String::new(),
            internal_storage: self.internal_storage.clone(),
            fluxcell_storage: self.fluxcell_storage.clone(),
            db_registry: self.db_registry.clone(),
            broker: self.broker.clone(),
            broker_registry: self.broker_registry.clone(),
            service_registry: self.service_registry.clone(),
            config_store: self.config_store.clone(),
            dynamic_state: self.dynamic_state.clone(),
            key_manager: self.key_manager.clone(),
            active_transactions: HashMap::new(),
            next_tx_id: 1,
            current_command_id: None,
            active_host_spans: Vec::new(),
        };
        let mut store = Store::new(&self.engine, host_state);
        store.limiter(|s| &mut s.limits);

        let deadline_ticks = (config.timeout_ms / self.epoch_tick_interval_ms.max(1)).max(10);
        store.set_epoch_deadline(deadline_ticks);

        let instance = match self.linker.instantiate_async(&mut store, module).await {
            Ok(inst) => inst,
            Err(e) => {
                log::warn!("inspect_guest_metadata: linker failed to instantiate module: {:#}", e);
                return Ok(meta);
            }
        };

        // Query get_subscriptions
        if let Ok(func) = instance.get_typed_func::<(), u64>(&mut store, "get_subscriptions") {
            if let Ok(packed) = func.call_async(&mut store, ()).await {
                if let Ok(json_str) = self.read_guest_memory_string_async(&mut store, &instance, packed).await {
                    if let Ok(subs) = serde_json::from_str::<Vec<String>>(&json_str) {
                        meta.subscriptions = subs;
                    }
                }
            }
        }

        // Query get_routes
        if let Ok(func) = instance.get_typed_func::<(), u64>(&mut store, "get_routes") {
            if let Ok(packed) = func.call_async(&mut store, ()).await {
                if let Ok(json_str) = self.read_guest_memory_string_async(&mut store, &instance, packed).await {
                    #[derive(serde::Deserialize)]
                    struct RouteMeta {
                        method: String,
                        path: String,
                        description: String,
                        #[serde(default)]
                        timeout_ms: Option<u64>,
                    }
                    if let Ok(r_list) = serde_json::from_str::<Vec<RouteMeta>>(&json_str) {
                        meta.routes = r_list
                            .into_iter()
                            .map(|r| crate::http::RouteDefinition {
                                method: r.method,
                                relative_path: r.path,
                                description: r.description,
                                timeout_ms: r.timeout_ms,
                            })
                            .collect();
                    }
                }
            }
        }

        // Query get_migrations
        if let Ok(func) = instance.get_typed_func::<(), u64>(&mut store, "get_migrations") {
            if let Ok(packed) = func.call_async(&mut store, ()).await {
                if let Ok(json_str) = self.read_guest_memory_string_async(&mut store, &instance, packed).await {
                    if let Ok(m_list) = serde_json::from_str::<Vec<crate::db::migrations::MigrationSpec>>(&json_str) {
                        meta.migrations = m_list;
                    }
                }
            }
        }

        // Query get_config
        if let Ok(func) = instance.get_typed_func::<(), u64>(&mut store, "get_config") {
            if let Ok(packed) = func.call_async(&mut store, ()).await {
                if let Ok(json_str) = self.read_guest_memory_string_async(&mut store, &instance, packed).await {
                    if let Ok(val) = serde_json::from_str::<serde_json::Value>(&json_str) {
                        if let Some(p) = val.get("profile").and_then(|v| v.as_str()) {
                            meta.profile = Some(p.to_string());
                        }
                        if let Some(t) = val.get("timeout_ms").and_then(|v| v.as_u64()) {
                            meta.timeout_ms = Some(t);
                        }
                        if let Some(m) = val.get("max_memory_mb").and_then(|v| v.as_u64()) {
                            meta.max_memory_mb = Some(m as usize);
                        }
                    }
                }
            }
        }

        // Query get_metadata
        if let Ok(func) = instance.get_typed_func::<(), u64>(&mut store, "get_metadata") {
            if let Ok(packed) = func.call_async(&mut store, ()).await {
                if let Ok(json_str) = self.read_guest_memory_string_async(&mut store, &instance, packed).await {
                    if let Ok(val) = serde_json::from_str::<serde_json::Value>(&json_str) {
                        meta.version = val.get("version").and_then(|v| v.as_str()).map(|s| s.to_string());
                        meta.git_hash = val.get("git_hash").and_then(|v| v.as_str()).map(|s| s.to_string());
                        meta.build_time = val.get("build_time").and_then(|v| v.as_str()).map(|s| s.to_string());
                        if meta.profile.is_none() {
                            meta.profile = val.get("profile").and_then(|v| v.as_str()).map(|s| s.to_string());
                        }
                        if meta.timeout_ms.is_none() {
                            meta.timeout_ms = val.get("timeout_ms").and_then(|v| v.as_u64());
                        }
                        if meta.max_memory_mb.is_none() {
                            meta.max_memory_mb = val.get("max_memory_mb").and_then(|v| v.as_u64()).map(|m| m as usize);
                        }
                    }
                }
            }
        }

        Ok(meta)
    }

    async fn read_guest_memory_string_async(
        &self,
        store: &mut Store<HostState>,
        instance: &Instance,
        packed: u64,
    ) -> Result<String> {
        let ptr = (packed >> 32) as usize;
        let len = (packed & 0xFFFF_FFFF) as usize;
        let memory = instance
            .get_memory(&mut *store, "memory")
            .ok_or_else(|| anyhow!("Fluxcell does not export 'memory'"))?;

        let mem_size = memory.data_size(&*store);
        if ptr.saturating_add(len) > mem_size || len > 16 * 1024 * 1024 {
            return Err(anyhow!(
                "Invalid guest memory range: offset {} + len {} exceeds memory capacity {}",
                ptr,
                len,
                mem_size
            ));
        }

        let mut bytes = vec![0u8; len];
        memory.read(&*store, ptr, &mut bytes)
            .map_err(|e| anyhow!("{:#}", e))?;

        if let Ok(dealloc_fn) = instance.get_typed_func::<(u32, u32), ()>(&mut *store, "deallocate") {
            let _ = dealloc_fn.call_async(&mut *store, (ptr as u32, len as u32)).await;
        }

        String::from_utf8(bytes).map_err(|e| anyhow!("Invalid UTF-8 from guest: {}", e))
    }

    pub fn get_fluxcell_routes(&self, name: &str) -> Option<Vec<crate::http::RouteDefinition>> {
        self.fluxcells
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(name)
            .map(|f| f.routes.clone())
    }

    pub fn get_fluxcell_migrations(&self, name: &str) -> Option<Vec<crate::db::migrations::MigrationSpec>> {
        self.fluxcells
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(name)
            .map(|f| f.migrations.clone())
    }

    pub fn get_fluxcell_subscriptions(&self, name: &str) -> Option<Vec<String>> {
        self.fluxcells
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(name)
            .map(|f| f.subscriptions.clone())
    }

    pub fn is_circuit_open(&self, name: &str) -> bool {
        self.fluxcells
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(name)
            .map(|f| f.circuit_breaker.is_open())
            .unwrap_or(false)
    }

    pub fn unregister_fluxcell(&self, name: &str) -> bool {
        self.fluxcells.write().unwrap_or_else(|e| e.into_inner()).remove(name).is_some()
    }

    pub fn list_registered_fluxcells(&self) -> Vec<String> {
        let mut list: Vec<String> = self.fluxcells.read().unwrap_or_else(|e| e.into_inner()).keys().cloned().collect();
        list.sort();
        list
    }

    pub fn is_fluxcell_registered(&self, name: &str) -> bool {
        self.fluxcells.read().unwrap_or_else(|e| e.into_inner()).contains_key(name)
    }

    pub fn get_fluxcell_offload_strategy(&self, name: &str) -> Option<crate::config::OffloadStrategy> {
        self.fluxcells.read().unwrap_or_else(|e| e.into_inner()).get(name).map(|f| f.config.offload)
    }

    pub fn get_fluxcell_profile(&self, name: &str) -> Option<String> {
        self.fluxcells.read().unwrap_or_else(|e| e.into_inner()).get(name).map(|f| f.config.profile.clone())
    }

    pub fn get_fluxcell_timeout_ms(&self, name: &str) -> Option<u64> {
        self.fluxcells.read().unwrap_or_else(|e| e.into_inner()).get(name).map(|f| f.config.timeout_ms)
    }

    pub async fn invoke_http_with_spans_async(
        &self,
        fluxcell_name: &str,
        relative_path: &str,
        method: &str,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    ) -> (Result<(u16, Vec<(String, String)>, Vec<u8>)>, Vec<crate::telemetry::HostCallSpan>) {
        let fluxcell = match self.fluxcells.read().unwrap_or_else(|e| e.into_inner()).get(fluxcell_name).cloned() {
            Some(c) => c,
            None => return (Err(anyhow!("Fluxcell '{}' not registered", fluxcell_name)), Vec::new()),
        };

        // 1. Circuit breaker gate
        match fluxcell.circuit_breaker.can_execute() {
            CircuitPermission::Denied => {
                return (
                    Err(anyhow!(
                        "Fluxcell '{}' circuit breaker is OPEN due to consecutive failures",
                        fluxcell_name
                    )),
                    Vec::new(),
                );
            }
            CircuitPermission::Allow | CircuitPermission::Probe => {}
        }

        // 2. Prepare payload
        let req_json = serde_json::json!({
            "path": relative_path,
            "method": method,
            "headers": headers,
            "body": String::from_utf8_lossy(&body),
        });

        // 3. Resolve route-level timeout or fallback to cell default
        let clean_path = relative_path.split('?').next().unwrap_or(relative_path);
        let route_timeout = fluxcell
            .routes
            .iter()
            .find(|r| {
                r.method.eq_ignore_ascii_case(method)
                    && (r.relative_path == clean_path || clean_path.ends_with(&r.relative_path))
            })
            .and_then(|r| r.timeout_ms);
        let effective_timeout = route_timeout.unwrap_or(fluxcell.config.timeout_ms);

        // 4. Native async Wasmtime execution with epoch timeout
        match self.invoke_guest_json_async(&fluxcell, "handle_http", &req_json, effective_timeout).await {
            (Ok(resp_json), spans) => {
                fluxcell.circuit_breaker.record_success();
                let status = resp_json.get("status").and_then(|s| s.as_u64()).unwrap_or(200) as u16;
                let resp_headers: Vec<(String, String)> = resp_json
                    .get("headers")
                    .and_then(|h| serde_json::from_value(h.clone()).ok())
                    .unwrap_or_default();
                let resp_body = match resp_json.get("body") {
                    Some(serde_json::Value::String(s)) => s.as_bytes().to_vec(),
                    Some(serde_json::Value::Array(_)) => {
                        serde_json::from_value::<Vec<u8>>(resp_json["body"].clone())
                            .unwrap_or_default()
                    }
                    Some(val) if !val.is_null() => serde_json::to_vec(val).unwrap_or_default(),
                    _ => Vec::new(),
                };

                (Ok((status, resp_headers, resp_body)), spans)
            }
            (Err(e), spans) => {
                fluxcell.circuit_breaker.record_failure();
                (Err(e), spans)
            }
        }
    }

    pub fn invoke_http_with_spans(
        &self,
        fluxcell_name: &str,
        relative_path: &str,
        method: &str,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    ) -> (Result<(u16, Vec<(String, String)>, Vec<u8>)>, Vec<crate::telemetry::HostCallSpan>) {
        abi::run_async(self.invoke_http_with_spans_async(fluxcell_name, relative_path, method, headers, body))
    }

    pub fn invoke_http(
        &self,
        fluxcell_name: &str,
        relative_path: &str,
        method: &str,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    ) -> Result<(u16, Vec<(String, String)>, Vec<u8>)> {
        let (res, _) = self.invoke_http_with_spans(fluxcell_name, relative_path, method, headers, body);
        res
    }

    pub fn find_subscribed_fluxcells(&self, topic: &str) -> Vec<String> {
        let cells = self.fluxcells.read().unwrap_or_else(|e| e.into_inner());
        let mut matching = Vec::new();
        for (name, cell) in cells.iter() {
            for sub in &cell.subscriptions {
                if topic_matches(sub, topic) {
                    matching.push(name.clone());
                    break;
                }
            }
        }
        matching
    }

    pub async fn invoke_event_with_spans_async(
        &self,
        fluxcell_name: &str,
        event_payload: &serde_json::Value,
    ) -> (Result<serde_json::Value>, Vec<crate::telemetry::HostCallSpan>) {
        let fluxcell = match self.fluxcells.read().unwrap_or_else(|e| e.into_inner()).get(fluxcell_name).cloned() {
            Some(c) => c,
            None => return (Err(anyhow!("Fluxcell '{}' not registered", fluxcell_name)), Vec::new()),
        };

        // 1. Circuit breaker gate
        match fluxcell.circuit_breaker.can_execute() {
            CircuitPermission::Denied => {
                return (
                    Err(anyhow!(
                        "Fluxcell '{}' circuit breaker is OPEN due to consecutive failures",
                        fluxcell_name
                    )),
                    Vec::new(),
                );
            }
            CircuitPermission::Allow | CircuitPermission::Probe => {}
        }

        // 2. Native async Wasmtime execution with epoch timeout
        let (res, spans) = self
            .invoke_guest_json_async(
                &fluxcell,
                "handle_event",
                event_payload,
                fluxcell.config.timeout_ms,
            )
            .await;

        match &res {
            Ok(_) => fluxcell.circuit_breaker.record_success(),
            Err(_) => fluxcell.circuit_breaker.record_failure(),
        }

        (res, spans)
    }

    pub fn invoke_event_with_spans(
        &self,
        fluxcell_name: &str,
        event_payload: &serde_json::Value,
    ) -> (Result<serde_json::Value>, Vec<crate::telemetry::HostCallSpan>) {
        abi::run_async(self.invoke_event_with_spans_async(fluxcell_name, event_payload))
    }

    pub fn invoke_event(
        &self,
        fluxcell_name: &str,
        event_payload: &serde_json::Value,
    ) -> Result<serde_json::Value> {
        let (res, _) = self.invoke_event_with_spans(fluxcell_name, event_payload);
        res
    }

    async fn invoke_guest_json_async(
        &self,
        fluxcell: &RegisteredFluxcell,
        function_name: &str,
        input: &serde_json::Value,
        timeout_ms: u64,
    ) -> (Result<serde_json::Value>, Vec<crate::telemetry::HostCallSpan>) {
        // Enforce hard max_instances concurrency cap asynchronously (zero OS thread blocking)
        let _permit = match fluxcell.semaphore.clone().acquire_owned().await {
            Ok(p) => p,
            Err(_) => {
                return (
                    Err(anyhow!("Fluxcell '{}' concurrency semaphore closed", fluxcell.name)),
                    Vec::new(),
                );
            }
        };

        // Extract command/event id from input for checkpoint scoping
        let cmd_id = input
            .get("requestId")
            .or_else(|| input.get("commandId"))
            .or_else(|| input.get("command_id"))
            .or_else(|| input.get("eventId"))
            .or_else(|| input.get("event-id"))
            .or_else(|| input.get("id"))
            .and_then(|v| v.as_str())
            .map(ToString::to_string);

        let limits = StoreLimitsBuilder::new()
            .memory_size(fluxcell.config.max_memory_bytes)
            .table_elements(10_000)
            .tables(16)
            .memories(4)
            .build();
        let host_state = HostState {
            limits,
            fluxcell_name: fluxcell.name.clone(),
            internal_storage: self.internal_storage.clone(),
            fluxcell_storage: self.fluxcell_storage.clone(),
            db_registry: self.db_registry.clone(),
            broker: self.broker.clone(),
            broker_registry: self.broker_registry.clone(),
            service_registry: self.service_registry.clone(),
            config_store: self.config_store.clone(),
            dynamic_state: self.dynamic_state.clone(),
            key_manager: self.key_manager.clone(),
            active_transactions: HashMap::new(),
            next_tx_id: 1,
            current_command_id: cmd_id,
            active_host_spans: Vec::new(),
        };
        let mut store = Store::new(&self.engine, host_state);
        store.limiter(|s| &mut s.limits);

        let deadline_ticks = (timeout_ms / self.epoch_tick_interval_ms.max(1)).max(10);
        store.set_epoch_deadline(deadline_ticks);

        // Fresh pooled async instantiation from pre-linked InstancePre (zero dirty state leakage, zero pinned RAM)
        let instance = match fluxcell.instance_pre.instantiate_async(&mut store).await {
            Ok(inst) => inst,
            Err(e) => {
                return (
                    Err(anyhow!("{:#}", e).context("Failed to instantiate WASM module")),
                    Vec::new(),
                );
            }
        };

        let res = async {
            let memory = instance
                .get_memory(&mut store, "memory")
                .ok_or_else(|| anyhow!("WASM module does not export 'memory'"))?;

            let alloc_fn = instance
                .get_typed_func::<u32, u32>(&mut store, "allocate")
                .map_err(|e| anyhow!("{:#}", e))
                .context("WASM module does not export 'allocate'")?;

            let dealloc_fn = instance
                .get_typed_func::<(u32, u32), ()>(&mut store, "deallocate")
                .map_err(|e| anyhow!("{:#}", e))
                .context("WASM module does not export 'deallocate'")?;

            let handler_fn = instance
                .get_typed_func::<(u32, u32), u64>(&mut store, function_name)
                .map_err(|e| anyhow!("{:#}", e))
                .with_context(|| format!("WASM module does not export '{}'", function_name))?;

            let input_bytes = serde_json::to_vec(input)?;
            let input_len = input_bytes.len() as u32;

            let input_ptr = alloc_fn
                .call_async(&mut store, input_len)
                .await
                .map_err(|e| anyhow!("{:#}", e))?;
            memory
                .write(&mut store, input_ptr as usize, &input_bytes)
                .map_err(|e| anyhow!("{:#}", e))?;

            let packed_res = handler_fn
                .call_async(&mut store, (input_ptr, input_len))
                .await
                .map_err(|e| anyhow!("{:#}", e))?;
            let _ = dealloc_fn.call_async(&mut store, (input_ptr, input_len)).await;

            let res_ptr = (packed_res >> 32) as usize;
            let res_len = (packed_res & 0xFFFF_FFFF) as usize;

            let mem_size = memory.data_size(&store);
            if res_ptr.saturating_add(res_len) > mem_size || res_len > fluxcell.config.max_memory_bytes {
                return Err(anyhow!(
                    "Invalid guest memory range: offset {} + len {} exceeds memory capacity {} (max configured {})",
                    res_ptr,
                    res_len,
                    mem_size,
                    fluxcell.config.max_memory_bytes
                ));
            }

            let mut res_bytes = vec![0u8; res_len];
            memory
                .read(&store, res_ptr, &mut res_bytes)
                .map_err(|e| anyhow!("{:#}", e))?;
            let _ = dealloc_fn
                .call_async(&mut store, (res_ptr as u32, res_len as u32))
                .await;

            serde_json::from_slice(&res_bytes)
                .map_err(|e| anyhow!("Failed to parse guest JSON: {}", e))
        }
        .await;

        let spans = std::mem::take(&mut store.data_mut().active_host_spans);
        // Store drops here, immediately returning the pooled memory/table/stack slot cleanly to Wasmtime
        (res, spans)
    }
}

pub fn topic_matches(pattern: &str, topic: &str) -> bool {
    if pattern == topic || pattern == ">" {
        return true;
    }
    let p_parts: Vec<&str> = pattern.split('.').collect();
    let t_parts: Vec<&str> = topic.split('.').collect();

    for (i, p) in p_parts.iter().enumerate() {
        if *p == ">" {
            // '>' matches one or more remaining tokens at the end
            return i < t_parts.len();
        }
        if i >= t_parts.len() {
            return false;
        }
        if *p != "*" && *p != t_parts[i] {
            return false;
        }
    }
    p_parts.len() == t_parts.len()
}

impl Drop for WasmHost {
    fn drop(&mut self) {
        if Arc::strong_count(&self.ticker_running) <= 2 {
            self.ticker_running.store(false, Ordering::Relaxed);
        }
    }
}


#[cfg(test)]
mod tests {
    use super::abi::run_async;
    use super::*;
    use std::time::Instant;

    #[test]
    fn test_wasm_circuit_breaker_lifecycle() {
        let cb = WasmCircuitBreaker::new(CircuitBreakerConfig {
            consecutive_failure_threshold: 3,
            cooloff_duration: Duration::from_millis(50),
        });

        assert_eq!(cb.can_execute(), CircuitPermission::Allow);
        assert!(!cb.is_open());

        // 1st failure
        cb.record_failure();
        assert_eq!(cb.can_execute(), CircuitPermission::Allow);

        // 2nd failure
        cb.record_failure();
        assert_eq!(cb.can_execute(), CircuitPermission::Allow);

        // 3rd failure: trips breaker open
        cb.record_failure();
        assert_eq!(cb.can_execute(), CircuitPermission::Denied);
        assert!(cb.is_open());

        // During cooloff: denied
        std::thread::sleep(Duration::from_millis(10));
        assert_eq!(cb.can_execute(), CircuitPermission::Denied);

        // After cooloff: transitions to half-open probe
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(cb.can_execute(), CircuitPermission::Probe);

        // Success resets to closed
        cb.record_success();
        assert_eq!(cb.can_execute(), CircuitPermission::Allow);
        assert!(!cb.is_open());
    }

    #[test]
    fn test_wasm_host_initialization() {
        let host = WasmHost::new(5, None).unwrap();
        assert!(!host.is_circuit_open("non-existent"));
    }

    #[test]
    fn test_wasm_host_wat_execution() {
        // String: {"status":200,"headers":[],"body":"pong"}
        // Length: 41 bytes (0x29 in hex)
        let wat = r#"
        (module
          (memory (export "memory") 1)
          (data (i32.const 2048) "{\"status\":200,\"headers\":[],\"body\":\"pong\"}")
          (func (export "allocate") (param i32) (result i32)
            i32.const 1024
          )
          (func (export "deallocate") (param i32 i32))
          (func (export "handle_http") (param i32 i32) (result i64)
            ;; offset 2048 (0x800), len 41 (0x29) -> (0x800 << 32) | 0x29
            i64.const 0x00000800_00000029
          )
        )
        "#;

        let host = WasmHost::new(5, None).unwrap();
        host.register_wat("test-cell", wat, FluxcellWasmConfig::default()).unwrap();

        let (status, headers, body) = host.invoke_http(
            "test-cell",
            "/ping",
            "GET",
            vec![],
            vec![],
        ).unwrap();

        assert_eq!(status, 200);
        assert!(headers.is_empty());
        assert_eq!(String::from_utf8(body).unwrap(), "pong");
    }

    #[test]
    fn test_wasm_host_delayed_execution() {
        let wat = r#"
        (module
          (memory (export "memory") 1)
          (data (i32.const 2048) "{\"status\":200,\"headers\":[],\"body\":\"alive\"}")
          (func (export "allocate") (param i32) (result i32) i32.const 1024)
          (func (export "deallocate") (param i32 i32))
          (func (export "handle_http") (param i32 i32) (result i64)
            i64.const 0x00000800_0000002a
          )
        )
        "#;

        let host = WasmHost::new(5, None).unwrap();
        host.register_wat("delayed-cell", wat, FluxcellWasmConfig::default()).unwrap();

        // Let the engine epoch ticker run for 100ms
        std::thread::sleep(Duration::from_millis(100));

        // Execution should still succeed without premature epoch deadline abort
        let (status, _, body) = host.invoke_http("delayed-cell", "/test", "GET", vec![], vec![]).unwrap();
        assert_eq!(status, 200);
        assert_eq!(String::from_utf8(body).unwrap(), "alive");
    }

    #[test]
    fn test_wasm_host_epoch_timeout_on_infinite_loop() {
        let wat_infinite = r#"
        (module
          (memory (export "memory") 1)
          (func (export "allocate") (param i32) (result i32) i32.const 1024)
          (func (export "deallocate") (param i32 i32))
          (func (export "handle_http") (param i32 i32) (result i64)
            (loop (br 0))
            i64.const 0
          )
        )
        "#;

        let host = WasmHost::new(5, None).unwrap();
        let cfg = FluxcellWasmConfig {
            timeout_ms: 20, // 20ms timeout
            max_memory_bytes: 16 * 1024 * 1024,
            circuit_breaker: CircuitBreakerConfig::default(),
            ..Default::default()
        };
        host.register_wat("infinite-cell", wat_infinite, cfg).unwrap();

        let start = Instant::now();
        let result = host.invoke_http("infinite-cell", "/loop", "POST", vec![], vec![]);
        let elapsed = start.elapsed();

        // Must fail with epoch timeout error
        assert!(result.is_err());
        // Must complete within ~100ms (not hang indefinitely)
        assert!(elapsed < Duration::from_millis(300), "Infinite loop did not terminate in time: {:?}", elapsed);
    }

    #[test]
    fn test_wasm_host_circuit_breaker_trips_on_repeated_failures() {
        let wat_fail = r#"
        (module
          (memory (export "memory") 1)
          (func (export "allocate") (param i32) (result i32) i32.const 1024)
          (func (export "deallocate") (param i32 i32))
          (func (export "handle_http") (param i32 i32) (result i64)
            (unreachable)
          )
        )
        "#;

        let host = WasmHost::new(5, None).unwrap();
        let cfg = FluxcellWasmConfig {
            timeout_ms: 50,
            max_memory_bytes: 16 * 1024 * 1024,
            circuit_breaker: CircuitBreakerConfig {
                consecutive_failure_threshold: 3,
                cooloff_duration: Duration::from_millis(100),
            },
            ..Default::default()
        };
        host.register_wat("failing-cell", wat_fail, cfg).unwrap();

        assert!(!host.is_circuit_open("failing-cell"));

        // Fail 3 times to trip breaker
        for _ in 0..3 {
            let _ = host.invoke_http("failing-cell", "/fail", "GET", vec![], vec![]);
        }

        assert!(host.is_circuit_open("failing-cell"));

        // 4th call should fail immediately at circuit breaker gate
        let err = host.invoke_http("failing-cell", "/fail", "GET", vec![], vec![]).unwrap_err();
        assert!(err.to_string().contains("circuit breaker is OPEN"));
    }

    #[test]
    fn test_wasm_host_metadata_reflection() {
        // String: ["webhook.dispatch","mutation.*"]
        // Length: 33 bytes (0x21) -> (0x400 << 32) | 0x21
        // String: [{"method":"GET","path":"/health","description":"Health"}]
        // Length: 58 bytes (0x3a) -> (0x800 << 32) | 0x3a
        let wat = r#"
        (module
          (memory (export "memory") 1)
          (data (i32.const 1024) "[\"webhook.dispatch\",\"mutation.*\"]")
          (data (i32.const 2048) "[{\"method\":\"GET\",\"path\":\"/health\",\"description\":\"Health\"}]")
          (func (export "get_subscriptions") (result i64)
            i64.const 0x00000400_00000021
          )
          (func (export "get_routes") (result i64)
            i64.const 0x00000800_0000003a
          )
        )
        "#;

        let host = WasmHost::new(5, None).unwrap();
        host.register_wat("meta-cell", wat, FluxcellWasmConfig::default()).unwrap();

        let subs = host.get_fluxcell_subscriptions("meta-cell").unwrap();
        assert_eq!(subs, vec!["webhook.dispatch", "mutation.*"]);

        let routes = host.get_fluxcell_routes("meta-cell").unwrap();
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].method, "GET");
        assert_eq!(routes[0].relative_path, "/health");
        assert_eq!(routes[0].description, "Health");
    }

    #[test]
    fn test_wasm_host_multi_cell_coexistence() {
        let cell1_wat = r#"
        (module
          (memory (export "memory") 1)
          (data (i32.const 1024) "{\"status\":200,\"headers\":[],\"body\":\"from-cell-1\"}")
          (func (export "allocate") (param i32) (result i32) i32.const 512)
          (func (export "deallocate") (param i32 i32))
          (func (export "handle_http") (param i32 i32) (result i64)
            i64.const 0x00000400_00000030
          )
        )
        "#;

        let cell2_wat = r#"
        (module
          (memory (export "memory") 1)
          (data (i32.const 1024) "{\"status\":201,\"headers\":[],\"body\":\"from-cell-2\"}")
          (func (export "allocate") (param i32) (result i32) i32.const 512)
          (func (export "deallocate") (param i32 i32))
          (func (export "handle_http") (param i32 i32) (result i64)
            i64.const 0x00000400_00000030
          )
        )
        "#;

        let host = WasmHost::new(5, None).unwrap();
        host.register_wat("cell-1", cell1_wat, FluxcellWasmConfig::default()).unwrap();
        host.register_wat("cell-2", cell2_wat, FluxcellWasmConfig::default()).unwrap();

        let (status1, _, body1) = host.invoke_http("cell-1", "/", "GET", vec![], vec![]).unwrap();
        assert_eq!(status1, 200);
        assert_eq!(String::from_utf8(body1).unwrap(), "from-cell-1");

        let (status2, _, body2) = host.invoke_http("cell-2", "/", "GET", vec![], vec![]).unwrap();
        assert_eq!(status2, 201);
        assert_eq!(String::from_utf8(body2).unwrap(), "from-cell-2");
    }

    #[test]
    fn test_wasm_adversarial_huge_packed_pointer_oom_protection() {
        // Module returns packed pointer: offset 0, length 0xFFFF_FFFF (4GB)
        let wat_oom_bomb = r#"
        (module
          (memory (export "memory") 1)
          (func (export "allocate") (param i32) (result i32) i32.const 0)
          (func (export "deallocate") (param i32 i32))
          (func (export "handle_http") (param i32 i32) (result i64)
            i64.const 0x00000000_FFFFFFFF
          )
        )
        "#;

        let host = WasmHost::new(5, None).unwrap();
        host.register_wat("oom-bomb", wat_oom_bomb, FluxcellWasmConfig::default()).unwrap();

        // Must fail gracefully without host OOM panic or kernel crash
        let err = host.invoke_http("oom-bomb", "/test", "GET", vec![], vec![]).unwrap_err();
        assert!(err.to_string().contains("Invalid guest memory range"));
    }

    #[test]
    fn test_wasm_adversarial_out_of_bounds_pointer() {
        // Module returns packed pointer: offset 200_000 (beyond 64KB page 1), length 50
        let wat_oob = r#"
        (module
          (memory (export "memory") 1)
          (func (export "allocate") (param i32) (result i32) i32.const 0)
          (func (export "deallocate") (param i32 i32))
          (func (export "handle_http") (param i32 i32) (result i64)
            i64.const 0x00030D40_00000032
          )
        )
        "#;

        let host = WasmHost::new(5, None).unwrap();
        host.register_wat("oob-cell", wat_oob, FluxcellWasmConfig::default()).unwrap();

        let err = host.invoke_http("oob-cell", "/test", "GET", vec![], vec![]).unwrap_err();
        assert!(err.to_string().contains("Invalid guest memory range"));
    }

    #[test]
    fn test_wasm_adversarial_garbage_json_response() {
        // Module returns valid memory slice containing non-JSON garbage
        let wat_garbage = r#"
        (module
          (memory (export "memory") 1)
          (data (i32.const 1024) "<<GARBAGE BINARY DATA NOT JSON>>")
          (func (export "allocate") (param i32) (result i32) i32.const 0)
          (func (export "deallocate") (param i32 i32))
          (func (export "handle_http") (param i32 i32) (result i64)
            i64.const 0x00000400_00000020
          )
        )
        "#;

        let host = WasmHost::new(5, None).unwrap();
        host.register_wat("garbage-cell", wat_garbage, FluxcellWasmConfig::default()).unwrap();

        let err = host.invoke_http("garbage-cell", "/test", "GET", vec![], vec![]).unwrap_err();
        assert!(err.to_string().contains("Failed to parse guest JSON"));
    }

    #[test]
    fn test_circuit_breaker_concurrent_half_open_single_probe() {
        let cb = Arc::new(WasmCircuitBreaker::new(CircuitBreakerConfig {
            consecutive_failure_threshold: 2,
            cooloff_duration: Duration::from_millis(5),
        }));

        // Trip breaker to Open
        cb.record_failure();
        cb.record_failure();
        assert!(cb.is_open());

        // Wait for cooloff
        std::thread::sleep(Duration::from_millis(15));

        // Spawn 50 threads simultaneously attempting can_execute()
        let num_threads = 50;
        let mut handles = Vec::new();
        let probe_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let denied_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));

        let barrier = Arc::new(std::sync::Barrier::new(num_threads));

        for _ in 0..num_threads {
            let cb_clone = cb.clone();
            let barrier_clone = barrier.clone();
            let p_count = probe_count.clone();
            let d_count = denied_count.clone();

            handles.push(std::thread::spawn(move || {
                barrier_clone.wait();
                match cb_clone.can_execute() {
                    CircuitPermission::Probe => {
                        p_count.fetch_add(1, Ordering::SeqCst);
                    }
                    CircuitPermission::Denied => {
                        d_count.fetch_add(1, Ordering::SeqCst);
                    }
                    CircuitPermission::Allow => panic!("Unexpected Allow in HalfOpen"),
                }
            }));
        }

        for h in handles {
            h.join().unwrap();
        }

        // EXACTLY 1 thread must be admitted as probe, and 49 denied
        assert_eq!(probe_count.load(Ordering::SeqCst), 1, "Expected exactly 1 canary probe in HalfOpen");
        assert_eq!(denied_count.load(Ordering::SeqCst), 49, "Expected remaining threads denied");
    }

    #[test]
    fn test_circuit_breaker_concurrent_failure_burst() {
        let cb = Arc::new(WasmCircuitBreaker::new(CircuitBreakerConfig {
            consecutive_failure_threshold: 5,
            cooloff_duration: Duration::from_millis(100),
        }));

        let num_threads = 20;
        let mut handles = Vec::new();
        let barrier = Arc::new(std::sync::Barrier::new(num_threads));

        for _ in 0..num_threads {
            let cb_clone = cb.clone();
            let barrier_clone = barrier.clone();
            handles.push(std::thread::spawn(move || {
                barrier_clone.wait();
                cb_clone.record_failure();
            }));
        }

        for h in handles {
            h.join().unwrap();
        }

        assert!(cb.is_open(), "Circuit breaker must be open after failure burst");
        assert_eq!(cb.can_execute(), CircuitPermission::Denied);
    }

    #[test]
    fn test_wasm_host_invoke_event_and_subscriptions() {
        let wat_event = r#"
        (module
          (memory (export "memory") 1)
          (func (export "allocate") (param i32) (result i32) i32.const 1024)
          (func (export "deallocate") (param i32 i32))
          (func (export "get_subscriptions") (result i64)
            ;; Write JSON string: ["mutation.>"]
            (i32.store8 (i32.const 1024) (i32.const 91))  ;; '['
            (i32.store8 (i32.const 1025) (i32.const 34))  ;; '"'
            (i32.store8 (i32.const 1026) (i32.const 109)) ;; 'm'
            (i32.store8 (i32.const 1027) (i32.const 117)) ;; 'u'
            (i32.store8 (i32.const 1028) (i32.const 116)) ;; 't'
            (i32.store8 (i32.const 1029) (i32.const 97))  ;; 'a'
            (i32.store8 (i32.const 1030) (i32.const 116)) ;; 't'
            (i32.store8 (i32.const 1031) (i32.const 105)) ;; 'i'
            (i32.store8 (i32.const 1032) (i32.const 111)) ;; 'o'
            (i32.store8 (i32.const 1033) (i32.const 110)) ;; 'n'
            (i32.store8 (i32.const 1034) (i32.const 46))  ;; '.'
            (i32.store8 (i32.const 1035) (i32.const 62))  ;; '>'
            (i32.store8 (i32.const 1036) (i32.const 34))  ;; '"'
            (i32.store8 (i32.const 1037) (i32.const 93))  ;; ']'
            ;; High 32 bits = 1024, Low 32 bits = 14
            i64.const 4398046511118
          )
          (func (export "handle_event") (param i32 i32) (result i64)
            ;; Write response: {"status":"processed"} at offset 2048 (len 22)
            (i32.store8 (i32.const 2048) (i32.const 123)) ;; '{'
            (i32.store8 (i32.const 2049) (i32.const 34))  ;; '"'
            (i32.store8 (i32.const 2050) (i32.const 115)) ;; 's'
            (i32.store8 (i32.const 2051) (i32.const 116)) ;; 't'
            (i32.store8 (i32.const 2052) (i32.const 97))  ;; 'a'
            (i32.store8 (i32.const 2053) (i32.const 116)) ;; 't'
            (i32.store8 (i32.const 2054) (i32.const 117)) ;; 'u'
            (i32.store8 (i32.const 2055) (i32.const 115)) ;; 's'
            (i32.store8 (i32.const 2056) (i32.const 34))  ;; '"'
            (i32.store8 (i32.const 2057) (i32.const 58))  ;; ':'
            (i32.store8 (i32.const 2058) (i32.const 34))  ;; '"'
            (i32.store8 (i32.const 2059) (i32.const 111)) ;; 'o'
            (i32.store8 (i32.const 2060) (i32.const 107)) ;; 'k'
            (i32.store8 (i32.const 2061) (i32.const 34))  ;; '"'
            (i32.store8 (i32.const 2062) (i32.const 125)) ;; '}'
            ;; High 32 bits = 2048, Low 32 bits = 15 -> (2048 << 32) | 15 = 8796093022223
            i64.const 8796093022223
          )
        )
        "#;

        let host = WasmHost::new(5, None).unwrap();
        host.register_wat("event-cell", wat_event, FluxcellWasmConfig::default()).unwrap();

        let subs = host.get_fluxcell_subscriptions("event-cell").unwrap();
        assert_eq!(subs, vec!["mutation.>"]);

        let matching = host.find_subscribed_fluxcells("mutation.orders.create");
        assert_eq!(matching, vec!["event-cell"]);

        let non_matching = host.find_subscribed_fluxcells("billing.invoice");
        assert!(non_matching.is_empty());

        let event_payload = serde_json::json!({
            "operation": "recordVote",
            "companyId": "123"
        });
        let result = host.invoke_event("event-cell", &event_payload).unwrap();
        assert_eq!(result["status"], "ok");
    }

    #[test]
    fn test_wasm_host_multi_instance_pooling_concurrency() {
        let wat_echo = r#"
        (module
          (memory (export "memory") 1)
          (data (i32.const 2048) "{\"status\":200,\"body\":\"ok\"}")
          (func (export "allocate") (param i32) (result i32) i32.const 1024)
          (func (export "deallocate") (param i32 i32))
          (func (export "handle_http") (param i32 i32) (result i64)
            ;; High 32 bits = 2048, Low 32 bits = 26 -> (2048 << 32) | 26 = 8796093022234
            i64.const 8796093022234
          )
        )
        "#;
        let host = std::sync::Arc::new(WasmHost::new(5, None).unwrap());
        let cfg = FluxcellWasmConfig {
            max_instances: 4,
            timeout_ms: 1000,
            ..Default::default()
        };
        host.register_wat("pool-cell", wat_echo, cfg).unwrap();

        let mut handles = Vec::new();
        for _ in 0..8 {
            let h = host.clone();
            handles.push(std::thread::spawn(move || {
                let (status, _, body) = h.invoke_http("pool-cell", "/test", "GET", vec![], vec![]).unwrap();
                assert_eq!(status, 200);
                assert_eq!(body, b"ok");
            }));
        }

        for handle in handles {
            handle.join().unwrap();
        }
    }

    #[test]
    fn test_wasm_host_route_timeout_override() {
        let wat_loop = r#"
        (module
          (memory (export "memory") 1)
          (data (i32.const 1024) "[{\"method\":\"GET\",\"path\":\"/quick\",\"description\":\"quick\",\"timeout_ms\":25}]")
          (func (export "allocate") (param i32) (result i32) i32.const 2048)
          (func (export "deallocate") (param i32 i32))
          (func (export "get_routes") (result i64)
            ;; (1024 << 32) | 72 = 4398046511176
            i64.const 4398046511176
          )
          (func (export "handle_http") (param i32 i32) (result i64)
            (loop (br 0))
            i64.const 0
          )
        )
        "#;

        let host = WasmHost::new(5, None).unwrap();
        let cfg = FluxcellWasmConfig {
            timeout_ms: 10_000, // cell default is 10 seconds!
            ..Default::default()
        };
        host.register_wat("route-timeout-cell", wat_loop, cfg).unwrap();

        let routes = host.get_fluxcell_routes("route-timeout-cell").unwrap();
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].timeout_ms, Some(25));

        let start = Instant::now();
        let result = host.invoke_http("route-timeout-cell", "/quick", "GET", vec![], vec![]);
        let elapsed = start.elapsed();

        // Must fail with timeout error
        assert!(result.is_err());
        // Must complete quickly according to route timeout (25ms), well before the 10s default
        assert!(elapsed < Duration::from_millis(500), "Route timeout did not terminate in time: {:?}", elapsed);
    }

    #[test]
    fn test_checkpoint_step_memoization() {
        use crate::storage::FluxStorage;
        let wat_checkpoint = r#"
        (module
          (import "checkpoint" "get" (func $chk_get (param i32 i32) (result i64)))
          (import "checkpoint" "save" (func $chk_save (param i32 i32 i32 i32 i64) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 1024) "step1")
          (data (i32.const 1040) "{\"status\":\"first_run\",\"val\":42}")
          (func (export "allocate") (param i32) (result i32) i32.const 2048)
          (func (export "deallocate") (param i32 i32))
          (func (export "handle_event") (param i32 i32) (result i64)
            (local $cached i64)
            ;; Check if step1 is already cached
            (local.set $cached (call $chk_get (i32.const 1024) (i32.const 5)))
            (if (i64.eqz (local.get $cached))
              (then
                ;; Not cached: save result and return first_run
                (drop (call $chk_save (i32.const 1024) (i32.const 5) (i32.const 1040) (i32.const 31) (i64.const 86400)))
                ;; (1040 << 32) | 31 = 4466765987871
                (return (i64.const 4466765987871))
              )
            )
            ;; Cached: return cached pointer
            (local.get $cached)
          )
        )
        "#;

        #[cfg(feature = "kevy")]
        let storage = Arc::new(crate::storage::KevyStorage::new_in_memory().unwrap());
        #[cfg(not(feature = "kevy"))]
        let storage = Arc::new(crate::storage::InMemoryStorage::new());

        let host = WasmHost::new(5, Some(storage.clone())).unwrap();
        host.register_wat("checkpoint-cell", wat_checkpoint, FluxcellWasmConfig::default()).unwrap();

        let event_payload_1 = serde_json::json!({
            "id": "cmd-001-uuidv7",
            "topic": "orders.create",
            "payload": { "amount": 500 }
        });

        // First run: executes step, saves checkpoint
        let res1 = host.invoke_event("checkpoint-cell", &event_payload_1).unwrap();
        assert_eq!(res1["status"], "first_run");
        assert_eq!(res1["val"], 42);

        // Verify checkpoint was written to storage with fluxcell + command scoping
        let cached = run_async(storage.get("chk:checkpoint-cell:cmd-001-uuidv7:step1")).unwrap();
        assert!(cached.is_some());
        assert_eq!(cached.unwrap(), "{\"status\":\"first_run\",\"val\":42}");

        // Modify storage directly to simulate a mutated cache to prove second run is memoized
        run_async(storage.set("chk:checkpoint-cell:cmd-001-uuidv7:step1", "{\"status\":\"from_cache\",\"cached\":true}", 86400)).unwrap();

        // Second run with SAME command ID: returns from cache!
        let res2 = host.invoke_event("checkpoint-cell", &event_payload_1).unwrap();
        assert_eq!(res2["status"], "from_cache");
        assert_eq!(res2["cached"], true);

        // Third run with DIFFERENT command ID: executes anew!
        let event_payload_2 = serde_json::json!({
            "id": "cmd-002-uuidv7",
            "topic": "orders.create",
            "payload": { "amount": 500 }
        });
        let res3 = host.invoke_event("checkpoint-cell", &event_payload_2).unwrap();
        assert_eq!(res3["status"], "first_run");
    }

    #[test]
    fn test_decoupled_storage_tiers() {
        use crate::storage::FluxStorage;
        let wat_tiers = r#"
        (module
          (import "checkpoint" "save" (func $chk_save (param i32 i32 i32 i32 i64) (result i32)))
          (import "kv_store" "set" (func $kv_set (param i32 i32 i32 i32 i64) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 1024) "step_auth")
          (data (i32.const 1040) "{\"internal\":true}")
          (data (i32.const 1060) "user_session")
          (data (i32.const 1080) "user_123_data")
          (func (export "allocate") (param i32) (result i32) i32.const 2048)
          (func (export "deallocate") (param i32 i32))
          (func (export "handle_event") (param i32 i32) (result i64)
            ;; 1. Save checkpoint into internal storage
            (drop (call $chk_save (i32.const 1024) (i32.const 9) (i32.const 1040) (i32.const 17) (i64.const 3600)))
            ;; 2. Save key into fluxcell KV storage
            (drop (call $kv_set (i32.const 1060) (i32.const 12) (i32.const 1080) (i32.const 13) (i64.const 3600)))
            (return (i64.const 0))
          )
        )
        "#;

        let internal_store = Arc::new(crate::storage::KevyStorage::new_in_memory().unwrap());
        let fluxcell_store = Arc::new(crate::storage::KevyStorage::new_in_memory().unwrap());

        let host = WasmHost::with_dual_storage(5, Some(internal_store.clone()), Some(fluxcell_store.clone()), None).unwrap();
        host.register_wat("tier-cell", wat_tiers, FluxcellWasmConfig::default()).unwrap();

        let event = serde_json::json!({
            "id": "cmd-tier-test-01",
            "topic": "test.tier",
            "payload": {}
        });

        let _ = host.invoke_event("tier-cell", &event);

        // Verify internal storage has fluxcell-namespaced checkpoint but NOT kv key
        let chk = run_async(internal_store.get("chk:tier-cell:cmd-tier-test-01:step_auth")).unwrap();
        assert_eq!(chk.as_deref(), Some("{\"internal\":true}"));
        let unnamespaced_chk = run_async(internal_store.get("chk:cmd-tier-test-01:step_auth")).unwrap();
        assert_eq!(unnamespaced_chk, None, "Un-namespaced checkpoint must not exist");
        let leak_in_internal = run_async(internal_store.get("user_session")).unwrap();
        assert_eq!(leak_in_internal, None, "KV store key must not leak into internal storage");

        // Verify fluxcell storage has auto-namespaced kv key (`cell:<name>:<key>`) and NOT raw key or checkpoint
        let kv = run_async(fluxcell_store.get("cell:tier-cell:user_session")).unwrap();
        assert_eq!(kv.as_deref(), Some("user_123_data"));
        let raw_leak = run_async(fluxcell_store.get("user_session")).unwrap();
        assert_eq!(raw_leak, None, "Un-namespaced key must not exist in fluxcell storage");
        let leak_in_fluxcell = run_async(fluxcell_store.get("chk:tier-cell:cmd-tier-test-01:step_auth")).unwrap();
        assert_eq!(leak_in_fluxcell, None, "Checkpoint must not leak into fluxcell storage");
    }
}

