use anyhow::{anyhow, Context, Result};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use wasmtime::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CircuitState {
    Closed,
    Open,
    HalfOpen,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CircuitPermission {
    Allow,
    Probe,
    Denied,
}

#[derive(Debug, Clone)]
pub struct CircuitBreakerConfig {
    pub consecutive_failure_threshold: u32,
    pub cooloff_duration: Duration,
}

impl Default for CircuitBreakerConfig {
    fn default() -> Self {
        Self {
            consecutive_failure_threshold: 5,
            cooloff_duration: Duration::from_secs(15),
        }
    }
}

pub struct WasmCircuitBreaker {
    config: CircuitBreakerConfig,
    failures: AtomicU32,
    state: RwLock<CircuitState>,
    last_tripped_at: RwLock<Option<Instant>>,
    probing: AtomicBool,
}

impl WasmCircuitBreaker {
    pub fn new(config: CircuitBreakerConfig) -> Self {
        Self {
            config,
            failures: AtomicU32::new(0),
            state: RwLock::new(CircuitState::Closed),
            last_tripped_at: RwLock::new(None),
            probing: AtomicBool::new(false),
        }
    }

    pub fn can_execute(&self) -> CircuitPermission {
        let current_state = *self.state.read().unwrap_or_else(|e| e.into_inner());
        match current_state {
            CircuitState::Closed => CircuitPermission::Allow,
            CircuitState::Open => {
                let tripped_at = *self.last_tripped_at.read().unwrap_or_else(|e| e.into_inner());
                if let Some(t) = tripped_at {
                    if t.elapsed() >= self.config.cooloff_duration {
                        let mut state_lock = self.state.write().unwrap_or_else(|e| e.into_inner());
                        if *state_lock == CircuitState::Open {
                            *state_lock = CircuitState::HalfOpen;
                            self.probing.store(true, Ordering::SeqCst);
                            return CircuitPermission::Probe;
                        }
                    }
                }
                CircuitPermission::Denied
            }
            CircuitState::HalfOpen => {
                if self
                    .probing
                    .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
                {
                    CircuitPermission::Probe
                } else {
                    CircuitPermission::Denied
                }
            }
        }
    }

    pub fn record_success(&self) {
        self.failures.store(0, Ordering::Relaxed);
        self.probing.store(false, Ordering::SeqCst);
        let mut state_lock = self.state.write().unwrap_or_else(|e| e.into_inner());
        *state_lock = CircuitState::Closed;
    }

    pub fn record_failure(&self) {
        self.probing.store(false, Ordering::SeqCst);
        let prev = self.failures.fetch_add(1, Ordering::Relaxed);
        let failures = prev + 1;
        let mut state_lock = self.state.write().unwrap_or_else(|e| e.into_inner());
        if *state_lock == CircuitState::HalfOpen
            || failures >= self.config.consecutive_failure_threshold
        {
            *state_lock = CircuitState::Open;
            let mut tripped_lock = self.last_tripped_at.write().unwrap_or_else(|e| e.into_inner());
            *tripped_lock = Some(Instant::now());
        }
    }

    pub fn is_open(&self) -> bool {
        *self.state.read().unwrap_or_else(|e| e.into_inner()) == CircuitState::Open
    }

    pub fn state(&self) -> CircuitState {
        let current = *self.state.read().unwrap_or_else(|e| e.into_inner());
        if current == CircuitState::Open {
            let tripped_at = *self.last_tripped_at.read().unwrap_or_else(|e| e.into_inner());
            if let Some(t) = tripped_at {
                if t.elapsed() >= self.config.cooloff_duration {
                    return CircuitState::HalfOpen;
                }
            }
        }
        current
    }
}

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

/// Lightweight synchronous semaphore enforcing hard `max_instances` concurrency bounds
/// across both Tokio blocking threads and synchronous callers (zero runtime dependency).
struct ConcurrencyLimiter {
    state: std::sync::Mutex<usize>,
    cvar: std::sync::Condvar,
}

struct ConcurrencyPermit<'a> {
    limiter: &'a ConcurrencyLimiter,
}

impl ConcurrencyLimiter {
    fn new(max_permits: usize) -> Self {
        Self {
            state: std::sync::Mutex::new(max_permits.max(1)),
            cvar: std::sync::Condvar::new(),
        }
    }

    fn acquire(&self) -> ConcurrencyPermit<'_> {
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

struct RegisteredFluxcell {
    #[allow(dead_code)]
    name: String,
    #[allow(dead_code)]
    module: Arc<Module>,
    instance_pre: InstancePre<HostState>,
    config: FluxcellWasmConfig,
    circuit_breaker: Arc<WasmCircuitBreaker>,
    subscriptions: Vec<String>,
    routes: Vec<crate::http::RouteDefinition>,
    migrations: Vec<crate::db::migrations::MigrationSpec>,
    concurrency: ConcurrencyLimiter,
}

struct HostState {
    limits: StoreLimits,
    fluxcell_name: String,
    internal_storage: Option<Arc<dyn crate::storage::FluxStorage>>,
    fluxcell_storage: Option<Arc<dyn crate::storage::FluxStorage>>,
    db_registry: Option<Arc<crate::db::DatabaseRegistry>>,
    broker: Option<Arc<dyn crate::broker::BrokerConsumerAdapter>>,
    broker_registry: Option<Arc<crate::broker::BrokerRegistry>>,
    service_registry: Option<Arc<crate::services::ServiceRegistry>>,
    config_store: Option<Arc<crate::config::ConfigStore>>,
    dynamic_state: Option<Arc<arc_swap::ArcSwap<crate::dynamic_state::DynamicChassisState>>>,
    key_manager: crate::auth_core::jwt::KeyManager,
    active_transactions: HashMap<u64, Box<dyn crate::db::FluxTx>>,
    next_tx_id: u64,
    current_command_id: Option<String>,
    active_host_spans: Vec<crate::telemetry::HostCallSpan>,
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
            concurrency: ConcurrencyLimiter::new(max_instances),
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

        let linker = self.create_linker()?;
        let instance = match linker.instantiate(&mut store, module) {
            Ok(inst) => inst,
            Err(e) => {
                log::warn!("inspect_guest_metadata: linker failed to instantiate module: {:#}", e);
                return Ok(meta);
            }
        };

        // Query get_subscriptions
        if let Ok(func) = instance.get_typed_func::<(), u64>(&mut store, "get_subscriptions") {
            if let Ok(packed) = func.call(&mut store, ()) {
                if let Ok(json_str) = self.read_guest_memory_string(&mut store, &instance, packed) {
                    if let Ok(subs) = serde_json::from_str::<Vec<String>>(&json_str) {
                        meta.subscriptions = subs;
                    }
                }
            }
        }

        // Query get_routes
        if let Ok(func) = instance.get_typed_func::<(), u64>(&mut store, "get_routes") {
            if let Ok(packed) = func.call(&mut store, ()) {
                if let Ok(json_str) = self.read_guest_memory_string(&mut store, &instance, packed) {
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
            if let Ok(packed) = func.call(&mut store, ()) {
                if let Ok(json_str) = self.read_guest_memory_string(&mut store, &instance, packed) {
                    if let Ok(m_list) = serde_json::from_str::<Vec<crate::db::migrations::MigrationSpec>>(&json_str) {
                        meta.migrations = m_list;
                    }
                }
            }
        }

        // Query get_config
        if let Ok(func) = instance.get_typed_func::<(), u64>(&mut store, "get_config") {
            if let Ok(packed) = func.call(&mut store, ()) {
                if let Ok(json_str) = self.read_guest_memory_string(&mut store, &instance, packed) {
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
            if let Ok(packed) = func.call(&mut store, ()) {
                if let Ok(json_str) = self.read_guest_memory_string(&mut store, &instance, packed) {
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

    fn query_guest_metadata(
        &self,
        module: &Module,
        config: &FluxcellWasmConfig,
    ) -> Result<(Vec<String>, Vec<crate::http::RouteDefinition>)> {
        let meta = self.inspect_guest_metadata(module, config)?;
        Ok((meta.subscriptions, meta.routes))
    }

    fn read_guest_memory_string(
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
            let _ = dealloc_fn.call(&mut *store, (ptr as u32, len as u32));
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

    pub fn invoke_http_with_spans(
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

        // 4. Execution with epoch timeout
        match self.invoke_guest_json(&fluxcell, "handle_http", &req_json, effective_timeout) {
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

    pub fn invoke_event_with_spans(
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

        // 2. Execution with epoch timeout
        let (res, spans) = self.invoke_guest_json(
            &fluxcell,
            "handle_event",
            event_payload,
            fluxcell.config.timeout_ms,
        );

        match &res {
            Ok(_) => fluxcell.circuit_breaker.record_success(),
            Err(_) => fluxcell.circuit_breaker.record_failure(),
        }

        (res, spans)
    }

    pub fn invoke_event(
        &self,
        fluxcell_name: &str,
        event_payload: &serde_json::Value,
    ) -> Result<serde_json::Value> {
        let (res, _) = self.invoke_event_with_spans(fluxcell_name, event_payload);
        res
    }

    fn invoke_guest_json(
        &self,
        fluxcell: &RegisteredFluxcell,
        function_name: &str,
        input: &serde_json::Value,
        timeout_ms: u64,
    ) -> (Result<serde_json::Value>, Vec<crate::telemetry::HostCallSpan>) {
        // Enforce hard max_instances concurrency cap for this fluxcell
        let _permit = fluxcell.concurrency.acquire();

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

        // Fresh pooled instantiation from pre-linked InstancePre (zero dirty state leakage, zero pinned RAM)
        let instance = match fluxcell.instance_pre.instantiate(&mut store) {
            Ok(inst) => inst,
            Err(e) => {
                return (
                    Err(anyhow!("{:#}", e).context("Failed to instantiate WASM module")),
                    Vec::new(),
                );
            }
        };

        let res = (|| -> Result<serde_json::Value> {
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

            let input_ptr = alloc_fn.call(&mut store, input_len).map_err(|e| anyhow!("{:#}", e))?;
            memory.write(&mut store, input_ptr as usize, &input_bytes).map_err(|e| anyhow!("{:#}", e))?;

            let packed_res = handler_fn.call(&mut store, (input_ptr, input_len)).map_err(|e| anyhow!("{:#}", e))?;
            let _ = dealloc_fn.call(&mut store, (input_ptr, input_len));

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
            memory.read(&store, res_ptr, &mut res_bytes).map_err(|e| anyhow!("{:#}", e))?;
            let _ = dealloc_fn.call(&mut store, (res_ptr as u32, res_len as u32));

            serde_json::from_slice(&res_bytes).map_err(|e| anyhow!("Failed to parse guest JSON: {}", e))
        })();

        let spans = std::mem::take(&mut store.data_mut().active_host_spans);
        // Store drops here, immediately returning the pooled memory/table slot cleanly to Wasmtime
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

impl WasmHost {
    /// Dispatches HTTP requests to native built-in fluxcells when no guest WASM module is loaded.
    pub async fn dispatch_builtin(
        &self,
        fluxcell_name: &str,
        relative_path: &str,
        method: &str,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    ) -> Result<(u16, Vec<(String, String)>, Vec<u8>), anyhow::Error> {
        let clean_path = relative_path.split('?').next().unwrap_or(relative_path);
        let query_str = relative_path.split_once('?').map(|(_, q)| q).unwrap_or("");

        match fluxcell_name {
            "authn" => {
                let resp = crate::http::handlers::authn::handle_authn_http(
                    method,
                    relative_path,
                    headers,
                    body,
                    self.internal_storage.as_ref(),
                    self.db_registry.as_ref(),
                    self.dynamic_state.as_ref(),
                    &self.key_manager,
                )
                .await;
                return Ok(resp);
            }
            "magic_link" | "magic-link" => {
                if clean_path == "/verify" || clean_path == "/auth/verify" {
                    let mut token_opt = None;
                    for param in query_str.split('&') {
                        if let Some((k, v)) = param.split_once('=') {
                            if k == "token" || k == "code" {
                                token_opt = Some(v.to_string());
                                break;
                            }
                        }
                    }
                    if token_opt.is_none() && !body.is_empty() {
                        if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&body) {
                            token_opt = val.get("token")
                                .or_else(|| val.get("code"))
                                .and_then(|t| t.as_str())
                                .map(|s| s.to_string());
                        }
                    }

                    if let Some(token) = token_opt {
                        let clean_token = token.trim().replace(['-', ' '], "");
                        if let Some(storage) = &self.internal_storage {
                            let key = format!("magic_token:{}", clean_token);
                            if let Ok(Some(stored_raw)) = storage.get_del(&key).await {
                                // Backward-compatible parse: JSON {"email":..., "app_id":..., "tenant":...} or legacy plain email string
                                let (email, app_opt) = if let Ok(v) = serde_json::from_str::<serde_json::Value>(&stored_raw) {
                                    let em = v.get("email")
                                        .and_then(|e| e.as_str())
                                        .unwrap_or(&stored_raw)
                                        .to_string();
                                    let app = v.get("app_id")
                                        .or_else(|| v.get("app"))
                                        .or_else(|| v.get("tenant"))
                                        .and_then(|t| t.as_str())
                                        .map(|s| s.to_string());
                                    (em, app)
                                } else {
                                    (stored_raw, None)
                                };

                                let auth_policy = if let Some(ref ds) = self.dynamic_state {
                                    ds.load().config.auth.resolve_for_app(app_opt.as_deref())
                                } else {
                                    crate::config::AuthConfig::default().resolve_for_app(app_opt.as_deref())
                                };
                                let session_ttl = auth_policy.session_ttl_secs;

                                // Resolve canonical user_id + roles from PostgreSQL `auth_users` / `auth_user_roles` when available
                                #[cfg(feature = "postgres")]
                                let pg_pool = self.db_registry.as_ref().and_then(|r| r.default_pg_pool());

                                let mut resolved_sub = email.clone();
                                let mut resolved_roles = auth_policy.default_roles.clone();
                                let mut resolved_perms: Vec<String> = Vec::new();
                                let mut resolved_org: Option<String> = None;

                                #[cfg(feature = "postgres")]
                                if let Some(ref pool) = pg_pool {
                                    if let Ok(Some(user)) = crate::auth_core::repo::find_user_by_email(pool, &auth_policy.app_id, &email).await {
                                        resolved_sub = user.id.to_string();
                                        resolved_org = user.org_id();
                                        if let Ok(rp) = crate::auth_core::repo::load_user_roles(pool, &auth_policy.app_id, &resolved_sub, &auth_policy.default_roles).await {
                                            resolved_roles = rp.roles;
                                            resolved_perms = rp.permissions;
                                        }
                                    }
                                }

                                let session_id = uuid::Uuid::now_v7().to_string();
                                let now = std::time::SystemTime::now()
                                    .duration_since(std::time::UNIX_EPOCH)
                                    .map(|d| d.as_secs())
                                    .unwrap_or(0);
                                let claims = crate::auth_core::jwt::AccessTokenClaims {
                                    iss: auth_policy.signing.issuer.clone(),
                                    sub: resolved_sub.clone(),
                                    aud: auth_policy.signing.audience.clone(),
                                    iat: now,
                                    nbf: now,
                                    exp: now.saturating_add(session_ttl),
                                    jti: uuid::Uuid::now_v7().to_string(),
                                    sid: session_id.clone(),
                                    email: email.clone(),
                                    email_verified: true,
                                    app_id: app_opt.clone(),
                                    org_id: resolved_org,
                                    roles: resolved_roles.clone(),
                                    permissions: resolved_perms.clone(),
                                };
                                let token_jwt = match self
                                    .key_manager
                                    .mint_jwt(
                                        &auth_policy.app_id,
                                        &claims,
                                        &auth_policy.signing,
                                        #[cfg(feature = "postgres")]
                                        pg_pool.as_ref(),
                                    )
                                    .await
                                {
                                    Ok(jwt) => jwt,
                                    Err(e) => {
                                        log::error!("Failed to mint JWT during magic-link verification: {:#}", e);
                                        let err_bytes = serde_json::json!({
                                            "status": "ERROR",
                                            "error": "TOKEN_SIGNING_FAILED",
                                            "message": "Failed to sign authentication token"
                                        })
                                        .to_string()
                                        .into_bytes();
                                        let headers = vec![("content-type".to_string(), "application/json".to_string())];
                                        return Ok((500, headers, err_bytes));
                                    }
                                };

                                let roles_json = serde_json::to_string(&resolved_roles).unwrap_or_else(|_| "[]".to_string());
                                // Preload Kevy storage cache for L2 lookups
                                let _ = storage.set(&format!("auth:session:{}:roles", session_id), &roles_json, session_ttl).await;
                                let _ = storage.set(&format!("auth:user:{}:roles", resolved_sub), &roles_json, session_ttl).await;

                                let resp = serde_json::json!({
                                    "status": "VERIFIED",
                                    "sub": resolved_sub,
                                    "email": email,
                                    "app_id": app_opt,
                                    "tenant": app_opt,
                                    "session_id": session_id,
                                    "roles": resolved_roles,
                                    "permissions": resolved_perms,
                                    "expires_in": session_ttl,
                                    "token": token_jwt,
                                });
                                let resp_bytes = serde_json::to_vec(&resp).unwrap_or_else(|_| b"{}".to_vec());
                                let headers = vec![("content-type".to_string(), "application/json".to_string())];
                                return Ok((200, headers, resp_bytes));
                            }
                        }
                    }

                    let err_resp = serde_json::json!({
                        "error": "INVALID_OR_EXPIRED_TOKEN",
                        "message": "The magic link token is invalid, expired, or has already been redeemed."
                    });
                    let resp_bytes = serde_json::to_vec(&err_resp).unwrap_or_else(|_| b"{}".to_vec());
                    let headers = vec![("content-type".to_string(), "application/json".to_string())];
                    return Ok((401, headers, resp_bytes));
                } else if clean_path == "/.well-known/jwks.json" || clean_path == "/auth/.well-known/jwks.json" {
                    let auth_policy = if let Some(ref ds) = self.dynamic_state {
                        ds.load().config.auth.resolve_for_app(None)
                    } else {
                        crate::config::AuthConfig::default().resolve_for_app(None)
                    };
                    #[cfg(feature = "postgres")]
                    let pg_pool = self.db_registry.as_ref().and_then(|r| r.default_pg_pool());
                    let jwks = self
                        .key_manager
                        .get_jwks_json(
                            "",
                            &auth_policy.signing,
                            #[cfg(feature = "postgres")]
                            pg_pool.as_ref(),
                        )
                        .await;
                    let resp_bytes = serde_json::to_vec(&jwks).unwrap_or_else(|_| b"{\"keys\":[]}".to_vec());
                    let headers = vec![("content-type".to_string(), "application/json".to_string())];
                    return Ok((200, headers, resp_bytes));
                } else if clean_path == "/.well-known/openid-configuration" || clean_path == "/auth/.well-known/openid-configuration" {
                    let base_url = std::env::var("FLUX__BASE_URL").unwrap_or_else(|_| "http://127.0.0.1:8081".to_string());
                    let oidc_cfg = fluxcell_magic_link::get_openid_configuration(&base_url);
                    let resp_bytes = serde_json::to_vec(&oidc_cfg).unwrap();
                    let headers = vec![("content-type".to_string(), "application/json".to_string())];
                    return Ok((200, headers, resp_bytes));
                } else if clean_path == "/status" {
                    let routes_json: Vec<serde_json::Value> = fluxcell_magic_link::get_routes()
                        .into_iter()
                        .map(|r| serde_json::json!({
                            "method": r.method,
                            "path": r.path,
                            "description": r.description,
                        }))
                        .collect();
                    let status = serde_json::json!({
                        "status": "ok",
                        "fluxcell": "magic_link",
                        "routes": routes_json,
                        "subscriptions": fluxcell_magic_link::get_subscriptions(),
                    });
                    let resp_bytes = serde_json::to_vec(&status).unwrap();
                    let headers = vec![("content-type".to_string(), "application/json".to_string())];
                    return Ok((200, headers, resp_bytes));
                }
            }
            "webhook" => {
                if clean_path == "/health" {
                    let status = serde_json::json!({ "status": "ok", "fluxcell": "webhook" });
                    let resp_bytes = serde_json::to_vec(&status).unwrap();
                    let headers = vec![("content-type".to_string(), "application/json".to_string())];
                    return Ok((200, headers, resp_bytes));
                } else if clean_path == "/dlq" {
                    let dlq_entries: Vec<serde_json::Value> = Vec::new();
                    let resp_bytes = serde_json::to_vec(&dlq_entries).unwrap();
                    let headers = vec![("content-type".to_string(), "application/json".to_string())];
                    return Ok((200, headers, resp_bytes));
                } else if clean_path == "/test" {
                    let resp = serde_json::json!({ "status": "delivered" });
                    let resp_bytes = serde_json::to_vec(&resp).unwrap();
                    let headers = vec![("content-type".to_string(), "application/json".to_string())];
                    return Ok((200, headers, resp_bytes));
                }
            }
            _ => {}
        }

        Err(anyhow!("Fluxcell '{}' not registered", fluxcell_name))
    }
}

#[async_trait::async_trait]
impl crate::http::FluxcellHttpDispatcher for WasmHost {
    async fn dispatch(
        &self,
        fluxcell_name: &str,
        relative_path: &str,
        method: &str,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    ) -> Result<(u16, Vec<(String, String)>, Vec<u8>), anyhow::Error> {
        let (status, resp_headers, resp_body, _) = self
            .dispatch_with_spans(fluxcell_name, relative_path, method, headers, body)
            .await?;
        Ok((status, resp_headers, resp_body))
    }

    async fn dispatch_with_spans(
        &self,
        fluxcell_name: &str,
        relative_path: &str,
        method: &str,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    ) -> Result<(u16, Vec<(String, String)>, Vec<u8>, Vec<crate::telemetry::HostCallSpan>), anyhow::Error> {
        let is_registered = self.is_fluxcell_registered(fluxcell_name);
        if !is_registered {
            let res = self.dispatch_builtin(fluxcell_name, relative_path, method, headers, body).await?;
            return Ok((res.0, res.1, res.2, Vec::new()));
        }

        let offload = self.get_fluxcell_offload_strategy(fluxcell_name).unwrap_or(crate::config::OffloadStrategy::BlockingPool);

        let (res, spans) = match offload {
            crate::config::OffloadStrategy::BlockingPool | crate::config::OffloadStrategy::DedicatedWorker => {
                let host = self.clone();
                let name = fluxcell_name.to_string();
                let rel = relative_path.to_string();
                let m = method.to_string();
                let h = headers.clone();
                let b = body.clone();
                tokio::task::spawn_blocking(move || {
                    host.invoke_http_with_spans(&name, &rel, &m, h, b)
                })
                .await
                .map_err(|e| anyhow!("Execution worker thread join error: {}", e))?
            }
            crate::config::OffloadStrategy::Inline => {
                self.invoke_http_with_spans(fluxcell_name, relative_path, method, headers.clone(), body.clone())
            }
        };

        match res {
            Ok(r) => Ok((r.0, r.1, r.2, spans)),
            Err(e) => {
                match self.dispatch_builtin(fluxcell_name, relative_path, method, headers, body).await {
                    Ok(builtin_res) => Ok((builtin_res.0, builtin_res.1, builtin_res.2, spans)),
                    Err(_) => Err(e),
                }
            }
        }
    }
}

impl WasmHost {
    fn create_linker(&self) -> Result<Linker<HostState>> {
        let mut linker = Linker::new(&self.engine);
        self.bind_host_env(&mut linker)?;
        self.bind_host_db(&mut linker)?;
        self.bind_host_checkpoint(&mut linker)?;
        self.bind_host_kv(&mut linker)?;
        self.bind_host_redis(&mut linker)?;
        self.bind_host_broker(&mut linker)?;
        self.bind_host_config(&mut linker)?;
        self.bind_host_service(&mut linker)?;
        self.bind_host_crypto(&mut linker)?;
        self.bind_host_mailer(&mut linker)?;
        Ok(linker)
    }

    fn bind_host_env(&self, linker: &mut Linker<HostState>) -> Result<()> {
        linker
            .func_wrap(
                "env",
                "abort",
                |_caller: Caller<'_, HostState>, msg_ptr: u32, file_ptr: u32, line: u32, col: u32| {
                    log::error!(
                        "Guest abort triggered: msg_ptr={}, file_ptr={}, line={}, col={}",
                        msg_ptr,
                        file_ptr,
                        line,
                        col
                    );
                },
            )
            .map_err(|e| anyhow!("{:#}", e))?;
        Ok(())
    }

    fn bind_host_db(&self, linker: &mut Linker<HostState>) -> Result<()> {
        linker
            .func_wrap(
                "host_db",
                "begin_tx",
                |mut caller: Caller<'_, HostState>, db_name_ptr: u32, db_name_len: u32| -> u64 {
                    let res: Result<u64> = (|| {
                        if !caller.data().has_capability("db") {
                            return Err(anyhow!("Capability 'db' not granted to fluxcell '{}'", caller.data().fluxcell_name));
                        }
                        let db_name = read_string_from_caller(&mut caller, db_name_ptr, db_name_len)?;
                        let reg = caller
                            .data()
                            .db_registry
                            .clone()
                            .ok_or_else(|| anyhow!("No database configured on this chassis"))?;
                        let db = reg
                            .get(&db_name)
                            .ok_or_else(|| anyhow!("Database '{}' not found in registry", db_name))?;
                        let tx = run_async(db.begin_tx())?;
                        let tx_id = caller.data().next_tx_id;
                        caller.data_mut().next_tx_id += 1;
                        caller.data_mut().active_transactions.insert(tx_id, tx);
                        Ok(tx_id)
                    })();

                    let resp = match res {
                        Ok(tx_id) => serde_json::json!({ "ok": tx_id }),
                        Err(e) => serde_json::json!({ "err": format!("{:#}", e) }),
                    };
                    write_string_to_caller(&mut caller, &resp.to_string()).unwrap_or(0)
                },
            )
            .map_err(|e| anyhow!("{:#}", e))?;

        linker
            .func_wrap(
                "host_db",
                "execute",
                |mut caller: Caller<'_, HostState>,
                 tx_id: u64,
                 sql_ptr: u32,
                 sql_len: u32,
                 params_ptr: u32,
                 params_len: u32|
                 -> u64 {
                    let start = std::time::Instant::now();
                    let (sql_captured, res): (Option<String>, Result<u64>) = match (|| -> Result<(String, u64)> {
                        let sql = read_string_from_caller(&mut caller, sql_ptr, sql_len)?;
                        let params_json = read_string_from_caller(&mut caller, params_ptr, params_len)?;
                        let params: Vec<serde_json::Value> = if params_json.trim().is_empty() {
                            Vec::new()
                        } else {
                            serde_json::from_str(&params_json)
                                .context("Failed to parse params-json as JSON array")?
                        };

                        let mut tx = caller
                            .data_mut()
                            .active_transactions
                            .remove(&tx_id)
                            .ok_or_else(|| anyhow!("Active transaction handle {} not found", tx_id))?;
                        let result = run_async(tx.execute(&sql, &params));
                        caller.data_mut().active_transactions.insert(tx_id, tx);
                        let rows = result?;
                        Ok((sql, rows))
                    })() {
                        Ok((sql, rows)) => (Some(sql), Ok(rows)),
                        Err(e) => (None, Err(e)),
                    };

                    let duration_us = start.elapsed().as_micros() as u64;
                    let (status, detail, target) = match &res {
                        Ok(rows) => ("ok", Some(format!("rows affected: {}", rows)), sql_captured.unwrap_or_default()),
                        Err(e) => ("error", Some(e.to_string()), sql_captured.unwrap_or_default()),
                    };
                    caller.data_mut().active_host_spans.push(crate::telemetry::HostCallSpan {
                        call_type: "db:execute".to_string(),
                        target,
                        duration_us,
                        status: status.to_string(),
                        detail,
                    });

                    let resp = match res {
                        Ok(rows) => serde_json::json!({ "ok": rows }),
                        Err(e) => serde_json::json!({ "err": format!("{:#}", e) }),
                    };
                    write_string_to_caller(&mut caller, &resp.to_string()).unwrap_or(0)
                },
            )
            .map_err(|e| anyhow!("{:#}", e))?;

        linker
            .func_wrap(
                "host_db",
                "query",
                |mut caller: Caller<'_, HostState>,
                 tx_id: u64,
                 sql_ptr: u32,
                 sql_len: u32,
                 params_ptr: u32,
                 params_len: u32|
                 -> u64 {
                    let start = std::time::Instant::now();
                    let (sql_captured, res): (Option<String>, Result<(usize, String)>) = match (|| {
                        let sql = read_string_from_caller(&mut caller, sql_ptr, sql_len)?;
                        let params_json = read_string_from_caller(&mut caller, params_ptr, params_len)?;
                        let params: Vec<serde_json::Value> = if params_json.trim().is_empty() {
                            Vec::new()
                        } else {
                            serde_json::from_str(&params_json)
                                .context("Failed to parse params-json as JSON array")?
                        };

                        let mut tx = caller
                            .data_mut()
                            .active_transactions
                            .remove(&tx_id)
                            .ok_or_else(|| anyhow!("Active transaction handle {} not found", tx_id))?;
                        let result = run_async(tx.query(&sql, &params));
                        caller.data_mut().active_transactions.insert(tx_id, tx);
                        let rows = result?;
                        let row_count = rows.len();
                        let json = serde_json::to_string(&rows).context("Failed to serialize query rows to JSON")?;
                        Ok((sql, row_count, json))
                    })() {
                        Ok((sql, count, json)) => (Some(sql), Ok((count, json))),
                        Err(e) => (None, Err(e)),
                    };

                    let duration_us = start.elapsed().as_micros() as u64;
                    let (status, detail, target) = match &res {
                        Ok((count, _)) => ("ok", Some(format!("rows returned: {}", count)), sql_captured.unwrap_or_default()),
                        Err(e) => ("error", Some(e.to_string()), sql_captured.unwrap_or_default()),
                    };
                    caller.data_mut().active_host_spans.push(crate::telemetry::HostCallSpan {
                        call_type: "db:query".to_string(),
                        target,
                        duration_us,
                        status: status.to_string(),
                        detail,
                    });

                    let resp = match res {
                        Ok((_, rows_str)) => serde_json::json!({ "ok": rows_str }),
                        Err(e) => serde_json::json!({ "err": format!("{:#}", e) }),
                    };
                    write_string_to_caller(&mut caller, &resp.to_string()).unwrap_or(0)
                },
            )
            .map_err(|e| anyhow!("{:#}", e))?;

        linker
            .func_wrap(
                "host_db",
                "commit_tx",
                |mut caller: Caller<'_, HostState>, tx_id: u64| -> u64 {
                    let start = std::time::Instant::now();
                    let res: Result<()> = (|| {
                        let tx = caller
                            .data_mut()
                            .active_transactions
                            .remove(&tx_id)
                            .ok_or_else(|| anyhow!("Active transaction handle {} not found", tx_id))?;
                        run_async(tx.commit())
                    })();
                    let duration_us = start.elapsed().as_micros() as u64;
                    let status = if res.is_ok() { "ok" } else { "error" };
                    caller.data_mut().active_host_spans.push(crate::telemetry::HostCallSpan {
                        call_type: "db:commit".to_string(),
                        target: format!("tx:{}", tx_id),
                        duration_us,
                        status: status.to_string(),
                        detail: None,
                    });

                    let resp = match res {
                        Ok(_) => serde_json::json!({ "ok": true }),
                        Err(e) => serde_json::json!({ "err": format!("{:#}", e) }),
                    };
                    write_string_to_caller(&mut caller, &resp.to_string()).unwrap_or(0)
                },
            )
            .map_err(|e| anyhow!("{:#}", e))?;

        linker
            .func_wrap(
                "host_db",
                "rollback_tx",
                |mut caller: Caller<'_, HostState>, tx_id: u64| -> u64 {
                    let start = std::time::Instant::now();
                    let res: Result<()> = (|| {
                        let tx = caller
                            .data_mut()
                            .active_transactions
                            .remove(&tx_id)
                            .ok_or_else(|| anyhow!("Active transaction handle {} not found", tx_id))?;
                        run_async(tx.rollback())
                    })();
                    let duration_us = start.elapsed().as_micros() as u64;
                    let status = if res.is_ok() { "ok" } else { "error" };
                    caller.data_mut().active_host_spans.push(crate::telemetry::HostCallSpan {
                        call_type: "db:rollback".to_string(),
                        target: format!("tx:{}", tx_id),
                        duration_us,
                        status: status.to_string(),
                        detail: None,
                    });

                    let resp = match res {
                        Ok(_) => serde_json::json!({ "ok": true }),
                        Err(e) => serde_json::json!({ "err": format!("{:#}", e) }),
                    };
                    write_string_to_caller(&mut caller, &resp.to_string()).unwrap_or(0)
                },
            )
            .map_err(|e| anyhow!("{:#}", e))?;

        Ok(())
    }

    fn bind_host_checkpoint(&self, linker: &mut Linker<HostState>) -> Result<()> {
        linker
            .func_wrap(
                "checkpoint",
                "get",
                |mut caller: Caller<'_, HostState>, step_ptr: u32, step_len: u32| -> u64 {
                    let start = std::time::Instant::now();
                    let (key_captured, res): (Option<String>, Result<Option<String>>) = match (|| {
                        if !caller.data().has_capability("kv") && !caller.data().has_capability("checkpoint") {
                            return Err(anyhow!("Capability 'kv'/'checkpoint' not granted to fluxcell '{}'", caller.data().fluxcell_name));
                        }
                        let step_name = read_string_from_caller(&mut caller, step_ptr, step_len)?;
                        let storage = caller
                            .data()
                            .internal_storage
                            .clone()
                            .ok_or_else(|| anyhow!("No internal storage configured on this chassis"))?;
                        let cmd_id = caller
                            .data()
                            .current_command_id
                            .clone()
                            .unwrap_or_else(|| "default".to_string());
                        let cell_scope = if caller.data().fluxcell_name.is_empty() {
                            "default"
                        } else {
                            caller.data().fluxcell_name.as_str()
                        };
                        let key = format!("chk:{}:{}:{}", cell_scope, cmd_id, step_name);
                        let val = run_async(storage.get(&key))?;
                        Ok((key, val))
                    })() {
                        Ok((k, v)) => (Some(k), Ok(v)),
                        Err(e) => (None, Err(e)),
                    };

                    let duration_us = start.elapsed().as_micros() as u64;
                    let status = match &res {
                        Ok(Some(_)) => "hit",
                        Ok(None) => "miss",
                        Err(_) => "error",
                    };
                    caller.data_mut().active_host_spans.push(crate::telemetry::HostCallSpan {
                        call_type: "checkpoint:get".to_string(),
                        target: key_captured.unwrap_or_else(|| "checkpoint".to_string()),
                        duration_us,
                        status: status.to_string(),
                        detail: None,
                    });

                    match res {
                        Ok(Some(cached_val)) => {
                            write_string_to_caller(&mut caller, &cached_val).unwrap_or(0)
                        }
                        _ => 0,
                    }
                },
            )
            .map_err(|e| anyhow!("{:#}", e))?;

        linker
            .func_wrap(
                "checkpoint",
                "save",
                |mut caller: Caller<'_, HostState>,
                 step_ptr: u32,
                 step_len: u32,
                 val_ptr: u32,
                 val_len: u32,
                 ttl_seconds: u64|
                 -> u32 {
                    let start = std::time::Instant::now();
                    let (key_captured, res): (Option<String>, Result<bool>) = match (|| {
                        if !caller.data().has_capability("kv") && !caller.data().has_capability("checkpoint") {
                            return Err(anyhow!("Capability 'kv'/'checkpoint' not granted to fluxcell '{}'", caller.data().fluxcell_name));
                        }
                        let step_name = read_string_from_caller(&mut caller, step_ptr, step_len)?;
                        let val_json = read_string_from_caller(&mut caller, val_ptr, val_len)?;
                        let storage = caller
                            .data()
                            .internal_storage
                            .clone()
                            .ok_or_else(|| anyhow!("No internal storage configured on this chassis"))?;
                        let cmd_id = caller
                            .data()
                            .current_command_id
                            .clone()
                            .unwrap_or_else(|| "default".to_string());
                        let cell_scope = if caller.data().fluxcell_name.is_empty() {
                            "default"
                        } else {
                            caller.data().fluxcell_name.as_str()
                        };
                        let key = format!("chk:{}:{}:{}", cell_scope, cmd_id, step_name);
                        let ttl = if ttl_seconds == 0 { 86_400 } else { ttl_seconds };
                        let ok = run_async(storage.set(&key, &val_json, ttl))?;
                        Ok((key, ok))
                    })() {
                        Ok((k, ok)) => (Some(k), Ok(ok)),
                        Err(e) => (None, Err(e)),
                    };

                    let duration_us = start.elapsed().as_micros() as u64;
                    let status = match &res {
                        Ok(true) => "ok",
                        _ => "error",
                    };
                    caller.data_mut().active_host_spans.push(crate::telemetry::HostCallSpan {
                        call_type: "checkpoint:save".to_string(),
                        target: key_captured.unwrap_or_else(|| "checkpoint".to_string()),
                        duration_us,
                        status: status.to_string(),
                        detail: Some(format!("ttl: {}s", if ttl_seconds == 0 { 86_400 } else { ttl_seconds })),
                    });

                    match res {
                        Ok(true) => 1,
                        _ => 0,
                    }
                },
            )
            .map_err(|e| anyhow!("{:#}", e))?;

        Ok(())
    }

    fn bind_host_kv(&self, linker: &mut Linker<HostState>) -> Result<()> {
        linker
            .func_wrap(
                "kv_store",
                "get",
                |mut caller: Caller<'_, HostState>, key_ptr: u32, key_len: u32| -> u64 {
                    let start = std::time::Instant::now();
                    let (key_captured, res): (Option<String>, Result<Option<String>>) = match (|| {
                        if !caller.data().has_capability("kv") {
                            return Err(anyhow!("Capability 'kv' not granted to this fluxcell"));
                        }
                        let raw_key = read_string_from_caller(&mut caller, key_ptr, key_len)?;
                        let key = caller.data().scoped_kv_key(&raw_key);
                        let storage = caller
                            .data()
                            .fluxcell_storage
                            .clone()
                            .ok_or_else(|| anyhow!("No fluxcell storage configured on this chassis"))?;
                        let val = run_async(storage.get(&key))?;
                        Ok((key, val))
                    })() {
                        Ok((k, v)) => (Some(k), Ok(v)),
                        Err(e) => (None, Err(e)),
                    };

                    let duration_us = start.elapsed().as_micros() as u64;
                    let status = match &res {
                        Ok(Some(_)) => "hit",
                        Ok(None) => "miss",
                        Err(_) => "error",
                    };
                    caller.data_mut().active_host_spans.push(crate::telemetry::HostCallSpan {
                        call_type: "kv:get".to_string(),
                        target: key_captured.unwrap_or_else(|| "kv".to_string()),
                        duration_us,
                        status: status.to_string(),
                        detail: None,
                    });

                    match res {
                        Ok(Some(val)) => write_string_to_caller(&mut caller, &val).unwrap_or(0),
                        _ => 0,
                    }
                },
            )
            .map_err(|e| anyhow!("{:#}", e))?;

        linker
            .func_wrap(
                "kv_store",
                "set",
                |mut caller: Caller<'_, HostState>,
                 key_ptr: u32,
                 key_len: u32,
                 val_ptr: u32,
                 val_len: u32,
                 ttl_seconds: u64|
                 -> u32 {
                    let start = std::time::Instant::now();
                    let (key_captured, res): (Option<String>, Result<bool>) = match (|| {
                        if !caller.data().has_capability("kv") {
                            return Err(anyhow!("Capability 'kv' not granted to this fluxcell"));
                        }
                        let raw_key = read_string_from_caller(&mut caller, key_ptr, key_len)?;
                        let key = caller.data().scoped_kv_key(&raw_key);
                        let val = read_string_from_caller(&mut caller, val_ptr, val_len)?;
                        let storage = caller
                            .data()
                            .fluxcell_storage
                            .clone()
                            .ok_or_else(|| anyhow!("No fluxcell storage configured on this chassis"))?;
                        let ok = run_async(storage.set(&key, &val, ttl_seconds))?;
                        Ok((key, ok))
                    })() {
                        Ok((k, ok)) => (Some(k), Ok(ok)),
                        Err(e) => (None, Err(e)),
                    };

                    let duration_us = start.elapsed().as_micros() as u64;
                    let status = match &res {
                        Ok(true) => "ok",
                        _ => "error",
                    };
                    caller.data_mut().active_host_spans.push(crate::telemetry::HostCallSpan {
                        call_type: "kv:set".to_string(),
                        target: key_captured.unwrap_or_else(|| "kv".to_string()),
                        duration_us,
                        status: status.to_string(),
                        detail: Some(format!("ttl: {}s", ttl_seconds)),
                    });

                    match res {
                        Ok(true) => 1,
                        _ => 0,
                    }
                },
            )
            .map_err(|e| anyhow!("{:#}", e))?;

        linker
            .func_wrap(
                "kv_store",
                "delete",
                |mut caller: Caller<'_, HostState>, key_ptr: u32, key_len: u32| -> u32 {
                    let start = std::time::Instant::now();
                    let (key_captured, res): (Option<String>, Result<bool>) = match (|| {
                        if !caller.data().has_capability("kv") {
                            return Err(anyhow!("Capability 'kv' not granted to this fluxcell"));
                        }
                        let raw_key = read_string_from_caller(&mut caller, key_ptr, key_len)?;
                        let key = caller.data().scoped_kv_key(&raw_key);
                        let storage = caller
                            .data()
                            .fluxcell_storage
                            .clone()
                            .ok_or_else(|| anyhow!("No fluxcell storage configured on this chassis"))?;
                        let ok = run_async(storage.delete(&key))?;
                        Ok((key, ok))
                    })() {
                        Ok((k, ok)) => (Some(k), Ok(ok)),
                        Err(e) => (None, Err(e)),
                    };

                    let duration_us = start.elapsed().as_micros() as u64;
                    let status = match &res {
                        Ok(true) => "ok",
                        _ => "not_found",
                    };
                    caller.data_mut().active_host_spans.push(crate::telemetry::HostCallSpan {
                        call_type: "kv:delete".to_string(),
                        target: key_captured.unwrap_or_else(|| "kv".to_string()),
                        duration_us,
                        status: status.to_string(),
                        detail: None,
                    });

                    match res {
                        Ok(true) => 1,
                        _ => 0,
                    }
                },
            )
            .map_err(|e| anyhow!("{:#}", e))?;

        Ok(())
    }

    fn bind_host_redis(&self, linker: &mut Linker<HostState>) -> Result<()> {
        linker
            .func_wrap(
                "host_redis",
                "execute",
                |mut caller: Caller<'_, HostState>,
                 cmd_ptr: u32,
                 cmd_len: u32,
                 args_ptr: u32,
                 args_len: u32|
                 -> u64 {
                    let start = std::time::Instant::now();
                    let (cmd_captured, res): (Option<String>, Result<serde_json::Value>) = match (|| {
                        if !caller.data().has_capability("kv") && !caller.data().has_capability("redis") {
                            return Err(anyhow!("Capability 'kv'/'redis' not granted to fluxcell '{}'", caller.data().fluxcell_name));
                        }
                        let cmd = read_string_from_caller(&mut caller, cmd_ptr, cmd_len)?;
                        let cmd_upper = cmd.trim().to_ascii_uppercase();
                        const ALLOWED_REDIS_CMDS: &[&str] = &[
                            "PING", "GET", "SET", "SETEX", "SETNX", "GETDEL", "DEL", "EXISTS",
                            "EXPIRE", "TTL", "PTTL", "INCR", "INCRBY", "DECR", "DECRBY",
                            "HGET", "HSET", "HDEL", "HGETALL", "HEXISTS",
                            "LPUSH", "RPUSH", "LPOP", "RPOP", "LRANGE", "LLEN",
                            "SADD", "SREM", "SMEMBERS", "SISMEMBER", "SCARD",
                            "ZADD", "ZREM", "ZRANGE", "ZSCORE", "ZCARD",
                        ];
                        if !ALLOWED_REDIS_CMDS.contains(&cmd_upper.as_str()) {
                            return Err(anyhow!("Redis command '{}' is not permitted for guest fluxcells", cmd_upper));
                        }
                        let args_json = read_string_from_caller(&mut caller, args_ptr, args_len)?;
                        let mut args: Vec<String> = if args_json.trim().is_empty() {
                            Vec::new()
                        } else {
                            serde_json::from_str(&args_json)
                                .map_err(|e| anyhow!("Invalid JSON array of arguments for redis command: {}", e))?
                        };
                        // Enforce cross-fluxcell key isolation on fluxcell-storage
                        if cmd_upper != "PING" && !args.is_empty() {
                            if cmd_upper == "DEL" || cmd_upper == "EXISTS" {
                                for arg in &mut args {
                                    *arg = caller.data().scoped_kv_key(arg);
                                }
                            } else {
                                args[0] = caller.data().scoped_kv_key(&args[0]);
                            }
                        }
                        let storage = caller
                            .data()
                            .fluxcell_storage
                            .clone()
                            .ok_or_else(|| anyhow!("No fluxcell storage/redis configured on this chassis"))?;
                        let val = run_async(storage.execute_cmd(&cmd_upper, &args))?;
                        Ok((cmd_upper, val))
                    })() {
                        Ok((c, v)) => (Some(c), Ok(v)),
                        Err(e) => (None, Err(e)),
                    };

                    let duration_us = start.elapsed().as_micros() as u64;
                    let status = if res.is_ok() { "ok" } else { "error" };
                    caller.data_mut().active_host_spans.push(crate::telemetry::HostCallSpan {
                        call_type: "redis:execute".to_string(),
                        target: cmd_captured.unwrap_or_else(|| "redis".to_string()),
                        duration_us,
                        status: status.to_string(),
                        detail: None,
                    });

                    let resp = match res {
                        Ok(val) => serde_json::json!({ "ok": val }),
                        Err(e) => serde_json::json!({ "err": format!("{:#}", e) }),
                    };
                    write_string_to_caller(&mut caller, &resp.to_string()).unwrap_or(0)
                },
            )
            .map_err(|e| anyhow!("{:#}", e))?;

        Ok(())
    }

    fn bind_host_broker(&self, linker: &mut Linker<HostState>) -> Result<()> {
        let handler = |mut caller: Caller<'_, HostState>,
                       topic_ptr: u32,
                       topic_len: u32,
                       payload_ptr: u32,
                       payload_len: u32|
         -> u32 {
            let start = std::time::Instant::now();
            let mut captured_topic = None;
            let res: Result<()> = (|| {
                if !caller.data().has_capability("broker") {
                    return Err(anyhow!("Capability 'broker' not granted to fluxcell '{}'", caller.data().fluxcell_name));
                }
                let topic = read_string_from_caller(&mut caller, topic_ptr, topic_len)?;
                captured_topic = Some(topic.clone());
                let payload = read_string_from_caller(&mut caller, payload_ptr, payload_len)?;

                if let Some(reg) = caller.data().get_broker_registry() {
                    run_async(reg.publish(&topic, payload.as_bytes()))?;
                } else {
                    let broker = caller
                        .data()
                        .broker
                        .clone()
                        .ok_or_else(|| anyhow!("No broker configured on this chassis"))?;
                    run_async(broker.publish(&topic, payload.as_bytes()))?;
                }
                Ok(())
            })();

            let duration_us = start.elapsed().as_micros() as u64;
            let status = if res.is_ok() { "ok" } else { "error" };
            caller.data_mut().active_host_spans.push(crate::telemetry::HostCallSpan {
                call_type: "host_broker:publish".to_string(),
                target: captured_topic.unwrap_or_else(|| "broker".to_string()),
                duration_us,
                status: status.to_string(),
                detail: None,
            });

            if res.is_ok() { 1 } else { 0 }
        };

        let publish_to_handler = |mut caller: Caller<'_, HostState>,
                                  broker_ptr: u32,
                                  broker_len: u32,
                                  topic_ptr: u32,
                                  topic_len: u32,
                                  payload_ptr: u32,
                                  payload_len: u32|
         -> u32 {
            let start = std::time::Instant::now();
            let mut captured_target = None;
            let res: Result<()> = (|| {
                if !caller.data().has_capability("broker") {
                    return Err(anyhow!("Capability 'broker' not granted to fluxcell '{}'", caller.data().fluxcell_name));
                }
                let broker_name = read_string_from_caller(&mut caller, broker_ptr, broker_len)?;
                let topic = read_string_from_caller(&mut caller, topic_ptr, topic_len)?;
                captured_target = Some(format!("{}:{}", broker_name, topic));
                let payload = read_string_from_caller(&mut caller, payload_ptr, payload_len)?;

                if let Some(reg) = caller.data().get_broker_registry() {
                    run_async(reg.publish_to(&broker_name, &topic, payload.as_bytes()))?;
                } else if broker_name.is_empty() || broker_name == "default" {
                    let broker = caller
                        .data()
                        .broker
                        .clone()
                        .ok_or_else(|| anyhow!("No broker configured on this chassis"))?;
                    run_async(broker.publish(&topic, payload.as_bytes()))?;
                } else {
                    return Err(anyhow!("Broker '{}' not found in registry", broker_name));
                }
                Ok(())
            })();

            let duration_us = start.elapsed().as_micros() as u64;
            let status = if res.is_ok() { "ok" } else { "error" };
            caller.data_mut().active_host_spans.push(crate::telemetry::HostCallSpan {
                call_type: "host_broker:publish_to".to_string(),
                target: captured_target.unwrap_or_else(|| "broker".to_string()),
                duration_us,
                status: status.to_string(),
                detail: None,
            });

            if res.is_ok() { 1 } else { 0 }
        };

        linker
            .func_wrap("host_broker", "publish", handler)
            .map_err(|e| anyhow!("{:#}", e))?;
        linker
            .func_wrap("host-broker", "publish", handler)
            .map_err(|e| anyhow!("{:#}", e))?;
        linker
            .func_wrap("host_broker", "publish_to", publish_to_handler)
            .map_err(|e| anyhow!("{:#}", e))?;
        linker
            .func_wrap("host-broker", "publish_to", publish_to_handler)
            .map_err(|e| anyhow!("{:#}", e))?;
        Ok(())
    }

    fn bind_host_config(&self, linker: &mut Linker<HostState>) -> Result<()> {
        let handler = |mut caller: Caller<'_, HostState>, key_ptr: u32, key_len: u32| -> u64 {
            let res: Result<Option<String>> = (|| {
                if !caller.data().has_capability("config") {
                    return Err(anyhow!("Capability 'config' not granted to fluxcell '{}'", caller.data().fluxcell_name));
                }
                let key = read_string_from_caller(&mut caller, key_ptr, key_len)?;
                Ok(caller.data().get_config(&key))
            })();

            let resp = match res {
                Ok(Some(val)) => serde_json::json!({ "ok": val }),
                Ok(None) => serde_json::json!({ "ok": null }),
                Err(e) => serde_json::json!({ "err": format!("{:#}", e) }),
            };
            write_string_to_caller(&mut caller, &resp.to_string()).unwrap_or(0)
        };

        linker
            .func_wrap("host_config", "get", handler)
            .map_err(|e| anyhow!("{:#}", e))?;
        linker
            .func_wrap("host-config", "get", handler)
            .map_err(|e| anyhow!("{:#}", e))?;

        let app_cfg_handler = |mut caller: Caller<'_, HostState>, app_ptr: u32, app_len: u32| -> u64 {
            let res: Result<serde_json::Value> = (|| {
                let app_id = if app_len == 0 {
                    String::new()
                } else {
                    read_string_from_caller(&mut caller, app_ptr, app_len)?
                };
                let app_opt = if app_id.trim().is_empty() {
                    None
                } else {
                    Some(app_id.as_str())
                };
                Ok(caller.data().get_scoped_app_config(app_opt))
            })();
            let resp = match res {
                Ok(val) => serde_json::json!({ "ok": val }),
                Err(e) => serde_json::json!({ "err": format!("{:#}", e) }),
            };
            write_string_to_caller(&mut caller, &resp.to_string()).unwrap_or(0)
        };

        linker
            .func_wrap("host_config", "get_app_config", app_cfg_handler)
            .map_err(|e| anyhow!("{:#}", e))?;
        linker
            .func_wrap("host-config", "get_app_config", app_cfg_handler)
            .map_err(|e| anyhow!("{:#}", e))?;
        Ok(())
    }

    fn bind_host_crypto(&self, linker: &mut Linker<HostState>) -> Result<()> {
        let hash_handler = |mut caller: Caller<'_, HostState>, pw_ptr: u32, pw_len: u32| -> u64 {
            let res: Result<String> = (|| {
                if !caller.data().has_capability("crypto.password") {
                    return Err(anyhow!("Capability 'crypto.password' not granted"));
                }
                let pw = read_string_from_caller(&mut caller, pw_ptr, pw_len)?;
                run_async(crate::auth_core::password::hash_password(pw))
            })();
            let resp = match res {
                Ok(h) => serde_json::json!({ "ok": h }),
                Err(e) => serde_json::json!({ "err": format!("{:#}", e) }),
            };
            write_string_to_caller(&mut caller, &resp.to_string()).unwrap_or(0)
        };

        let verify_handler = |mut caller: Caller<'_, HostState>, req_ptr: u32, req_len: u32| -> u64 {
            let res: Result<bool> = (|| {
                if !caller.data().has_capability("crypto.password") {
                    return Err(anyhow!("Capability 'crypto.password' not granted"));
                }
                let req_str = read_string_from_caller(&mut caller, req_ptr, req_len)?;
                let val: serde_json::Value = serde_json::from_str(&req_str)?;
                let pw = val.get("password").and_then(|v| v.as_str()).unwrap_or("").to_string();
                let stored = val.get("stored_hash").and_then(|v| v.as_str()).map(|s| s.to_string());
                run_async(crate::auth_core::password::verify_password_constant_time(pw, stored))
            })();
            let resp = match res {
                Ok(ok) => serde_json::json!({ "ok": ok }),
                Err(e) => serde_json::json!({ "err": format!("{:#}", e) }),
            };
            write_string_to_caller(&mut caller, &resp.to_string()).unwrap_or(0)
        };

        let jwt_sign_handler = |mut caller: Caller<'_, HostState>, req_ptr: u32, req_len: u32| -> u64 {
            let res: Result<String> = (|| {
                if !caller.data().has_capability("crypto.jwt") {
                    return Err(anyhow!("Capability 'crypto.jwt' not granted"));
                }
                let req_str = read_string_from_caller(&mut caller, req_ptr, req_len)?;
                let val: serde_json::Value = serde_json::from_str(&req_str)?;
                let app_id = val.get("app_id").and_then(|v| v.as_str()).unwrap_or("").to_string();
                let claims: crate::auth_core::jwt::AccessTokenClaims = serde_json::from_value(
                    val.get("claims").cloned().unwrap_or(serde_json::Value::Null),
                )?;
                let signing_cfg = if let Some(ref ds) = caller.data().dynamic_state {
                    ds.load().config.auth.resolve_for_app(if app_id.is_empty() { None } else { Some(&app_id) }).signing
                } else {
                    crate::config::AuthSigningConfig::default()
                };
                let km = caller.data().key_manager.clone();
                #[cfg(feature = "postgres")]
                let pg_pool = caller.data().db_registry.as_ref().and_then(|r| r.default_pg_pool());
                run_async(km.mint_jwt(
                    &app_id,
                    &claims,
                    &signing_cfg,
                    #[cfg(feature = "postgres")]
                    pg_pool.as_ref(),
                ))
            })();
            let resp = match res {
                Ok(jwt) => serde_json::json!({ "ok": jwt }),
                Err(e) => serde_json::json!({ "err": format!("{:#}", e) }),
            };
            write_string_to_caller(&mut caller, &resp.to_string()).unwrap_or(0)
        };

        let jwt_verify_handler = |mut caller: Caller<'_, HostState>, req_ptr: u32, req_len: u32| -> u64 {
            let res: Result<crate::auth_core::jwt::AccessTokenClaims> = (|| {
                if !caller.data().has_capability("crypto.jwt") {
                    return Err(anyhow!("Capability 'crypto.jwt' not granted"));
                }
                let req_str = read_string_from_caller(&mut caller, req_ptr, req_len)?;
                let val: serde_json::Value = serde_json::from_str(&req_str)?;
                let app_id = val.get("app_id").and_then(|v| v.as_str()).unwrap_or("").to_string();
                let token = val.get("token").and_then(|v| v.as_str()).unwrap_or("").to_string();
                let signing_cfg = if let Some(ref ds) = caller.data().dynamic_state {
                    ds.load().config.auth.resolve_for_app(if app_id.is_empty() { None } else { Some(&app_id) }).signing
                } else {
                    crate::config::AuthSigningConfig::default()
                };
                let km = caller.data().key_manager.clone();
                #[cfg(feature = "postgres")]
                let pg_pool = caller.data().db_registry.as_ref().and_then(|r| r.default_pg_pool());
                run_async(km.verify_jwt(
                    &app_id,
                    &token,
                    &signing_cfg,
                    #[cfg(feature = "postgres")]
                    pg_pool.as_ref(),
                ))
            })();
            let resp = match res {
                Ok(claims) => serde_json::json!({ "ok": claims }),
                Err(e) => serde_json::json!({ "err": format!("{:#}", e) }),
            };
            write_string_to_caller(&mut caller, &resp.to_string()).unwrap_or(0)
        };

        let jwks_handler = |mut caller: Caller<'_, HostState>, app_ptr: u32, app_len: u32| -> u64 {
            let res: Result<serde_json::Value> = (|| {
                if !caller.data().has_capability("crypto.jwt") {
                    return Err(anyhow!("Capability 'crypto.jwt' not granted"));
                }
                let app_id = if app_len == 0 {
                    String::new()
                } else {
                    read_string_from_caller(&mut caller, app_ptr, app_len)?
                };
                let signing_cfg = if let Some(ref ds) = caller.data().dynamic_state {
                    ds.load().config.auth.resolve_for_app(if app_id.is_empty() { None } else { Some(&app_id) }).signing
                } else {
                    crate::config::AuthSigningConfig::default()
                };
                let km = caller.data().key_manager.clone();
                #[cfg(feature = "postgres")]
                let pg_pool = caller.data().db_registry.as_ref().and_then(|r| r.default_pg_pool());
                Ok(run_async(async move {
                    km.get_jwks_json(
                        &app_id,
                        &signing_cfg,
                        #[cfg(feature = "postgres")]
                        pg_pool.as_ref(),
                    )
                    .await
                }))
            })();
            let resp = match res {
                Ok(jwks) => serde_json::json!({ "ok": jwks }),
                Err(e) => serde_json::json!({ "err": format!("{:#}", e) }),
            };
            write_string_to_caller(&mut caller, &resp.to_string()).unwrap_or(0)
        };

        linker.func_wrap("host_crypto", "argon2_hash", hash_handler).map_err(|e| anyhow!("{:#}", e))?;
        linker.func_wrap("host_crypto", "argon2_verify_ct", verify_handler).map_err(|e| anyhow!("{:#}", e))?;
        linker.func_wrap("host_crypto", "jwt_sign", jwt_sign_handler).map_err(|e| anyhow!("{:#}", e))?;
        linker.func_wrap("host_crypto", "jwt_verify", jwt_verify_handler).map_err(|e| anyhow!("{:#}", e))?;
        linker.func_wrap("host_crypto", "jwks_json", jwks_handler).map_err(|e| anyhow!("{:#}", e))?;
        Ok(())
    }

    fn bind_host_mailer(&self, linker: &mut Linker<HostState>) -> Result<()> {
        let send_handler = |mut caller: Caller<'_, HostState>, req_ptr: u32, req_len: u32| -> u64 {
            let res: Result<()> = (|| {
                if !caller.data().has_capability("mailer") {
                    return Err(anyhow!("Capability 'mailer' not granted"));
                }
                let req_str = read_string_from_caller(&mut caller, req_ptr, req_len)?;
                let val: serde_json::Value = serde_json::from_str(&req_str)?;
                let app_id = val.get("app_id").and_then(|v| v.as_str()).unwrap_or("");
                let to = val.get("to").and_then(|v| v.as_str()).ok_or_else(|| anyhow!("Missing 'to'"))?;
                let subject = val.get("subject").and_then(|v| v.as_str()).unwrap_or("");
                let html = val.get("html").and_then(|v| v.as_str()).unwrap_or("");
                let text = val.get("text").and_then(|v| v.as_str()).unwrap_or("");

                let (mailer_cfg, debug_mailer) = if let Some(ref ds) = caller.data().dynamic_state {
                    let state = ds.load();
                    (
                        state
                            .mailer_registry
                            .get_config(if app_id.is_empty() { None } else { Some(app_id) })
                            .clone(),
                        state.config.debug.mailer_enabled(),
                    )
                } else {
                    (
                        crate::mailer::MailerConfig::from_env(),
                        crate::config::DebugConfig::from_env().mailer_enabled(),
                    )
                };
                run_async(crate::mailer::send_transactional_email_with_debug(
                    &mailer_cfg,
                    to,
                    subject,
                    html,
                    text,
                    debug_mailer,
                ))
                .map_err(|e| anyhow!("{}", e))
            })();
            let resp = match res {
                Ok(()) => serde_json::json!({ "ok": true }),
                Err(e) => serde_json::json!({ "err": format!("{:#}", e) }),
            };
            write_string_to_caller(&mut caller, &resp.to_string()).unwrap_or(0)
        };

        let branding_handler = |mut caller: Caller<'_, HostState>, app_ptr: u32, app_len: u32| -> u64 {
            let res: Result<serde_json::Value> = (|| {
                if !caller.data().has_capability("mailer") {
                    return Err(anyhow!("Capability 'mailer' not granted"));
                }
                let app_id = if app_len == 0 {
                    String::new()
                } else {
                    read_string_from_caller(&mut caller, app_ptr, app_len)?
                };
                let mailer_cfg = if let Some(ref ds) = caller.data().dynamic_state {
                    ds.load().mailer_registry.get_config(if app_id.is_empty() { None } else { Some(&app_id) }).clone()
                } else {
                    crate::mailer::MailerConfig::from_env()
                };
                Ok(serde_json::json!({
                    "app_name": mailer_cfg.app_name,
                    "logo_url": mailer_cfg.logo_url,
                    "accent_color": mailer_cfg.accent_color,
                    "base_url": mailer_cfg.base_url,
                }))
            })();
            let resp = match res {
                Ok(v) => serde_json::json!({ "ok": v }),
                Err(e) => serde_json::json!({ "err": format!("{:#}", e) }),
            };
            write_string_to_caller(&mut caller, &resp.to_string()).unwrap_or(0)
        };

        linker.func_wrap("host_mailer", "send", send_handler).map_err(|e| anyhow!("{:#}", e))?;
        linker.func_wrap("host_mailer", "get_branding", branding_handler).map_err(|e| anyhow!("{:#}", e))?;
        Ok(())
    }

    fn bind_host_service(&self, linker: &mut Linker<HostState>) -> Result<()> {
        let handler = |mut caller: Caller<'_, HostState>, req_ptr: u32, req_len: u32| -> u64 {
            let start = std::time::Instant::now();
            let mut captured_service = None;
            let mut captured_method = None;

            let res: Result<crate::services::ServiceResponseEnvelope> = (|| {
                if !caller.data().has_capability("services") {
                    return Err(anyhow!("Capability 'services' not granted to fluxcell '{}'", caller.data().fluxcell_name));
                }
                let req_json = read_string_from_caller(&mut caller, req_ptr, req_len)?;
                let req: crate::services::ServiceRequestEnvelope = serde_json::from_str(&req_json)
                    .context("Failed to deserialize ServiceRequestEnvelope from guest")?;
                captured_service = Some(req.service.clone());
                captured_method = Some(req.method.clone());

                let registry = caller
                    .data()
                    .get_service_registry()
                    .ok_or_else(|| anyhow!("No service registry configured on this chassis"))?;

                run_async(registry.call(&req))
            })();

            let duration_us = start.elapsed().as_micros() as u64;
            let (status, detail) = match &res {
                Ok(envelope) => {
                    let s = if envelope.status < 400 { "ok" } else { "http_error" };
                    (s, Some(format!("HTTP {}", envelope.status)))
                }
                Err(e) => ("error", Some(e.to_string())),
            };

            let target = match (captured_service, captured_method) {
                (Some(s), Some(m)) => format!("{}:{}", s, m),
                (Some(s), None) => s,
                _ => "service".to_string(),
            };

            caller.data_mut().active_host_spans.push(crate::telemetry::HostCallSpan {
                call_type: "host_service:call".to_string(),
                target,
                duration_us,
                status: status.to_string(),
                detail,
            });

            let resp = match res {
                Ok(envelope) => serde_json::json!({ "ok": envelope }),
                Err(e) => serde_json::json!({ "err": format!("{:#}", e) }),
            };
            write_string_to_caller(&mut caller, &resp.to_string()).unwrap_or(0)
        };

        linker
            .func_wrap("host_service", "call", handler)
            .map_err(|e| anyhow!("{:#}", e))?;
        linker
            .func_wrap("host-service", "call", handler)
            .map_err(|e| anyhow!("{:#}", e))?;

        let health_handler = |mut caller: Caller<'_, HostState>, name_ptr: u32, name_len: u32| -> u64 {
            let res: Result<crate::services::ServiceHealthReport> = (|| {
                if !caller.data().has_capability("services") {
                    return Err(anyhow!("Capability 'services' not granted to fluxcell '{}'", caller.data().fluxcell_name));
                }
                let name = read_string_from_caller(&mut caller, name_ptr, name_len)?;
                let registry = caller
                    .data()
                    .get_service_registry()
                    .ok_or_else(|| anyhow!("No service registry configured on this chassis"))?;

                let report = run_async(registry.check_service_health(&name))
                    .ok_or_else(|| anyhow!("Service '{}' not found in registry", name))?;
                Ok(report)
            })();

            let resp = match res {
                Ok(report) => serde_json::json!({ "ok": report }),
                Err(e) => serde_json::json!({ "err": format!("{:#}", e) }),
            };
            write_string_to_caller(&mut caller, &resp.to_string()).unwrap_or(0)
        };

        linker
            .func_wrap("host_service", "check_health", health_handler)
            .map_err(|e| anyhow!("{:#}", e))?;
        linker
            .func_wrap("host-service", "check-health", health_handler)
            .map_err(|e| anyhow!("{:#}", e))?;

        Ok(())
    }
}

fn read_string_from_caller<T>(caller: &mut Caller<'_, T>, ptr: u32, len: u32) -> Result<String> {
    const MAX_HOST_STRING_BYTES: usize = 16 * 1024 * 1024; // 16 MB hard cap per host call
    if (len as usize) > MAX_HOST_STRING_BYTES {
        return Err(anyhow!(
            "Host call string length {} exceeds maximum allowed {} bytes",
            len,
            MAX_HOST_STRING_BYTES
        ));
    }

    let memory = caller
        .get_export("memory")
        .and_then(|e| e.into_memory())
        .ok_or_else(|| anyhow!("Fluxcell does not export 'memory'"))?;

    let mem_size = memory.data_size(&*caller);
    let end = (ptr as usize).saturating_add(len as usize);
    if end > mem_size {
        return Err(anyhow!("Memory access out of bounds: {} > {}", end, mem_size));
    }

    let mut buf = vec![0u8; len as usize];
    memory
        .read(&*caller, ptr as usize, &mut buf)
        .map_err(|e| anyhow!("{:#}", e))?;
    String::from_utf8(buf).map_err(|e| anyhow!("Invalid UTF-8 from guest memory: {}", e))
}

fn write_string_to_caller<T>(caller: &mut Caller<'_, T>, s: &str) -> Result<u64> {
    let bytes = s.as_bytes();
    let len = bytes.len() as u32;

    let alloc_fn = caller
        .get_export("allocate")
        .and_then(|e| e.into_func())
        .ok_or_else(|| anyhow!("Fluxcell does not export 'allocate'"))?
        .typed::<u32, u32>(&*caller)
        .map_err(|e| anyhow!("{:#}", e))?;

    let ptr = alloc_fn
        .call(&mut *caller, len)
        .map_err(|e| anyhow!("{:#}", e))?;

    let memory = caller
        .get_export("memory")
        .and_then(|e| e.into_memory())
        .ok_or_else(|| anyhow!("Fluxcell does not export 'memory'"))?;

    memory
        .write(&mut *caller, ptr as usize, bytes)
        .map_err(|e| anyhow!("{:#}", e))?;
    Ok(((ptr as u64) << 32) | (len as u64))
}

fn fallback_runtime() -> &'static tokio::runtime::Runtime {
    static FALLBACK_RT: std::sync::OnceLock<tokio::runtime::Runtime> = std::sync::OnceLock::new();
    FALLBACK_RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("Failed to initialize fallback Tokio runtime")
    })
}

fn run_async<F: std::future::Future<Output = R> + Send, R: Send>(fut: F) -> R {
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread {
            tokio::task::block_in_place(|| handle.block_on(fut))
        } else {
            // Execute on shared multi-thread fallback runtime instead of spawning a new OS thread + runtime per call
            std::thread::scope(|s| {
                s.spawn(|| fallback_runtime().block_on(fut))
                    .join()
                    .unwrap_or_else(|e| std::panic::resume_unwind(e))
            })
        }
    } else {
        fallback_runtime().block_on(fut)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

