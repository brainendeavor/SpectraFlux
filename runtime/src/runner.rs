use anyhow::{Context, Result};
use hyper_util::rt::TokioIo;
use hyper_util::server::conn::auto::Builder as ServerBuilder;
use crate::broker::create_broker;
use crate::config::FluxConfig;
use crate::db::{DatabaseRegistry, PostgresDb};
use crate::deployer::{DeployerGuard, DeployerRegistry, FluxcellDeployer, FluxcellStatus};
use crate::http::{FluxRouter, RouteDefinition};
use crate::storage::create_storage_from_url;
use crate::telemetry::TelemetryClient;
use crate::wasm::{CircuitBreakerConfig, FluxcellWasmConfig, WasmHost};
use std::net::SocketAddr;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;

pub async fn start_server(config_override: Option<String>) -> Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    log::info!("🚀 Initializing SpectraFlux Engine...");

    // 1. Load Tiered Configuration (Last One Wins):
    //   Tier 1: Built-in defaults
    //   Tier 2: Environment variables (FLUX__*, FLUX_PORT, FLUX_HOST, DATABASE_URL)
    //   Tier 3: Shared / Seed config (FLUX_CONFIG / --config, or FLUX_CONFIG_STORE Redis/Postgres)
    //   Tier 4: Local mutable override (/data/spectra-flux.toml or FLUX_CONFIG_OVERRIDE)
    let config_path = config_override
        .or_else(|| std::env::var("FLUX_CONFIG").ok())
        .unwrap_or_else(|| "spectra-flux.toml".to_string());

    let (seed_config, resolved_seed_path) = match FluxConfig::load_from_file_with_source(&config_path) {
        Ok(res) => {
            log::info!("Loaded seed configuration from '{}'", res.1);
            res
        }
        Err(e) => {
            log::warn!(
                "{}. Falling back to default configuration.",
                crate::error_codes::FLUX_CFG_0004.format_log(format!("Could not load '{}': {}", config_path, e))
            );
            (FluxConfig::default_local(), "built-in default (in-memory)".to_string())
        }
    };

    let seed_file_raw = if std::path::Path::new(&resolved_seed_path).exists() {
        std::fs::read_to_string(&resolved_seed_path).unwrap_or_default()
    } else {
        String::new()
    };

    let stores = crate::config::resolve_config_stores(&resolved_seed_path);
    log::info!(
        "Config persistence store: backend={} descriptor='{}' (separate_override={})",
        stores.local_store.backend_name(),
        stores.local_store.descriptor(),
        stores.local_override_is_separate
    );

    // Tier 3 shared store (if configured) takes precedence over seed file as the Tier 3 baseline
    let shared_raw = if let Some(ref shared) = stores.shared_store {
        match shared.load_config().await {
            Ok(Some(c)) if !c.trim().is_empty() => {
                log::info!("Loaded Tier 3 shared config from '{}'", shared.descriptor());
                Some(c)
            }
            Ok(_) => None,
            Err(e) => {
                log::warn!("Failed to load Tier 3 shared config from '{}': {}", shared.descriptor(), e);
                None
            }
        }
    } else {
        None
    };

    let tier3_raw = shared_raw.unwrap_or_else(|| seed_file_raw.clone());

    // Tier 4 local mutable override (when separate from seed file)
    let local_override_raw = if stores.local_override_is_separate {
        match stores.local_store.load_config().await {
            Ok(Some(c)) if !c.trim().is_empty() => {
                log::info!(
                    "Loaded Tier 4 local config override from '{}' (seed: '{}')",
                    stores.local_store.descriptor(),
                    resolved_seed_path
                );
                Some(c)
            }
            Ok(_) => None,
            Err(e) => {
                log::warn!(
                    "Failed to load Tier 4 local config override from '{}': {}",
                    stores.local_store.descriptor(),
                    e
                );
                None
            }
        }
    } else {
        None
    };

    let using_override = local_override_raw.is_some();
    let active_raw_toml = local_override_raw.unwrap_or_else(|| tier3_raw.clone());
    let active_config_path = if using_override {
        stores
            .local_store
            .file_path()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|| stores.local_store.descriptor())
    } else {
        resolved_seed_path.clone()
    };

    let config = if !active_raw_toml.trim().is_empty() {
        match FluxConfig::from_tiered_toml(Some(&active_raw_toml)) {
            Ok(c) => c,
            Err(e) => {
                log::warn!(
                    "Failed to parse active tiered config '{}': {}; falling back to seed config",
                    active_config_path,
                    e
                );
                seed_config
            }
        }
    } else {
        seed_config
    };

    let config_summary = Arc::new(config.to_sanitized_json(&active_config_path));

    let dynamic_state = Arc::new(arc_swap::ArcSwap::new(Arc::new(
        crate::dynamic_state::DynamicChassisState::new(
            config.clone(),
            active_raw_toml,
            active_config_path.clone(),
            1,
        )
        .with_config_stores(
            resolved_seed_path.clone(),
            Arc::new(tier3_raw),
            using_override,
            stores.local_store,
            stores.shared_store,
        ),
    )));

    let worker_id = format!("spectra-flux-{}", uuid::Uuid::now_v7());
    log::info!("Instance Worker ID: {}", worker_id);

    // Emit proactive mailer/config diagnostics on startup
    {
        let state = dynamic_state.load();
        let mailer_warnings = state.mailer_registry.diagnose_all();
        for w in &mailer_warnings {
            log::warn!("⚠️  Config warning: {}", w);
        }
        if config.debug.any_enabled() {
            log::info!(
                "[DEBUG] Configurable debugging ACTIVE: enabled={} startup_config={} http={} broker={} auth={} mailer={}",
                config.debug.enabled,
                config.debug.startup_config_enabled(),
                config.debug.http_enabled(),
                config.debug.broker_enabled(),
                config.debug.auth_enabled(),
                config.debug.mailer_enabled(),
            );
        }
        if config.debug.startup_config_enabled() {
            let mut app_mailer_names: Vec<&String> = state.mailer_registry.apps.keys().collect();
            app_mailer_names.sort();
            let mut app_auth_names: Vec<&String> = config.auth.apps.keys().collect();
            app_auth_names.sort();
            let def_m = &state.mailer_registry.default_config;
            let key_desc = def_m
                .api_key
                .as_deref()
                .map(crate::mailer::mask_secret)
                .unwrap_or_else(|| "<unset>".to_string());
            log::info!(
                "[DEBUG:startup] config_source='{}' listen='{}:{}' broker='{}:{}' stream='{}' consumer_group='{}'",
                active_config_path,
                config.host,
                config.port,
                config.broker.method,
                config.broker.addr,
                config.broker.stream.as_deref().unwrap_or("<default>"),
                config.broker.consumer_group,
            );
            log::info!(
                "[DEBUG:startup] mailer.default: provider={:?} from='{} <{}>' base_url='{}' api_key={} apps={:?}",
                def_m.provider,
                def_m.from_name,
                def_m.from_email,
                def_m.base_url,
                key_desc,
                app_mailer_names,
            );
            for app_name in &app_mailer_names {
                if let Some(am) = state.mailer_registry.apps.get(*app_name) {
                    let ak = am
                        .api_key
                        .as_deref()
                        .map(crate::mailer::mask_secret)
                        .unwrap_or_else(|| "<unset>".to_string());
                    log::info!(
                        "[DEBUG:startup] mailer.apps.{}: provider={:?} from='{} <{}>' base_url='{}' api_key={}",
                        app_name,
                        am.provider,
                        am.from_name,
                        am.from_email,
                        am.base_url,
                        ak,
                    );
                }
            }
            log::info!(
                "[DEBUG:startup] auth.default: signup_mode={:?} allow_magic_link={} allow_password={} magic_link_ttl={}s apps={:?}",
                config.auth.signup_mode,
                config.auth.allow_magic_link_login,
                config.auth.allow_password_login,
                config.auth.magic_link_ttl_secs,
                app_auth_names,
            );
            log::info!(
                "[DEBUG:startup] database.default_configured={} named_databases={} gateway_admin_url={:?} gateway_admin_token_configured={}",
                config.database.url.is_some(),
                config.databases.len(),
                config.gateway_admin_url,
                config.gateway_admin_token.is_some(),
            );
        }
    }

    // 2. Initialize Telemetry Client
    let telemetry = Arc::new(TelemetryClient::new(
        worker_id.clone(),
        config.broker.method.clone(),
        config.broker.stream.clone(),
        200,
    ));

    telemetry.record_log("INFO", "SpectraFlux engine initializing", None);

    // Start heartbeat reporter if gateway admin URL configured
    let stop_signal = Arc::new(AtomicBool::new(false));
    if let Some(admin_url) = &config.gateway_admin_url {
        log::info!("Configuring telemetry heartbeat to Gateway at '{}'...", admin_url);
        telemetry.clone().start_heartbeat_task(
            admin_url.clone(),
            config.gateway_admin_token.clone(),
            Duration::from_secs(3),
            stop_signal.clone(),
        );
    }

    // 3. Initialize Decoupled Storage Tiers
    log::info!("Initializing internal storage from '{}'...", config.internal_storage.url);
    let internal_storage = create_storage_from_url(&config.internal_storage.url)
        .await
        .with_context(|| {
            crate::error_codes::FLUX_CFG_0007.format_log(format!(
                "Failed to initialize internal storage '{}'",
                config.internal_storage.url
            ))
        })?;
    telemetry.record_log("INFO", &format!("Internal storage '{}' ready", config.internal_storage.url), None);

    log::info!("Initializing fluxcell storage from '{}'...", config.fluxcell_storage.url);
    let fluxcell_storage = create_storage_from_url(&config.fluxcell_storage.url)
        .await
        .with_context(|| {
            crate::error_codes::FLUX_CFG_0007.format_log(format!(
                "Failed to initialize fluxcell storage '{}'",
                config.fluxcell_storage.url
            ))
        })?;
    telemetry.record_log("INFO", &format!("Fluxcell storage '{}' ready", config.fluxcell_storage.url), None);

    let trace_storage = Arc::new(crate::telemetry::DomainTraceStorage::new_with_modes(
        internal_storage.clone(),
        config.telemetry.trace_payload_mode,
        config.telemetry.max_trace_payload_mode,
    ));

    // 3.5. Initialize Database Registry
    let mut db_registry = DatabaseRegistry::new();
    for (name, db_cfg) in &config.databases {
        log::info!("Connecting to database '{}'...", name);
        match PostgresDb::new(&db_cfg.url, db_cfg.max_connections) {
            Ok(db) => {
                if db_cfg.auto_migrate {
                    if let Err(e) = db.run_migrations().await {
                        log::warn!(
                            "{}",
                            crate::error_codes::FLUX_CFG_0006.format_log(format!(
                                "Failed to auto-run dbmate migrations for database '{}': {:#}",
                                name, e
                            ))
                        );
                    }
                }
                let is_default = name == "default";
                db_registry.register_pg_pool(db.pool(), is_default);
                db_registry.register(name, Arc::new(db), is_default);
                log::info!("Database '{}' registered", name);
            }
            Err(e) => {
                log::warn!(
                    "{}",
                    crate::error_codes::FLUX_CFG_0006.format_log(format!(
                        "Failed to initialize database '{}': {:#}",
                        name, e
                    ))
                );
            }
        }
    }
    if db_registry.is_empty() {
        if let Some(db_url) = &config.database.url {
            match PostgresDb::new(db_url, config.database.max_connections) {
                Ok(db) => {
                    if config.database.auto_migrate {
                        if let Err(e) = db.run_migrations().await {
                            log::warn!("Failed to auto-run dbmate migrations for default database: {:#}", e);
                        }
                    }
                    db_registry.register_pg_pool(db.pool(), true);
                    db_registry.register("default", Arc::new(db), true);
                    log::info!("Registered default database from config.database");
                }
                Err(e) => {
                    log::warn!("Failed to initialize default database: {:#}", e);
                }
            }
        }
    }

    let db_registry = Arc::new(db_registry);

    // 4. Initialize WASM Host
    log::info!("Initializing Wasmtime Host Engine with epoch interruption...");
    let wasm_host = Arc::new(
        WasmHost::with_dual_storage(
            5,
            Some(internal_storage.clone()),
            Some(fluxcell_storage.clone()),
            Some(db_registry.clone()),
        )
        .context("Failed to initialize WASM host engine")?
        .with_dynamic_state(Some(dynamic_state.clone())),
    );

    // 5. Build Router & Load Configured Fluxcells
    let mut router = FluxRouter::new();

    for (name, cell_cfg) in &config.fluxcells {
        if !cell_cfg.enabled {
            log::info!("Fluxcell '{}' is disabled, skipping.", name);
            continue;
        }

        log::info!("Loading fluxcell '{}' mounted at '{}'...", name, cell_cfg.mount_path);

        // Check if wasm module file exists
        if std::path::Path::new(&cell_cfg.wasm_module).exists() {
            let bytes = std::fs::read(&cell_cfg.wasm_module)
                .with_context(|| format!("Failed to read WASM module '{}'", cell_cfg.wasm_module))?;

            let resolved = config.resolve_cell_execution(name, cell_cfg, None, None, None)?;
            let wasm_cfg = FluxcellWasmConfig {
                profile: resolved.profile,
                timeout_ms: resolved.timeout_ms,
                max_memory_bytes: resolved.max_memory_bytes,
                max_instances: resolved.max_instances,
                offload: resolved.offload,
                circuit_breaker: CircuitBreakerConfig::default(),
            };

            wasm_host
                .register_wasm_bytes_with_subs(
                    name,
                    &bytes,
                    wasm_cfg,
                    cell_cfg.subscriptions.clone(),
                )
                .with_context(|| format!("Failed to register WASM module '{}'", cell_cfg.wasm_module))?;

            let mut routes = wasm_host.get_fluxcell_routes(name).unwrap_or_default();
            if routes.is_empty() {
                routes = match name.as_str() {
                    "authn" => crate::http::handlers::authn::authn_routes(),
                    "webhook" => vec![
                        RouteDefinition::new("POST", "/dispatch", "Dispatch outbound webhook"),
                        RouteDefinition::new("GET", "/health", "Webhook health check"),
                    ],
                    _ => vec![],
                };
            }

            if !routes.is_empty() {
                router.register_fluxcell_routes(name, &cell_cfg.mount_path, &routes)?;
                telemetry.record_log(
                    "INFO",
                    &format!("✨ Fluxcell '{}' is ALIVE: mounted at '{}' with {} route(s)", name, cell_cfg.mount_path, routes.len()),
                    None,
                );
            }
        } else {
            // Built-in fallback routes if wasm module file doesn't exist yet
            let builtin_routes = match name.as_str() {
                "authn" => crate::http::handlers::authn::authn_routes(),
                "webhook" => vec![
                    RouteDefinition::new("POST", "/dispatch", "Dispatch outbound webhook"),
                    RouteDefinition::new("GET", "/health", "Webhook health check"),
                ],
                _ => vec![],
            };

            if !builtin_routes.is_empty() {
                log::info!("WASM module '{}' not found, registering built-in routes for '{}'", cell_cfg.wasm_module, name);
                router.register_fluxcell_routes(name, &cell_cfg.mount_path, &builtin_routes)?;
                telemetry.record_log(
                    "INFO",
                    &format!("✨ Fluxcell '{}' is ALIVE: mounted at '{}' with {} built-in route(s)", name, cell_cfg.mount_path, builtin_routes.len()),
                    None,
                );
            }
        }

        // Apply fluxcell-owned migrations ONLY when this fluxcell is enabled & granted `migrations` capability
        #[cfg(feature = "postgres")]
        if config.database.auto_migrate && cell_cfg.effective_capabilities().contains("migrations") {
            if let Some(pool) = db_registry.default_pg_pool() {
                let guest_migs = wasm_host.get_fluxcell_migrations(name).unwrap_or_default();
                let migs = if !guest_migs.is_empty() && config.deployer.allow_guest_migrations {
                    guest_migs
                } else if name == "authn" {
                    fluxcell_authn::authn_migrations()
                        .into_iter()
                        .map(|m| crate::db::migrations::MigrationSpec::new(m.version, m.name, m.raw_sql))
                        .collect()
                } else {
                    Vec::new()
                };
                if !migs.is_empty() {
                    if let Err(e) = crate::db::migrations::apply_migrations(&pool, Some(name), &migs).await {
                        log::warn!("Failed to apply migrations for fluxcell '{}': {:#}", name, e);
                    }
                }
            }
        }
    }

    let shared_router = Arc::new(arc_swap::ArcSwap::from_pointee(router));

    // 6. Initialize Deployer Subsystem (if enabled)
    let deployer: Option<Arc<FluxcellDeployer>> = if config.deployer.enabled {
        log::info!("Initializing Fluxcell Deployer subsystem (storage: {:?})...", config.deployer.storage_dir);
        let guard = Arc::new(DeployerGuard::new(
            config.deployer.external_deploy_enabled,
            config.deployer.dev_upload_enabled,
        ));
        let registry = Arc::new(DeployerRegistry::new(&config.deployer.storage_dir)?);
        let dep = Arc::new(FluxcellDeployer::new(
            config.deployer.clone(),
            guard,
            registry.clone(),
            wasm_host.clone(),
            shared_router.clone(),
        ));

        // Boot-load persisted active cells from fluxcells.json
        let persisted = registry.list_records();
        for record in persisted {
            if record.status == FluxcellStatus::Active {
                let wasm_file = registry.storage_dir().join(&record.wasm_file);
                if wasm_file.exists() {
                    match std::fs::read(&wasm_file) {
                        Ok(bytes) => {
                            let wasm_cfg = FluxcellWasmConfig {
                                profile: record.profile.clone(),
                                timeout_ms: record.timeout_ms,
                                max_memory_bytes: record.max_memory_bytes,
                                max_instances: record.max_instances,
                                offload: record.offload,
                                circuit_breaker: CircuitBreakerConfig::default(),
                            };
                            if let Err(e) = wasm_host.register_wasm_bytes(&record.name, &bytes, wasm_cfg) {
                                log::error!("Failed to register persisted fluxcell '{}': {}", record.name, e);
                            } else {
                                let mut next_router = (**shared_router.load()).clone();
                                if let Err(e) = next_router.register_fluxcell_routes(&record.name, &record.mount_path, &record.routes) {
                                    log::error!("Failed to mount routes for persisted fluxcell '{}': {}", record.name, e);
                                } else {
                                    shared_router.store(Arc::new(next_router));
                                    log::info!("✨ Restored active fluxcell '{}' mounted at '{}'", record.name, record.mount_path);
                                }
                            }
                        }
                        Err(e) => {
                            log::error!("Failed to read persisted wasm file {:?}: {}", wasm_file, e);
                        }
                    }
                }
            }
        }

        Some(dep)
    } else {
        None
    };

    // 7. Connect Broker Consumer Loop
    log::info!("Connecting to broker '{}' at '{}'...", config.broker.method, config.broker.addr);
    match create_broker(&config.broker).await {
        Ok(broker) => {
            let mut broker_reg = crate::broker::BrokerRegistry::new();
            broker_reg.register("default", broker.clone(), true);
            for (sec_name, sec_cfg) in &config.brokers {
                match create_broker(sec_cfg).await {
                    Ok(sec_b) => {
                        log::info!("Connected secondary broker '{}' at '{}'", sec_name, sec_cfg.addr);
                        broker_reg.register(sec_name, sec_b, false);
                    }
                    Err(e) => {
                        log::warn!("Failed to connect secondary broker '{}' at '{}': {}", sec_name, sec_cfg.addr, e);
                    }
                }
            }
            let cur = dynamic_state.load();
            let mut updated = (**cur).clone();
            updated.broker_registry = Arc::new(broker_reg);
            dynamic_state.store(Arc::new(updated));

            let subjects = vec![
                "mutation.>".to_string(),
                "webhook.>".to_string(),
                "auth.>".to_string(),
                "deployer.>".to_string(),
            ];
            let group = config.broker.consumer_group.clone();
            let processor = Arc::new(
                crate::broker::EventProcessor::new(
                    broker,
                    wasm_host.clone(),
                    telemetry.clone(),
                    internal_storage.clone(),
                    deployer.clone(),
                    Some(trace_storage.clone()),
                    config.resilience.clone(),
                    worker_id.clone(),
                )
                .with_dynamic_state(dynamic_state.clone()),
            );
            processor.spawn_consumer_loop(subjects, group);
        }
        Err(e) => {
            log::warn!(
                "{}. Continuing in standalone API mode.",
                crate::error_codes::FLUX_CFG_0005.format_log(format!("Broker connection failed: {}", e))
            );
        }
    }

    // 8. Validate Admin Bind Mode deterministically at config time (never via EADDRINUSE)
    let admin_bind_mode = config.admin.resolve_bind_mode(&config.host, config.port)?;
    log::info!("Control-plane bind mode: {:?}", admin_bind_mode);

    let addr = SocketAddr::new(config.host.parse()?, config.port);
    let listener = TcpListener::bind(addr).await?;
    log::info!("HTTP server listening on http://{}", addr);

    let admin_listener = match admin_bind_mode {
        crate::config::FluxAdminBindMode::Dedicated(admin_addr) => {
            let l = TcpListener::bind(admin_addr).await?;
            log::info!("Admin & Deployer control plane listening on dedicated http://{}", admin_addr);
            Some(l)
        }
        crate::config::FluxAdminBindMode::Shared(_) => {
            log::info!("Admin & Deployer control plane sharing primary listener on http://{}", addr);
            None
        }
        crate::config::FluxAdminBindMode::Disabled => {
            log::info!("Admin & Deployer control plane disabled");
            None
        }
    };

    let primary_allow_control_plane = matches!(
        admin_bind_mode,
        crate::config::FluxAdminBindMode::Shared(_)
    );

    let router_arc = shared_router.clone();
    let tele_arc = telemetry.clone();
    let wasm_dispatcher = wasm_host.clone();
    let deployer_arc = deployer.clone();
    let trace_storage_arc = trace_storage.clone();
    let config_summary_arc = config_summary.clone();
    let dynamic_state_arc = dynamic_state.clone();

    let conn_semaphore = Arc::new(tokio::sync::Semaphore::new(4096));
    let active_conns = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let drain_notify = Arc::new(tokio::sync::Notify::new());

    // Spawn dedicated admin listener loop if configured
    if let Some(admin_l) = admin_listener {
        let sem = conn_semaphore.clone();
        let active = active_conns.clone();
        let notify = drain_notify.clone();
        let r_arc = router_arc.clone();
        let t_arc = tele_arc.clone();
        let d_arc = wasm_dispatcher.clone();
        let dep_arc = deployer_arc.clone();
        let ts_arc = trace_storage_arc.clone();
        let cs_arc = config_summary_arc.clone();
        let ds_arc = dynamic_state_arc.clone();
        let stop_flag = stop_signal.clone();

        tokio::spawn(async move {
            loop {
                if stop_flag.load(std::sync::atomic::Ordering::Relaxed) {
                    break;
                }
                let (stream, peer_addr) = match admin_l.accept().await {
                    Ok(pair) => pair,
                    Err(e) => {
                        log::error!("Admin accept error: {:?}", e);
                        break;
                    }
                };
                let permit = match sem.clone().try_acquire_owned() {
                    Ok(p) => p,
                    Err(_) => {
                        drop(stream);
                        continue;
                    }
                };
                let peer_ip_header = peer_addr.ip().to_string();
                let io = TokioIo::new(stream);
                let r_c = r_arc.clone();
                let t_c = t_arc.clone();
                let d_c = d_arc.clone();
                let dep_c = dep_arc.clone();
                let ts_c = ts_arc.clone();
                let cs_c = cs_arc.clone();
                let ds_c = ds_arc.clone();
                let active_c = active.clone();
                let notify_c = notify.clone();

                active_c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                tokio::spawn(async move {
                    let _permit = permit;
                    let service = hyper::service::service_fn(move |mut req| {
                        if let Ok(val) = hyper::header::HeaderValue::from_str(&peer_ip_header) {
                            req.headers_mut().insert("x-spectra-peer-ip", val);
                        }
                        crate::http::handle_request_with_options(
                            req,
                            r_c.clone(),
                            t_c.clone(),
                            d_c.clone(),
                            dep_c.clone(),
                            Some(ts_c.clone()),
                            Some(cs_c.clone()),
                            Some(ds_c.clone()),
                            true,
                        )
                    });
                    let builder = build_http_server_builder();
                    if let Err(err) = builder.serve_connection(io, service).await {
                        log::debug!("Admin HTTP connection closed: {:?}", err);
                    }
                    if active_c.fetch_sub(1, std::sync::atomic::Ordering::SeqCst) == 1 {
                        notify_c.notify_waiters();
                    }
                });
            }
        });
    }

    tokio::select! {
        res = async {
            loop {
                let (stream, peer_addr) = listener.accept().await?;
                let permit = match conn_semaphore.clone().try_acquire_owned() {
                    Ok(p) => p,
                    Err(_) => {
                        log::warn!("Connection limit (4096) reached; dropping connection from {}", peer_addr);
                        drop(stream);
                        continue;
                    }
                };
                let peer_ip_header = peer_addr.ip().to_string();
                let io = TokioIo::new(stream);
                let router_clone = router_arc.clone();
                let tele_clone = tele_arc.clone();
                let dispatcher_clone = wasm_dispatcher.clone();
                let deployer_clone = deployer_arc.clone();
                let trace_storage_clone = trace_storage_arc.clone();
                let config_summary_clone = config_summary_arc.clone();
                let dynamic_state_clone = dynamic_state_arc.clone();
                let active_c = active_conns.clone();
                let notify_c = drain_notify.clone();

                active_c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                tokio::spawn(async move {
                    let _permit = permit;
                    let service = hyper::service::service_fn(move |mut req| {
                        // Overwrite x-spectra-peer-ip with verified TCP socket peer IP
                        if let Ok(val) = hyper::header::HeaderValue::from_str(&peer_ip_header) {
                            req.headers_mut().insert("x-spectra-peer-ip", val);
                        }
                        crate::http::handle_request_with_options(
                            req,
                            router_clone.clone(),
                            tele_clone.clone(),
                            dispatcher_clone.clone(),
                            deployer_clone.clone(),
                            Some(trace_storage_clone.clone()),
                            Some(config_summary_clone.clone()),
                            Some(dynamic_state_clone.clone()),
                            primary_allow_control_plane,
                        )
                    });

                    let builder = build_http_server_builder();

                    if let Err(err) = builder.serve_connection(io, service).await {
                        log::debug!("HTTP connection closed: {:?}", err);
                    }
                    if active_c.fetch_sub(1, std::sync::atomic::Ordering::SeqCst) == 1 {
                        notify_c.notify_waiters();
                    }
                });
            }
            #[allow(unreachable_code)]
            Ok::<(), anyhow::Error>(())
        } => {
            if let Err(e) = res {
                log::error!("Server accept loop error: {:?}", e);
            }
        }
        _ = tokio::signal::ctrl_c() => {
            log::info!("Shutting down SpectraFlux Engine gracefully (draining in-flight connections up to 10s)...");
            stop_signal.store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }

    // Graceful connection draining up to 10s
    let drain_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    while active_conns.load(std::sync::atomic::Ordering::SeqCst) > 0 {
        let remaining = drain_deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            log::warn!(
                "Graceful drain timeout reached with {} active connections remaining",
                active_conns.load(std::sync::atomic::Ordering::Relaxed)
            );
            break;
        }
        let _ = tokio::time::timeout(remaining, drain_notify.notified()).await;
    }

    log::info!("SpectraFlux Engine shutdown complete.");
    Ok(())
}

fn build_http_server_builder() -> ServerBuilder<hyper_util::rt::TokioExecutor> {
    let mut builder = ServerBuilder::new(hyper_util::rt::TokioExecutor::new());
    builder
        .http1()
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(Duration::from_secs(15));
    builder
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn test_http1_server_builder_with_header_timeout_serves_request() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let io = TokioIo::new(stream);
            let service = hyper::service::service_fn(|_req| async {
                Ok::<_, std::convert::Infallible>(hyper::Response::new(
                    http_body_util::Full::new(bytes::Bytes::from_static(b"ok")),
                ))
            });
            build_http_server_builder()
                .serve_connection(io, service)
                .await
                .unwrap();
        });

        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        client
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        let text = String::from_utf8_lossy(&resp);
        assert!(text.starts_with("HTTP/1.1 200 OK"), "unexpected response: {}", text);
        assert!(text.ends_with("ok"), "unexpected body: {}", text);
        server.await.unwrap();
    }
}
