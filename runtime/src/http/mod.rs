use http_body_util::Full;
use hyper::{Request, Response};
use matchit::Router;
use std::collections::HashMap;
use std::sync::Arc;

pub mod handlers;

pub use handlers::admin_ui::{ADMIN_HTML, FAVICON_SVG};

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RouteDefinition {
    pub method: String,
    #[serde(alias = "path")]
    pub relative_path: String,
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

impl RouteDefinition {
    pub fn new<S1: Into<String>, S2: Into<String>, S3: Into<String>>(
        method: S1,
        relative_path: S2,
        description: S3,
    ) -> Self {
        Self {
            method: method.into(),
            relative_path: relative_path.into(),
            description: description.into(),
            timeout_ms: None,
        }
    }

    pub fn with_timeout<S1: Into<String>, S2: Into<String>, S3: Into<String>>(
        method: S1,
        relative_path: S2,
        description: S3,
        timeout_ms: u64,
    ) -> Self {
        Self {
            method: method.into(),
            relative_path: relative_path.into(),
            description: description.into(),
            timeout_ms: Some(timeout_ms),
        }
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct RegisteredRoute {
    pub fluxcell_name: String,
    pub mount_path: String,
    pub method: String,
    pub relative_path: String,
    pub full_path: String,
}

#[derive(Debug, Clone)]
pub struct RouteMatch<'a> {
    pub fluxcell_name: &'a str,
    pub mount_path: &'a str,
    pub relative_path: &'a str,
    pub matched_relative_path: String,
    pub full_path: &'a str,
    pub params: HashMap<String, String>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RouterError {
    #[error("Route collision: path '{path}' already registered by fluxcell '{existing_fluxcell}' (attempted by '{new_fluxcell}')")]
    Collision {
        path: String,
        existing_fluxcell: String,
        new_fluxcell: String,
    },
    #[error("Route not found: {method} {path}")]
    NotFound {
        method: String,
        path: String,
    },
    #[error("Method not allowed: {method} for {path} (Allowed: {})", allowed.join(", "))]
    MethodNotAllowed {
        method: String,
        path: String,
        allowed: Vec<String>,
    },
    #[error("Invalid route pattern: {0}")]
    InvalidPattern(String),
}

#[derive(Clone)]
pub struct FluxRouter {
    // Map of METHOD -> matchit::Router<RegisteredRoute>
    routers: HashMap<String, Router<RegisteredRoute>>,
    // Set of all full paths mapped to the registering fluxcell for quick collision reporting
    registered_paths: HashMap<String, String>,
    // Map of fluxcell_name -> (mount_path, Vec<RouteDefinition>) for rebuild on unregister
    fluxcell_routes: HashMap<String, (String, Vec<RouteDefinition>)>,
}

impl FluxRouter {
    pub fn new() -> Self {
        Self {
            routers: HashMap::new(),
            registered_paths: HashMap::new(),
            fluxcell_routes: HashMap::new(),
        }
    }

    pub fn is_reserved_mount_path(mount_path: &str) -> bool {
        let clean = clean_path_prefix(mount_path);
        clean == "/admin"
            || clean.starts_with("/admin/")
            || clean == "/dashboard"
            || clean.starts_with("/dashboard/")
            || clean == "/favicon.ico"
            || clean == "/favicon.svg"
            || clean == "/graphql"
            || clean == "/gql"
            || clean == "/_flux"
            || clean.starts_with("/_flux/")
            || clean == "/healthz"
            || clean == "/readyz"
            || clean == "/metrics"
    }

    pub fn register_fluxcell_routes(
        &mut self,
        fluxcell_name: &str,
        mount_path: &str,
        routes: &[RouteDefinition],
    ) -> Result<(), RouterError> {
        let clean_mount = clean_path_prefix(mount_path);

        if Self::is_reserved_mount_path(&clean_mount) {
            return Err(RouterError::InvalidPattern(format!(
                "Mount path '{}' is reserved for system infrastructure",
                clean_mount
            )));
        }

        for route in routes {
            let clean_rel = normalize_matchit_pattern(&clean_path_suffix(&route.relative_path));
            let full_path = if clean_mount.is_empty() && clean_rel.is_empty() {
                "/".to_string()
            } else {
                format!("{}{}", clean_mount, clean_rel)
            };
            let method = route.method.to_uppercase();

            let route_key = format!("{} {}", method, full_path);

            if let Some(existing_fluxcell) = self.registered_paths.get(&route_key) {
                return Err(RouterError::Collision {
                    path: full_path,
                    existing_fluxcell: existing_fluxcell.clone(),
                    new_fluxcell: fluxcell_name.to_string(),
                });
            }

            let reg = RegisteredRoute {
                fluxcell_name: fluxcell_name.to_string(),
                mount_path: if clean_mount.is_empty() { "/".to_string() } else { clean_mount.clone() },
                method: method.clone(),
                relative_path: if clean_rel.is_empty() { "/".to_string() } else { clean_rel },
                full_path: full_path.clone(),
            };

            let router = self.routers.entry(method).or_default();
            router
                .insert(&full_path, reg)
                .map_err(|e| RouterError::InvalidPattern(e.to_string()))?;

            self.registered_paths
                .insert(route_key, fluxcell_name.to_string());
        }

        self.fluxcell_routes
            .insert(fluxcell_name.to_string(), (mount_path.to_string(), routes.to_vec()));

        Ok(())
    }

    pub fn unregister_fluxcell_routes(&mut self, fluxcell_name: &str) -> bool {
        if self.fluxcell_routes.remove(fluxcell_name).is_some() {
            self.rebuild_routers();
            true
        } else {
            false
        }
    }

    fn rebuild_routers(&mut self) {
        self.routers.clear();
        self.registered_paths.clear();
        let old_routes = std::mem::take(&mut self.fluxcell_routes);
        for (name, (mount, routes)) in old_routes {
            let _ = self.register_fluxcell_routes(&name, &mount, &routes);
        }
    }

    pub fn list_registered_routes(&self) -> Vec<RegisteredRoute> {
        let mut list = Vec::new();
        for (name, (mount, routes)) in &self.fluxcell_routes {
            let clean_mount = clean_path_prefix(mount);
            for r in routes {
                let clean_rel = clean_path_suffix(&r.relative_path);
                let full_path = if clean_mount.is_empty() && clean_rel.is_empty() {
                    "/".to_string()
                } else {
                    format!("{}{}", clean_mount, clean_rel)
                };
                list.push(RegisteredRoute {
                    fluxcell_name: name.clone(),
                    mount_path: mount.clone(),
                    method: r.method.to_uppercase(),
                    relative_path: r.relative_path.clone(),
                    full_path,
                });
            }
        }
        list.sort_by(|a, b| a.full_path.cmp(&b.full_path));
        list
    }

    pub fn lookup<'a>(&'a self, method: &str, path: &str) -> Result<RouteMatch<'a>, RouterError> {
        let method_upper = method.to_uppercase();
        let normalized_path = if path.len() > 1 && path.ends_with('/') {
            path.trim_end_matches('/')
        } else {
            path
        };

        if let Some(router) = self.routers.get(&method_upper) {
            if let Ok(matched) = router.at(normalized_path) {
                let mut params = HashMap::new();
                for (k, v) in matched.params.iter() {
                    params.insert(k.to_string(), v.to_string());
                }
                let mount = matched.value.mount_path.as_str();
                let concrete_rel = if mount == "/" || mount.is_empty() {
                    normalized_path
                } else {
                    normalized_path.strip_prefix(mount).unwrap_or(normalized_path)
                };
                let matched_relative_path = if concrete_rel.is_empty() {
                    "/".to_string()
                } else if concrete_rel.starts_with('/') {
                    concrete_rel.to_string()
                } else {
                    format!("/{}", concrete_rel)
                };
                return Ok(RouteMatch {
                    fluxcell_name: &matched.value.fluxcell_name,
                    mount_path: &matched.value.mount_path,
                    relative_path: &matched.value.relative_path,
                    matched_relative_path,
                    full_path: &matched.value.full_path,
                    params,
                });
            }
        }

        // Check if any other registered method supports this route for RFC 9110 MethodNotAllowed
        let mut allowed = Vec::new();
        for (m, router) in &self.routers {
            if m != &method_upper && router.at(normalized_path).is_ok() {
                allowed.push(m.clone());
            }
        }

        if !allowed.is_empty() {
            allowed.sort();
            return Err(RouterError::MethodNotAllowed {
                method: method_upper,
                path: path.to_string(),
                allowed,
            });
        }

        Err(RouterError::NotFound {
            method: method_upper,
            path: path.to_string(),
        })
    }

    pub fn get_fluxcells_summary(&self) -> serde_json::Value {
        let mut cells = serde_json::Map::new();
        for (name, (mount, routes)) in &self.fluxcell_routes {
            let routes_json: Vec<serde_json::Value> = routes
                .iter()
                .map(|r| {
                    serde_json::json!({
                        "method": r.method,
                        "path": r.relative_path,
                        "relative_path": r.relative_path,
                        "description": r.description,
                        "timeoutMs": r.timeout_ms,
                    })
                })
                .collect();
            cells.insert(
                name.clone(),
                serde_json::json!({
                    "mountPath": mount,
                    "routesCount": routes.len(),
                    "routes": routes_json,
                }),
            );
        }
        serde_json::Value::Object(cells)
    }
}

impl Default for FluxRouter {
    fn default() -> Self {
        Self::new()
    }
}

pub fn clean_path_prefix(prefix: &str) -> String {
    let p = prefix.trim().trim_matches('/');
    if p.is_empty() {
        "".to_string()
    } else {
        format!("/{}", p)
    }
}

pub fn clean_path_suffix(suffix: &str) -> String {
    let s = suffix.trim().trim_matches('/');
    if s.is_empty() {
        "".to_string()
    } else {
        format!("/{}", s)
    }
}

/// Normalizes Express/matchit-0.7 `:param` route segments into `matchit` 0.8 `{param}` syntax.
pub fn normalize_matchit_pattern(path: &str) -> String {
    if !path.contains(':') {
        return path.to_string();
    }
    path.split('/')
        .map(|seg| {
            if let Some(name) = seg.strip_prefix(':') {
                let mut chars = name.chars();
                let valid = chars
                    .next()
                    .map(|c| c.is_ascii_alphabetic() || c == '_')
                    .unwrap_or(false)
                    && chars.all(|c| c.is_ascii_alphanumeric() || c == '_');
                if valid {
                    return format!("{{{}}}", name);
                }
            }
            seg.to_string()
        })
        .collect::<Vec<_>>()
        .join("/")
}

pub fn simple_url_decode(input: &str) -> String {
    let mut result = String::new();
    let mut chars = input.chars();
    while let Some(c) = chars.next() {
        if c == '%' {
            let h1 = chars.next();
            let h2 = chars.next();
            if let (Some(h1), Some(h2)) = (h1, h2) {
                if let Ok(byte) = u8::from_str_radix(&format!("{}{}", h1, h2), 16) {
                    result.push(byte as char);
                    continue;
                }
            }
        } else if c == '+' {
            result.push(' ');
        } else {
            result.push(c);
        }
    }
    result
}

#[async_trait::async_trait]
pub trait FluxcellHttpDispatcher: Send + Sync {
    async fn dispatch(
        &self,
        fluxcell_name: &str,
        relative_path: &str,
        method: &str,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    ) -> Result<(u16, Vec<(String, String)>, Vec<u8>), anyhow::Error>;

    async fn dispatch_with_spans(
        &self,
        fluxcell_name: &str,
        relative_path: &str,
        method: &str,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    ) -> Result<(u16, Vec<(String, String)>, Vec<u8>, Vec<crate::telemetry::HostCallSpan>), anyhow::Error> {
        let (status, resp_headers, resp_body) = self
            .dispatch(fluxcell_name, relative_path, method, headers, body)
            .await?;
        Ok((status, resp_headers, resp_body, Vec::new()))
    }
}

pub async fn handle_request<B>(
    req: Request<B>,
    router: Arc<arc_swap::ArcSwap<FluxRouter>>,
    telemetry: Arc<crate::telemetry::TelemetryClient>,
    dispatcher: Arc<dyn FluxcellHttpDispatcher>,
    deployer: Option<Arc<crate::deployer::FluxcellDeployer>>,
    trace_storage: Option<Arc<crate::telemetry::DomainTraceStorage>>,
) -> Result<Response<Full<bytes::Bytes>>, std::convert::Infallible>
where
    B: hyper::body::Body + Send + 'static,
    B::Data: Send,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    handle_request_with_config(req, router, telemetry, dispatcher, deployer, trace_storage, None).await
}

pub async fn handle_request_with_config<B>(
    req: Request<B>,
    router: Arc<arc_swap::ArcSwap<FluxRouter>>,
    telemetry: Arc<crate::telemetry::TelemetryClient>,
    dispatcher: Arc<dyn FluxcellHttpDispatcher>,
    deployer: Option<Arc<crate::deployer::FluxcellDeployer>>,
    trace_storage: Option<Arc<crate::telemetry::DomainTraceStorage>>,
    config_summary: Option<Arc<serde_json::Value>>,
) -> Result<Response<Full<bytes::Bytes>>, std::convert::Infallible>
where
    B: hyper::body::Body + Send + 'static,
    B::Data: Send,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    handle_request_with_dynamic_state(
        req,
        router,
        telemetry,
        dispatcher,
        deployer,
        trace_storage,
        config_summary,
        None,
    )
    .await
}

pub async fn handle_request_with_dynamic_state<B>(
    req: Request<B>,
    router: Arc<arc_swap::ArcSwap<FluxRouter>>,
    telemetry: Arc<crate::telemetry::TelemetryClient>,
    dispatcher: Arc<dyn FluxcellHttpDispatcher>,
    deployer: Option<Arc<crate::deployer::FluxcellDeployer>>,
    trace_storage: Option<Arc<crate::telemetry::DomainTraceStorage>>,
    config_summary: Option<Arc<serde_json::Value>>,
    dynamic_state: Option<Arc<arc_swap::ArcSwap<crate::dynamic_state::DynamicChassisState>>>,
) -> Result<Response<Full<bytes::Bytes>>, std::convert::Infallible>
where
    B: hyper::body::Body + Send + 'static,
    B::Data: Send,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    handle_request_with_options(
        req,
        router,
        telemetry,
        dispatcher,
        deployer,
        trace_storage,
        config_summary,
        dynamic_state,
        true,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn handle_request_with_options<B>(
    req: Request<B>,
    router: Arc<arc_swap::ArcSwap<FluxRouter>>,
    telemetry: Arc<crate::telemetry::TelemetryClient>,
    dispatcher: Arc<dyn FluxcellHttpDispatcher>,
    deployer: Option<Arc<crate::deployer::FluxcellDeployer>>,
    trace_storage: Option<Arc<crate::telemetry::DomainTraceStorage>>,
    config_summary: Option<Arc<serde_json::Value>>,
    dynamic_state: Option<Arc<arc_swap::ArcSwap<crate::dynamic_state::DynamicChassisState>>>,
    allow_control_plane: bool,
) -> Result<Response<Full<bytes::Bytes>>, std::convert::Infallible>
where
    B: hyper::body::Body + Send + 'static,
    B::Data: Send,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    let method = req.method().to_string();
    let raw_path = req.uri().path().to_string();
    let query_string = req.uri().query().map(|q| q.to_string());
    let path = if raw_path.len() > 1 && raw_path.ends_with('/') {
        raw_path.trim_end_matches('/').to_string()
    } else {
        raw_path
    };

    // 1. Probes
    if path == "/healthz" {
        return Ok(handlers::probes::handle_healthz(&telemetry));
    }
    if path == "/readyz" {
        return Ok(handlers::probes::handle_readyz());
    }
    if path == "/metrics" || path == "/admin/api/v1/metrics" {
        return Ok(handlers::probes::handle_metrics(&telemetry));
    }

    // Favicon & Admin Assets
    if path == "/favicon.ico"
        || path == "/favicon.svg"
        || path == "/admin/favicon.ico"
        || path == "/admin/favicon.svg"
    {
        return Ok(handlers::admin::handle_favicon());
    }

    // 2. Centralized Control-Plane Isolation & Fail-Closed Auth Gate
    let is_deployer_route = path.starts_with("/_flux/deployer/");
    let is_admin_ui_route = path == "/admin" || path == "/admin/" || path == "/dashboard";
    let is_admin_api_route = path.starts_with("/admin/api/")
        || path == "/admin/logs"
        || path.starts_with("/_flux/");

    if !allow_control_plane && (is_deployer_route || is_admin_ui_route || is_admin_api_route) {
        return Ok(handlers::error_response(
            hyper::StatusCode::NOT_FOUND,
            "NOT_FOUND",
            "Control-plane endpoints are served on the dedicated admin listener",
        ));
    }

    // Unified-UI-ready discovery endpoint (`/admin/api/v1/status`)
    if path == "/admin/api/v1/status" && method == "GET" {
        let auth_required = std::env::var("FLUX_ADMIN_TOKEN")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .is_some();

        let broker_method = std::env::var("FLUX__BROKER__METHOD")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                config_summary
                    .as_ref()
                    .and_then(|v| v.get("broker"))
                    .and_then(|b| b.get("method"))
                    .and_then(|m| m.as_str())
                    .map(|s| s.to_string())
            })
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();

        let mut protocols = vec!["wasm-fluxcell".to_string(), "http-admin".to_string()];
        let mut upstream_sources = Vec::new();
        match broker_method.as_str() {
            "" | "none" | "memory" | "in-memory" | "in_memory" => {}
            "nats" | "nats-jetstream" | "nats_jetstream" => {
                protocols.push("nats-jetstream".to_string());
                upstream_sources.push("nats://default".to_string());
            }
            "kafka" | "redpanda" => {
                protocols.push("kafka".to_string());
                upstream_sources.push("kafka://default".to_string());
            }
            "redis" | "valkey" | "redis-streams" => {
                protocols.push("redis-streams".to_string());
                upstream_sources.push("redis://default".to_string());
            }
            "iggy" => {
                protocols.push("iggy".to_string());
                upstream_sources.push("iggy://default".to_string());
            }
            "sierradb" => {
                protocols.push("sierradb".to_string());
                upstream_sources.push("sierradb://default".to_string());
            }
            other => {
                protocols.push(other.to_string());
                upstream_sources.push(format!("{other}://default"));
            }
        }

        let has_database = std::env::var("FLUX__DATABASE__URL")
            .or_else(|_| std::env::var("DATABASE_URL"))
            .ok()
            .filter(|s| !s.trim().is_empty())
            .is_some()
            || config_summary
                .as_ref()
                .and_then(|v| v.get("database"))
                .and_then(|d| d.get("configured"))
                .and_then(|c| c.as_bool())
                .unwrap_or(false);

        let mut downstream_targets = Vec::new();
        if has_database {
            protocols.push("postgres-wire".to_string());
            downstream_targets.push("spectrapg://default".to_string());
        }

        let payload = serde_json::json!({
            "schema": "spectra.service-status/v1",
            "service": "spectraflux",
            "display_name": "SpectraFlux Chassis",
            "version": env!("CARGO_PKG_VERSION"),
            "node_kind": "stream_worker",
            "observability_role": "trace_propagator",
            "protocols": protocols,
            "upstream_sources": upstream_sources,
            "downstream_targets": downstream_targets,
            "api_prefix": "/admin/api/v1",
            "auth_required": auth_required,
            "capabilities": [
                "overview",
                "logs",
                "config",
                "traces",
                "checkpoints",
                "services",
                "deployer",
                "authn_roles",
                "diagnostics",
                "lockdown",
                "detections"
            ]
        });
        return Ok(handlers::json_response(hyper::StatusCode::OK, payload.to_string()));
    }

    if is_deployer_route {
        if !handlers::admin::is_deployer_authorized(req.headers(), query_string.as_deref()) {
            crate::auth_core::detections::FluxSecurityDetections::global()
                .record_admin_auth_failure(&path);
            let env = crate::error_codes::FLUX_CFG_0002
                .envelope("Deployer endpoint requires valid FLUX_ADMIN_TOKEN")
                .with_context(serde_json::json!({ "path": path }));
            return Ok(handlers::diagnostic_response(env));
        }
    } else if is_admin_api_route {
        if !handlers::admin::is_admin_authorized(req.headers(), query_string.as_deref()) {
            crate::auth_core::detections::FluxSecurityDetections::global()
                .record_admin_auth_failure(&path);
            let env = crate::error_codes::FLUX_CFG_0001
                .envelope("Admin endpoint requires valid FLUX_ADMIN_TOKEN")
                .with_context(serde_json::json!({ "path": path }));
            return Ok(handlers::diagnostic_response(env));
        }
    }

    // 2.1 Admin & Observability
    if (path == "/admin/api/v1/diagnostics/catalog" || path == "/admin/api/diagnostics/catalog")
        && method == "GET"
    {
        return Ok(handlers::json_response(
            hyper::StatusCode::OK,
            crate::error_codes::CATALOG_JSON.to_string(),
        ));
    }
    if path == "/admin/logs" || path == "/admin/api/v1/logs" {
        return Ok(handlers::admin::handle_logs(&telemetry));
    }
    if path == "/admin" || path == "/admin/" || path == "/dashboard" {
        let ui_enabled = dynamic_state
            .as_ref()
            .map(|ds| ds.load().config.admin.enable_ui)
            .unwrap_or(true);
        if !ui_enabled {
            crate::auth_core::detections::FluxSecurityDetections::global()
                .record_admin_quarantine_hit(&path);
            return Ok(handlers::error_response(
                hyper::StatusCode::NOT_FOUND,
                "UI_DISABLED",
                "Embedded admin UI is disabled (admin.enable_ui = false); use /admin/api/v1/*",
            ));
        }
        return Ok(handlers::admin_ui::handle_dashboard());
    }
    if path == "/admin/api/v1/overview" || path == "/admin/api/overview" {
        let current_cfg_summary = if let Some(ds) = &dynamic_state {
            let s = ds.load();
            Some(s.config.to_sanitized_json(&s.config_path))
        } else {
            config_summary.as_deref().cloned()
        };
        return Ok(handlers::admin::handle_overview(&telemetry, &router, current_cfg_summary.as_ref()));
    }
    if (path == "/admin/api/v1/config" || path == "/admin/api/config") && method == "GET" {
        return Ok(handlers::admin::handle_config_get(
            Some(req.headers()),
            query_string.as_deref(),
            dynamic_state.as_ref(),
            config_summary.as_deref(),
        ));
    }
    if (path == "/admin/api/v1/config/validate" || path == "/admin/api/config/validate") && method == "POST" {
        return Ok(handlers::admin::handle_config_validate(req).await);
    }
    if (path == "/admin/api/v1/config" || path == "/admin/api/config") && (method == "POST" || method == "PUT") {
        return Ok(handlers::admin::handle_config_update(
            req,
            query_string.as_deref(),
            dynamic_state.as_ref(),
            &telemetry,
        ).await);
    }
    if (path == "/admin/api/v1/config/reload" || path == "/admin/api/config/reload") && method == "POST" {
        return Ok(handlers::admin::handle_config_reload(
            req,
            query_string.as_deref(),
            dynamic_state.as_ref(),
            &telemetry,
        ).await);
    }
    if (path == "/admin/api/v1/config/reset" || path == "/admin/api/config/reset") && method == "POST" {
        return Ok(handlers::admin::handle_config_reset(
            req,
            query_string.as_deref(),
            dynamic_state.as_ref(),
            &telemetry,
        ).await);
    }
    if path == "/admin/api/v1/traces" && method == "GET" {
        return Ok(handlers::admin::handle_traces(trace_storage.as_ref(), query_string.as_deref()).await);
    }
    if path.starts_with("/admin/api/v1/traces/") && method == "GET" {
        let cmd_id = path.strip_prefix("/admin/api/v1/traces/").unwrap_or("").trim_matches('/');
        return Ok(handlers::admin::handle_trace_by_id(trace_storage.as_ref(), cmd_id).await);
    }
    if path == "/admin/api/v1/observability/trace-payload-mode" && method == "GET" {
        return Ok(handlers::admin::handle_trace_payload_mode_get(trace_storage.as_ref()));
    }
    if path == "/admin/api/v1/observability/trace-payload-mode" && method == "POST" {
        return Ok(handlers::admin::handle_trace_payload_mode_post(
            req,
            query_string.as_deref(),
            trace_storage.as_ref(),
        )
        .await);
    }
    if path.starts_with("/admin/api/v1/checkpoints") {
        let cmd_id = path.strip_prefix("/admin/api/v1/checkpoints/").unwrap_or("");
        return Ok(handlers::admin::handle_checkpoints(cmd_id));
    }
    if path == "/admin/api/v1/security/lockdown" && method == "POST" {
        return Ok(handlers::admin::handle_lockdown(
            req.headers(),
            query_string.as_deref(),
            deployer.as_ref(),
        ));
    }
    if path == "/admin/api/v1/security/detections" && method == "GET" {
        use crate::auth_core::detections::{FluxSecurityDetections, PostureCheck};
        let auth_token_set = std::env::var("FLUX_ADMIN_TOKEN")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .is_some();
        let trust_proxy = std::env::var("FLUX_TRUST_PROXY_HEADERS")
            .ok()
            .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(false);
        let attestation_enforced = std::env::var("FLUX_REQUIRE_ATTESTATION")
            .ok()
            .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(false);
        let ui_enabled = dynamic_state
            .as_ref()
            .map(|ds| ds.load().config.admin.enable_ui)
            .unwrap_or(true);
        let uses_hs256 = dynamic_state
            .as_ref()
            .map(|ds| ds.load().config.auth.signing.alg.eq_ignore_ascii_case("hs256"))
            .unwrap_or(false);
        let delivery_is_cookie = dynamic_state
            .as_ref()
            .map(|ds| matches!(ds.load().config.auth.delivery_mode, crate::config::auth::TokenDeliveryMode::Cookie))
            .unwrap_or(false);

        let posture = vec![
            PostureCheck {
                id: "FLUX-POSTURE-01".to_string(),
                vector_id: "V10".to_string(),
                status: if auth_token_set { "pass" } else { "fail" }.to_string(),
                title: "FLUX_ADMIN_TOKEN configured".to_string(),
                detail: if auth_token_set {
                    "FLUX_ADMIN_TOKEN is configured (fail-closed control plane)".to_string()
                } else {
                    "FLUX_ADMIN_TOKEN is unset; control-plane endpoints fail closed".to_string()
                },
                remediation: "Set FLUX_ADMIN_TOKEN in SpectraFlux and SpectraConsole".to_string(),
            },
            PostureCheck {
                id: "FLUX-POSTURE-02".to_string(),
                vector_id: "V3".to_string(),
                status: if !trust_proxy { "pass" } else { "warn" }.to_string(),
                title: "Proxy IP header trust gating".to_string(),
                detail: if !trust_proxy {
                    "FLUX_TRUST_PROXY_HEADERS is false; untrusted X-Forwarded-For headers are ignored".to_string()
                } else {
                    "FLUX_TRUST_PROXY_HEADERS is true; ensure outer edge strips client-supplied proxy headers".to_string()
                },
                remediation: "Keep FLUX_TRUST_PROXY_HEADERS=false unless behind a trusted edge load balancer".to_string(),
            },
            PostureCheck {
                id: "FLUX-POSTURE-03".to_string(),
                vector_id: "V9".to_string(),
                status: if uses_hs256 { "warn" } else { "pass" }.to_string(),
                title: "Asymmetric RS256/EdDSA signing preferred".to_string(),
                detail: if uses_hs256 {
                    "Auth signing uses symmetric HS256".to_string()
                } else {
                    "Auth signing uses asymmetric RS256/EdDSA with JWKS".to_string()
                },
                remediation: "Use [auth.signing] alg = \"RS256\" or \"EdDSA\"".to_string(),
            },
            PostureCheck {
                id: "FLUX-POSTURE-04".to_string(),
                vector_id: "V8".to_string(),
                status: if delivery_is_cookie { "pass" } else { "warn" }.to_string(),
                title: "HttpOnly cookie refresh delivery".to_string(),
                detail: if delivery_is_cookie {
                    "Refresh tokens are delivered exclusively via HttpOnly cookies".to_string()
                } else {
                    "delivery_mode returns refresh tokens in JSON responses (higher XSS exposure if stored in localStorage)".to_string()
                },
                remediation: "Set [auth] delivery_mode = \"cookie\" and cookie_same_site = \"Strict\" for browser SPAs".to_string(),
            },
            PostureCheck {
                id: "FLUX-POSTURE-05".to_string(),
                vector_id: "V10".to_string(),
                status: if !ui_enabled { "pass" } else { "warn" }.to_string(),
                title: "Embedded admin UI quarantine".to_string(),
                detail: if !ui_enabled {
                    "admin.enable_ui is false (managed by SpectraConsole)".to_string()
                } else {
                    "admin.enable_ui is true; disable when managed by SpectraConsole".to_string()
                },
                remediation: "Set FLUX__ADMIN__ENABLE_UI=false when deploying behind SpectraConsole".to_string(),
            },
        ];

        let report = FluxSecurityDetections::global().build_report(
            Vec::new(),
            Vec::new(),
            posture,
            attestation_enforced,
        );
        return Ok(handlers::json_response(
            hyper::StatusCode::OK,
            serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_string()),
        ));
    }
    if (path == "/_flux/debug/diagnostics" || path == "/admin/api/v1/diagnostics") && method == "GET" {
        return Ok(handlers::admin::handle_diagnostics(
            req.headers(),
            query_string.as_deref(),
            &telemetry,
            &router,
            dynamic_state.as_ref(),
        ));
    }

    // 2.1 Service Health Probes
    if (path == "/_flux/services/health" || path == "/admin/api/v1/services/health") && method == "GET" {
        let registry = dynamic_state
            .as_ref()
            .map(|ds| ds.load().service_registry.clone());
        return Ok(handlers::admin::handle_services_health(registry.as_deref()).await);
    }
    if (path.starts_with("/_flux/services/health/") || path.starts_with("/admin/api/v1/services/health/")) && method == "GET" {
        let prefix = if path.starts_with("/_flux/services/health/") {
            "/_flux/services/health/"
        } else {
            "/admin/api/v1/services/health/"
        };
        let svc_name = path.strip_prefix(prefix).unwrap_or("").trim_matches('/');
        let registry = dynamic_state
            .as_ref()
            .map(|ds| ds.load().service_registry.clone());
        return Ok(handlers::admin::handle_service_health_single(registry.as_deref(), svc_name).await);
    }
    if (path.starts_with("/_flux/services/") || path.starts_with("/admin/api/v1/services/"))
        && (method == "PUT" || method == "POST")
    {
        let prefix = if path.starts_with("/_flux/services/") {
            "/_flux/services/"
        } else {
            "/admin/api/v1/services/"
        };
        let svc_name = path.strip_prefix(prefix).unwrap_or("").trim_matches('/');
        if !svc_name.is_empty() && !svc_name.contains('/') && svc_name != "health" {
            return Ok(handlers::admin::handle_service_upsert(
                req,
                query_string.as_deref(),
                svc_name,
                dynamic_state.as_ref(),
                &telemetry,
            ).await);
        }
    }

    // 2.2 AuthN Admin Role Management (`/_flux/admin/authn/apps/:app/users/:id/roles` & `/admin/api/v1/authn/apps/:app/users/:id/roles`)
    if let Some(rest) = path
        .strip_prefix("/_flux/admin/authn/apps/")
        .or_else(|| path.strip_prefix("/admin/api/v1/authn/apps/"))
    {
        let parts: Vec<&str> = rest.trim_matches('/').split('/').collect();
        if parts.len() == 4 && parts[1] == "users" && parts[3] == "roles" {
            if !handlers::admin::is_admin_authorized(req.headers(), query_string.as_deref()) {
                return Ok(Response::builder()
                    .status(hyper::StatusCode::UNAUTHORIZED)
                    .header("content-type", "application/json")
                    .body(Full::new(bytes::Bytes::from(
                        r#"{"error":"UNAUTHORIZED","message":"Admin authentication required"}"#,
                    )))
                    .unwrap_or_else(|_| Response::new(Full::new(bytes::Bytes::new()))));
            }
            let app_id = parts[0];
            let user_id = parts[2];
            let host_ref = deployer.as_ref().map(|d| d.wasm_host());
            if method == "GET" {
                return Ok(handlers::admin::handle_authn_user_roles_get(
                    app_id,
                    user_id,
                    host_ref,
                    dynamic_state.as_ref(),
                )
                .await);
            } else if method == "PUT" {
                return Ok(handlers::admin::handle_authn_user_roles_put(
                    req,
                    app_id,
                    user_id,
                    host_ref,
                    dynamic_state.as_ref(),
                )
                .await);
            }
        }
    }

    // 3. Deployer Subsystem
    if path == "/_flux/deployer/status" && method == "GET" {
        return Ok(handlers::deployer::handle_status(deployer.as_ref()));
    }
    if path == "/_flux/deployer/history" && method == "GET" {
        return Ok(handlers::deployer::handle_history(deployer.as_ref()));
    }
    if path == "/_flux/deployer/upload" && method == "POST" {
        return Ok(handlers::deployer::handle_upload(deployer.as_ref(), req, query_string.as_deref()).await);
    }
    if path == "/_flux/deployer/activate" && method == "POST" {
        return Ok(handlers::deployer::handle_activate(deployer.as_ref(), req, query_string.as_deref()).await);
    }
    if path.starts_with("/_flux/deployer/fluxcells") && method == "DELETE" {
        return Ok(handlers::deployer::handle_remove(deployer.as_ref(), req.headers(), &path, query_string.as_deref()));
    }

    // 4. Fluxcell Route Dispatch
    let debug_http = dynamic_state
        .as_ref()
        .map(|ds| ds.load().config.debug.http_enabled())
        .unwrap_or_else(|| crate::config::DebugConfig::from_env().http_enabled());
    Ok(handlers::dispatch::handle_fluxcell_dispatch(
        req,
        &path,
        query_string.as_deref(),
        &method,
        &router,
        &telemetry,
        dispatcher.as_ref(),
        trace_storage.as_ref(),
        debug_http,
    ).await)
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;
    use hyper::StatusCode;

    struct MockDispatcher {
        status: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
        should_fail: bool,
    }

    #[async_trait::async_trait]
    impl FluxcellHttpDispatcher for MockDispatcher {
        async fn dispatch(
            &self,
            _fluxcell_name: &str,
            _relative_path: &str,
            _method: &str,
            _headers: Vec<(String, String)>,
            _body: Vec<u8>,
        ) -> Result<(u16, Vec<(String, String)>, Vec<u8>), anyhow::Error> {
            if self.should_fail {
                Err(anyhow::anyhow!("Mock execution error"))
            } else {
                Ok((self.status, self.headers.clone(), self.body.clone()))
            }
        }
    }

    #[test]
    fn test_router_registration_and_lookup() {
        let mut router = FluxRouter::new();

        let authn_routes = vec![
            RouteDefinition::new("GET", "/magic-link/verify", "Verify token"),
            RouteDefinition::new("POST", "/magic-link/verify", "Redeem token"),
            RouteDefinition::new("GET", "/status", "Status"),
        ];

        let webhook_routes = vec![
            RouteDefinition::new("GET", "/health", "Health"),
            RouteDefinition::new("GET", "/dlq", "DLQ status"),
        ];

        router.register_fluxcell_routes("authn", "/authn", &authn_routes).unwrap();
        router.register_fluxcell_routes("webhook", "/api/webhooks", &webhook_routes).unwrap();

        // Verify lookup
        let m = router.lookup("GET", "/authn/magic-link/verify").unwrap();
        assert_eq!(m.fluxcell_name, "authn");
        assert_eq!(m.mount_path, "/authn");
        assert_eq!(m.relative_path, "/magic-link/verify");

        let m2 = router.lookup("GET", "/api/webhooks/dlq").unwrap();
        assert_eq!(m2.fluxcell_name, "webhook");
        assert_eq!(m2.mount_path, "/api/webhooks");
        assert_eq!(m2.relative_path, "/dlq");
    }

    #[test]
    fn test_router_collision_detection() {
        let mut router = FluxRouter::new();

        let fluxcell1_routes = vec![RouteDefinition::new("GET", "/verify", "First")];
        let fluxcell2_routes = vec![RouteDefinition::new("GET", "/verify", "Conflicting")];

        // Mount first to /auth
        router.register_fluxcell_routes("auth-v1", "/auth", &fluxcell1_routes).unwrap();

        // Attempt to mount second to /auth with overlapping route
        let err = router.register_fluxcell_routes("auth-v2", "/auth", &fluxcell2_routes).unwrap_err();
        
        match err {
            RouterError::Collision { path, existing_fluxcell, new_fluxcell } => {
                assert_eq!(path, "/auth/verify");
                assert_eq!(existing_fluxcell, "auth-v1");
                assert_eq!(new_fluxcell, "auth-v2");
            }
            other => panic!("Expected Collision error, got: {:?}", other),
        }
    }

    #[test]
    fn test_router_method_not_allowed_and_rfc9110_allow_header() {
        let mut router = FluxRouter::new();

        let routes = vec![
            RouteDefinition::new("GET", "/verify", "Check token"),
            RouteDefinition::new("POST", "/verify", "Redeem token"),
        ];

        router.register_fluxcell_routes("auth", "/auth", &routes).unwrap();

        // DELETE /auth/verify should return MethodNotAllowed with allowed: ["GET", "POST"]
        let err = router.lookup("DELETE", "/auth/verify").unwrap_err();
        match err {
            RouterError::MethodNotAllowed { method, path, allowed } => {
                assert_eq!(method, "DELETE");
                assert_eq!(path, "/auth/verify");
                assert_eq!(allowed, vec!["GET".to_string(), "POST".to_string()]);
            }
            other => panic!("Expected MethodNotAllowed, got: {:?}", other),
        }

        // Truly nonexistent path returns NotFound
        let err_not_found = router.lookup("GET", "/auth/nonexistent").unwrap_err();
        assert!(matches!(err_not_found, RouterError::NotFound { .. }));
    }

    #[test]
    fn test_router_trailing_slash_normalization() {
        let mut router = FluxRouter::new();

        let routes = vec![RouteDefinition::new("GET", "/verify", "Verify")];

        router.register_fluxcell_routes("auth", "/auth", &routes).unwrap();

        // Should resolve both with and without trailing slash
        let m1 = router.lookup("GET", "/auth/verify").unwrap();
        let m2 = router.lookup("GET", "/auth/verify/").unwrap();
        assert_eq!(m1.full_path, m2.full_path);
        assert_eq!(m1.relative_path, m2.relative_path);
    }

    #[test]
    fn test_router_root_mount_path_cleaning() {
        let mut router = FluxRouter::new();

        let routes = vec![RouteDefinition::new("GET", "/health", "Health")];

        // Mount at root "" or "/"
        router.register_fluxcell_routes("root_cell", "", &routes).unwrap();

        let m = router.lookup("GET", "/health").unwrap();
        assert_eq!(m.full_path, "/health");
        assert_eq!(m.relative_path, "/health");
        assert_eq!(m.matched_relative_path, "/health");
    }

    #[test]
    fn test_router_parameterized_routes_and_legacy_colon_normalization() {
        let mut router = FluxRouter::new();
        let authn_routes = crate::http::handlers::authn::authn_routes();
        router.register_fluxcell_routes("authn", "/authn", &authn_routes).unwrap();

        let jwks = router
            .lookup("GET", "/authn/apps/sp_sunpower/.well-known/jwks.json")
            .unwrap();
        assert_eq!(jwks.fluxcell_name, "authn");
        assert_eq!(jwks.params.get("app").map(String::as_str), Some("sp_sunpower"));
        assert_eq!(jwks.matched_relative_path, "/apps/sp_sunpower/.well-known/jwks.json");

        let passkey = router
            .lookup("DELETE", "/authn/passkeys/550e8400-e29b-41d4-a716-446655440000")
            .unwrap();
        assert_eq!(passkey.fluxcell_name, "authn");
        assert_eq!(
            passkey.params.get("id").map(String::as_str),
            Some("550e8400-e29b-41d4-a716-446655440000")
        );
        assert_eq!(
            passkey.matched_relative_path,
            "/passkeys/550e8400-e29b-41d4-a716-446655440000"
        );

        // Legacy Express-style `:param` definitions should also normalize to matchit 0.8 `{param}`
        let mut legacy_router = FluxRouter::new();
        legacy_router
            .register_fluxcell_routes(
                "legacy",
                "/custom",
                &[RouteDefinition::new("GET", "/apps/:app/.well-known/jwks.json", "Legacy JWKS")],
            )
            .unwrap();
        let legacy_match = legacy_router
            .lookup("GET", "/custom/apps/acme_app/.well-known/jwks.json")
            .unwrap();
        assert_eq!(legacy_match.params.get("app").map(String::as_str), Some("acme_app"));
        assert_eq!(
            legacy_match.matched_relative_path,
            "/apps/acme_app/.well-known/jwks.json"
        );
    }

    #[tokio::test]
    async fn test_dispatch_forwards_concrete_relative_path_for_parameterized_routes() {
        let mut router = FluxRouter::new();
        router
            .register_fluxcell_routes(
                "authn",
                "/authn",
                &crate::http::handlers::authn::authn_routes(),
            )
            .unwrap();
        let router = Arc::new(arc_swap::ArcSwap::from_pointee(router));
        let telemetry = Arc::new(crate::telemetry::TelemetryClient::new(
            "worker-test".to_string(),
            "nats".to_string(),
            None,
            100,
        ));

        struct PathEchoDispatcher;
        #[async_trait::async_trait]
        impl FluxcellHttpDispatcher for PathEchoDispatcher {
            async fn dispatch(
                &self,
                fluxcell_name: &str,
                relative_path: &str,
                _method: &str,
                _headers: Vec<(String, String)>,
                _body: Vec<u8>,
            ) -> Result<(u16, Vec<(String, String)>, Vec<u8>), anyhow::Error> {
                Ok((
                    200,
                    vec![("content-type".to_string(), "text/plain".to_string())],
                    format!("{}:{}", fluxcell_name, relative_path).into_bytes(),
                ))
            }
        }

        let req = Request::builder()
            .method("GET")
            .uri("/authn/apps/sp_sunpower/.well-known/jwks.json")
            .body(Full::new(bytes::Bytes::new()))
            .unwrap();

        let resp = handle_request(
            req,
            router,
            telemetry,
            Arc::new(PathEchoDispatcher),
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(
            String::from_utf8(body.to_vec()).unwrap(),
            "authn:/apps/sp_sunpower/.well-known/jwks.json"
        );
    }

    #[tokio::test]
    async fn test_handle_request_probes() {
        let router = Arc::new(arc_swap::ArcSwap::from_pointee(FluxRouter::new()));
        let telemetry = Arc::new(crate::telemetry::TelemetryClient::new(
            "worker-test-1".to_string(),
            "nats".to_string(),
            None,
            100,
        ));
        telemetry.record_log("INFO", "Initialized test", None);

        let dispatcher = Arc::new(MockDispatcher {
            status: 200,
            headers: vec![],
            body: vec![],
            should_fail: false,
        });

        // 1. /healthz
        let req = Request::builder().uri("/healthz").body(Full::new(bytes::Bytes::new())).unwrap();
        let resp = handle_request(req, router.clone(), telemetry.clone(), dispatcher.clone(), None, None).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body_bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(json["status"], "ok");

        // 2. /healthz/ (with trailing slash)
        let req = Request::builder().uri("/healthz/").body(Full::new(bytes::Bytes::new())).unwrap();
        let resp = handle_request(req, router.clone(), telemetry.clone(), dispatcher.clone(), None, None).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // 3. /readyz
        let req = Request::builder().uri("/readyz").body(Full::new(bytes::Bytes::new())).unwrap();
        let resp = handle_request(req, router.clone(), telemetry.clone(), dispatcher.clone(), None, None).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // 4. /metrics
        let req = Request::builder().uri("/metrics").body(Full::new(bytes::Bytes::new())).unwrap();
        let resp = handle_request(req, router.clone(), telemetry.clone(), dispatcher.clone(), None, None).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body_bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(json["worker_id"], "worker-test-1");

        // 5. /admin/logs (requires admin token)
        unsafe {
            std::env::set_var("FLUX_ADMIN_TOKEN", "phase1-test-admin-token");
        }
        let req = Request::builder()
            .uri("/admin/logs")
            .header("authorization", "Bearer phase1-test-admin-token")
            .body(Full::new(bytes::Bytes::new()))
            .unwrap();
        let resp = handle_request(req, router.clone(), telemetry.clone(), dispatcher.clone(), None, None).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body_bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let json: Vec<serde_json::Value> = serde_json::from_slice(&body_bytes).unwrap();
        assert!(!json.is_empty());
        assert_eq!(json[0]["message"], "Initialized test");

        // 6. /admin and /dashboard HTML UI
        let req = Request::builder().uri("/admin").body(Full::new(bytes::Bytes::new())).unwrap();
        let resp = handle_request(req, router.clone(), telemetry.clone(), dispatcher.clone(), None, None).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers().get("Content-Type").unwrap(), "text/html; charset=utf-8");
        let html_bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let html_str = String::from_utf8_lossy(&html_bytes);
        assert!(html_str.contains("SpectraFlux Admin Console"));

        let req = Request::builder().uri("/dashboard").body(Full::new(bytes::Bytes::new())).unwrap();
        let resp = handle_request(req, router.clone(), telemetry.clone(), dispatcher.clone(), None, None).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // 7. /admin/api/v1/overview
        let req = Request::builder()
            .uri("/admin/api/v1/overview")
            .header("authorization", "Bearer phase1-test-admin-token")
            .body(Full::new(bytes::Bytes::new()))
            .unwrap();
        let resp = handle_request(req, router.clone(), telemetry.clone(), dispatcher.clone(), None, None).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body_bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let overview: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(overview["workerId"], "worker-test-1");
        assert!(overview.get("fluxcells").is_some());

        // 8. /admin/api/v1/logs
        let req = Request::builder()
            .uri("/admin/api/v1/logs")
            .header("authorization", "Bearer phase1-test-admin-token")
            .body(Full::new(bytes::Bytes::new()))
            .unwrap();
        let resp = handle_request(req, router.clone(), telemetry.clone(), dispatcher.clone(), None, None).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body_bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let logs: Vec<serde_json::Value> = serde_json::from_slice(&body_bytes).unwrap();
        assert!(!logs.is_empty());

        // 9. /admin/api/v1/metrics
        let req = Request::builder().uri("/admin/api/v1/metrics").body(Full::new(bytes::Bytes::new())).unwrap();
        let resp = handle_request(req, router.clone(), telemetry.clone(), dispatcher.clone(), None, None).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // 10. /admin/api/v1/checkpoints/:cmd_id
        let req = Request::builder()
            .uri("/admin/api/v1/checkpoints/018f3a2b-1234")
            .header("authorization", "Bearer phase1-test-admin-token")
            .body(Full::new(bytes::Bytes::new()))
            .unwrap();
        let resp = handle_request(req, router.clone(), telemetry.clone(), dispatcher.clone(), None, None).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body_bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let chk: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(chk["commandId"], "018f3a2b-1234");

        // 11. Favicon endpoints (/favicon.ico, /favicon.svg, /admin/favicon.ico, /admin/favicon.svg)
        for fav_uri in ["/favicon.ico", "/favicon.svg", "/admin/favicon.ico", "/admin/favicon.svg"] {
            let req = Request::builder().uri(fav_uri).body(Full::new(bytes::Bytes::new())).unwrap();
            let resp = handle_request(req, router.clone(), telemetry.clone(), dispatcher.clone(), None, None).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(resp.headers().get("Content-Type").unwrap(), "image/svg+xml");
            assert_eq!(resp.headers().get("Cache-Control").unwrap(), "public, max-age=86400, immutable");
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(body.as_ref(), FAVICON_SVG.as_bytes());
        }
        // Ensure no error count incremented
        assert_eq!(telemetry.error_count.load(std::sync::atomic::Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn test_handle_request_route_dispatch_success_with_custom_headers() {
        let mut router = FluxRouter::new();
        router.register_fluxcell_routes("auth", "/auth", &[RouteDefinition::new(
            "POST",
            "/login",
            "Login redirect",
        )]).unwrap();

        let router = Arc::new(arc_swap::ArcSwap::from_pointee(router));
        let telemetry = Arc::new(crate::telemetry::TelemetryClient::new(
            "worker-test".to_string(),
            "nats".to_string(),
            None,
            100,
        ));

        let dispatcher = Arc::new(MockDispatcher {
            status: 302,
            headers: vec![
                ("Location".to_string(), "/dashboard".to_string()),
                ("Set-Cookie".to_string(), "session=abc123xyz; Path=/".to_string()),
            ],
            body: b"Redirecting...".to_vec(),
            should_fail: false,
        });

        let req = Request::builder()
            .method("POST")
            .uri("/auth/login")
            .body(Full::new(bytes::Bytes::from("{\"username\":\"admin\"}")))
            .unwrap();

        let resp = handle_request(req, router, telemetry, dispatcher, None, None).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FOUND);
        assert_eq!(resp.headers().get("Location").unwrap(), "/dashboard");
        assert_eq!(resp.headers().get("Set-Cookie").unwrap(), "session=abc123xyz; Path=/");

        let body_bytes = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body_bytes.as_ref(), b"Redirecting...");
    }

    #[tokio::test]
    async fn test_handle_request_method_not_allowed_header() {
        let mut router = FluxRouter::new();
        router.register_fluxcell_routes("auth", "/auth", &[RouteDefinition::new(
            "GET",
            "/verify",
            "Verify",
        )]).unwrap();

        let router = Arc::new(arc_swap::ArcSwap::from_pointee(router));
        let telemetry = Arc::new(crate::telemetry::TelemetryClient::new(
            "worker-test".to_string(),
            "nats".to_string(),
            None,
            100,
        ));
        let dispatcher = Arc::new(MockDispatcher {
            status: 200,
            headers: vec![],
            body: vec![],
            should_fail: false,
        });

        let req = Request::builder()
            .method("DELETE")
            .uri("/auth/verify")
            .body(Full::new(bytes::Bytes::new()))
            .unwrap();

        let resp = handle_request(req, router, telemetry, dispatcher, None, None).await.unwrap();
        assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(resp.headers().get("Allow").unwrap(), "GET");
    }

    #[tokio::test]
    async fn test_handle_request_dispatcher_error_increments_telemetry() {
        let mut router = FluxRouter::new();
        router.register_fluxcell_routes("flaky", "/flaky", &[RouteDefinition::new(
            "GET",
            "/fail",
            "Failing route",
        )]).unwrap();

        let router = Arc::new(arc_swap::ArcSwap::from_pointee(router));
        let telemetry = Arc::new(crate::telemetry::TelemetryClient::new(
            "worker-test".to_string(),
            "nats".to_string(),
            None,
            100,
        ));
        let dispatcher = Arc::new(MockDispatcher {
            status: 200,
            headers: vec![],
            body: vec![],
            should_fail: true,
        });

        let req = Request::builder()
            .method("GET")
            .uri("/flaky/fail")
            .body(Full::new(bytes::Bytes::new()))
            .unwrap();

        let resp = handle_request(req, router, telemetry.clone(), dispatcher, None, None).await.unwrap();
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(telemetry.error_count.load(std::sync::atomic::Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn test_http_adversarial_oversized_body() {
        let mut router = FluxRouter::new();
        router.register_fluxcell_routes("echo", "/echo", &[RouteDefinition::new(
            "POST",
            "/data",
            "Echo data",
        )]).unwrap();

        let router = Arc::new(arc_swap::ArcSwap::from_pointee(router));
        let telemetry = Arc::new(crate::telemetry::TelemetryClient::new(
            "worker-test".to_string(),
            "nats".to_string(),
            None,
            100,
        ));

        // 3MB payload
        let big_body = vec![b'Z'; 3 * 1024 * 1024];
        let big_body_clone = big_body.clone();

        struct EchoDispatcher;
        #[async_trait::async_trait]
        impl FluxcellHttpDispatcher for EchoDispatcher {
            async fn dispatch(
                &self,
                _fluxcell_name: &str,
                _relative_path: &str,
                _method: &str,
                _headers: Vec<(String, String)>,
                body: Vec<u8>,
            ) -> Result<(u16, Vec<(String, String)>, Vec<u8>), anyhow::Error> {
                Ok((200, vec![], body))
            }
        }

        let req = Request::builder()
            .method("POST")
            .uri("/echo/data")
            .body(Full::new(bytes::Bytes::from(big_body)))
            .unwrap();

        let resp = handle_request(req, router, telemetry, Arc::new(EchoDispatcher), None, None).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let resp_bytes = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(resp_bytes.len(), big_body_clone.len());
    }

    #[tokio::test]
    async fn test_http_adversarial_path_traversal_attempts() {
        let mut router = FluxRouter::new();
        router.register_fluxcell_routes("auth", "/auth", &[RouteDefinition::new(
            "GET",
            "/verify",
            "Verify",
        )]).unwrap();

        let router = Arc::new(arc_swap::ArcSwap::from_pointee(router));
        let telemetry = Arc::new(crate::telemetry::TelemetryClient::new(
            "worker-test".to_string(),
            "nats".to_string(),
            None,
            100,
        ));
        let dispatcher = Arc::new(MockDispatcher {
            status: 200,
            headers: vec![],
            body: vec![],
            should_fail: false,
        });

        let malicious_uris = vec![
            "/auth/../../etc/passwd",
            "/auth/..%2f..%2fetc/shadow",
            "/api/webhooks/../../secret.key",
            "/auth/%00/verify",
        ];

        for uri in malicious_uris {
            let req = Request::builder()
                .method("GET")
                .uri(uri)
                .body(Full::new(bytes::Bytes::new()))
                .unwrap();

            let resp = handle_request(req, router.clone(), telemetry.clone(), dispatcher.clone(), None, None).await.unwrap();
            // Should be safely rejected with 404 Not Found without panicking or path traversal
            assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        }
    }

    #[tokio::test]
    async fn test_handle_request_deployer_governance_and_lockdown() {
        let temp_dir = std::env::temp_dir().join(format!("spectra_deploy_http_{}", uuid::Uuid::new_v4()));
        let mut dep_cfg = crate::config::DeployerConfig::default();
        dep_cfg.enabled = true;
        dep_cfg.storage_dir = temp_dir.to_string_lossy().to_string();
        dep_cfg.external_deploy_enabled = true;
        dep_cfg.dev_upload_enabled = true;

        let guard = Arc::new(crate::deployer::DeployerGuard::new(true, true));
        let registry = Arc::new(crate::deployer::DeployerRegistry::new(&temp_dir).unwrap());
        let wasm_host = Arc::new(crate::wasm::WasmHost::new(5, None).unwrap());
        let router = Arc::new(arc_swap::ArcSwap::from_pointee(FluxRouter::new()));

        let deployer = Arc::new(crate::deployer::FluxcellDeployer::new(
            dep_cfg,
            guard.clone(),
            registry,
            wasm_host,
            router.clone(),
        ));

        let telemetry = Arc::new(crate::telemetry::TelemetryClient::new(
            "test-worker".to_string(),
            "nats".to_string(),
            None,
            100,
        ));
        let dispatcher = Arc::new(MockDispatcher {
            status: 200,
            headers: vec![],
            body: vec![],
            should_fail: false,
        });

        // 1. GET /_flux/deployer/status (requires deployer/admin token)
        unsafe {
            std::env::set_var("FLUX_ADMIN_TOKEN", "phase1-test-admin-token");
        }
        let req = Request::builder()
            .method("GET")
            .uri("/_flux/deployer/status")
            .header("authorization", "Bearer phase1-test-admin-token")
            .body(Full::new(bytes::Bytes::new()))
            .unwrap();
        let resp = handle_request(req, router.clone(), telemetry.clone(), dispatcher.clone(), Some(deployer.clone()), None).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["external_deploy_enabled"], true);
        assert_eq!(json["dev_upload_enabled"], true);

        // 2. POST /admin/api/v1/security/lockdown (requires admin token - fail closed)
        unsafe {
            std::env::set_var("FLUX_ADMIN_TOKEN", "phase1-test-admin-token");
        }
        let req = Request::builder()
            .method("POST")
            .uri("/admin/api/v1/security/lockdown")
            .header("authorization", "Bearer phase1-test-admin-token")
            .body(Full::new(bytes::Bytes::new()))
            .unwrap();
        let resp = handle_request(req, router.clone(), telemetry.clone(), dispatcher.clone(), Some(deployer.clone()), None).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["status"], "locked_down");
        assert_eq!(json["external_deploy_enabled"], false);
        assert_eq!(json["dev_upload_enabled"], false);

        // Verify guard state changed immediately
        assert!(!guard.is_external_deploy_allowed());
        assert!(!guard.is_dev_upload_allowed());

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test]
    async fn test_handle_request_deployer_upload_with_mount_path_and_auto_activate() {
        let temp_dir = std::env::temp_dir().join(format!("spectra_deploy_upload_{}", uuid::Uuid::new_v4()));
        let mut dep_cfg = crate::config::DeployerConfig::default();
        dep_cfg.enabled = true;
        dep_cfg.storage_dir = temp_dir.to_string_lossy().to_string();
        dep_cfg.external_deploy_enabled = true;
        dep_cfg.dev_upload_enabled = true;

        let guard = Arc::new(crate::deployer::DeployerGuard::new(true, true));
        let registry = Arc::new(crate::deployer::DeployerRegistry::new(&temp_dir).unwrap());
        let wasm_host = Arc::new(crate::wasm::WasmHost::new(5, None).unwrap());
        let router = Arc::new(arc_swap::ArcSwap::from_pointee(FluxRouter::new()));

        let deployer = Arc::new(crate::deployer::FluxcellDeployer::new(
            dep_cfg,
            guard,
            registry.clone(),
            wasm_host,
            router.clone(),
        ));

        let telemetry = Arc::new(crate::telemetry::TelemetryClient::new(
            "test-worker".to_string(),
            "nats".to_string(),
            None,
            100,
        ));
        let dispatcher = Arc::new(MockDispatcher {
            status: 200,
            headers: vec![],
            body: vec![],
            should_fail: false,
        });

        // Valid minimal WASM module bytes
        let wasm_bytes = wat::parse_str(
            r#"(module
                (memory (export "memory") 1)
                (func (export "allocate") (param i32) (result i32) i32.const 0)
                (func (export "deallocate") (param i32 i32))
            )"#,
        ).unwrap();

        // Upload using mount_path and auto_activate=true query params (requires deploy/admin token)
        unsafe {
            std::env::set_var("FLUX_ADMIN_TOKEN", "phase1-test-admin-token");
        }
        let req = Request::builder()
            .method("POST")
            .uri("/_flux/deployer/upload?name=test-upload-cell&mount_path=/custom/api&auto_activate=true")
            .header("authorization", "Bearer phase1-test-admin-token")
            .body(Full::new(bytes::Bytes::from(wasm_bytes)))
            .unwrap();

        let resp = handle_request(req, router.clone(), telemetry.clone(), dispatcher.clone(), Some(deployer.clone()), None).await.unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["name"], "test-upload-cell");
        assert_eq!(json["mount_path"], "/custom/api");
        // Status must be Active because auto_activate=true was specified
        assert_eq!(json["status"], "Active");

        // Verify registry record
        let record = registry.get_record("test-upload-cell").expect("Record must be saved in registry");
        assert_eq!(record.mount_path, "/custom/api");
        assert_eq!(record.status, crate::deployer::FluxcellStatus::Active);

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test]
    async fn test_admin_traces_api() {
        let router = Arc::new(arc_swap::ArcSwap::from_pointee(FluxRouter::new()));
        let telemetry = Arc::new(crate::telemetry::TelemetryClient::new(
            "worker-test".to_string(),
            "nats".to_string(),
            None,
            100,
        ));
        let dispatcher = Arc::new(MockDispatcher {
            status: 200,
            headers: vec![],
            body: vec![],
            should_fail: false,
        });

        // 1. Without trace storage (requires admin token)
        unsafe {
            std::env::set_var("FLUX_ADMIN_TOKEN", "phase1-test-admin-token");
        }
        let req = Request::builder()
            .method("GET")
            .uri("/admin/api/v1/traces")
            .header("authorization", "Bearer phase1-test-admin-token")
            .body(Full::new(bytes::Bytes::new()))
            .unwrap();
        let resp = handle_request(req, router.clone(), telemetry.clone(), dispatcher.clone(), None, None).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body_bytes = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body_bytes.as_ref(), b"[]");

        // 2. With trace storage
        let mem_storage = Arc::new(crate::storage::KevyStorage::new_in_memory().unwrap());
        let trace_storage = Arc::new(crate::telemetry::DomainTraceStorage::new(mem_storage));

        let trace = crate::telemetry::DomainOperationTrace {
            command_id: "0191f6a1-0000-7000-8000-000000000001".to_string(),
            hlc: "2026-09-16T12:00:00.000Z-0001".to_string(),
            topic: "mutation.recordvote".to_string(),
            operation_name: "recordVote".to_string(),
            ingress: "QUEUE".to_string(),
            worker_id: "worker-1".to_string(),
            status: "completed".to_string(),
            total_duration_ms: 1.25,
            started_at: "2026-09-16T12:00:00Z".to_string(),
            completed_at: "2026-09-16T12:00:00.001Z".to_string(),
            initial_input: serde_json::json!({"proposalId": "p-123", "vote": "YES"}),
            steps: vec![
                crate::telemetry::FluxcellStepSpan {
                    fluxcell_name: "voting_engine".to_string(),
                    topic: "mutation.recordvote".to_string(),
                    function_name: "on_event".to_string(),
                    start_time: "2026-09-16T12:00:00Z".to_string(),
                    duration_ms: 1.2,
                    status: "ok".to_string(),
                    input_preview: Some(serde_json::json!({"proposalId": "p-123"})),
                    output_preview: Some(serde_json::json!({"tallied": true})),
                    error: None,
                    host_calls: vec![
                        crate::telemetry::HostCallSpan {
                            call_type: "db:execute".to_string(),
                            target: "INSERT INTO votes ...".to_string(),
                            duration_us: 800,
                            status: "ok".to_string(),
                            detail: Some("rows: 1".to_string()),
                        }
                    ],
                }
            ],
            terminal_output: Some(serde_json::json!({"voteRecorded": true})),
            error: None,
        };
        trace_storage.record_trace(&trace).await.unwrap();

        // Query list
        let req = Request::builder()
            .method("GET")
            .uri("/admin/api/v1/traces")
            .header("authorization", "Bearer phase1-test-admin-token")
            .body(Full::new(bytes::Bytes::new()))
            .unwrap();
        let resp = handle_request(req, router.clone(), telemetry.clone(), dispatcher.clone(), None, Some(trace_storage.clone())).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body_bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let list: Vec<crate::telemetry::RecentTraceSummary> = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].command_id, "0191f6a1-0000-7000-8000-000000000001");
        assert_eq!(list[0].step_count, 1);
        assert_eq!(list[0].host_call_count, 1);

        // Query detail
        let req = Request::builder()
            .method("GET")
            .uri("/admin/api/v1/traces/0191f6a1-0000-7000-8000-000000000001")
            .header("authorization", "Bearer phase1-test-admin-token")
            .body(Full::new(bytes::Bytes::new()))
            .unwrap();
        let resp = handle_request(req, router.clone(), telemetry.clone(), dispatcher.clone(), None, Some(trace_storage.clone())).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body_bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let detail: crate::telemetry::DomainOperationTrace = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(detail.command_id, "0191f6a1-0000-7000-8000-000000000001");
        assert_eq!(detail.steps[0].host_calls[0].call_type, "db:execute");

        // Query non-existent detail
        let req = Request::builder()
            .method("GET")
            .uri("/admin/api/v1/traces/non-existent")
            .header("authorization", "Bearer phase1-test-admin-token")
            .body(Full::new(bytes::Bytes::new()))
            .unwrap();
        let resp = handle_request(req, router.clone(), telemetry.clone(), dispatcher.clone(), None, Some(trace_storage.clone())).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn test_handle_request_http_fluxcell_records_trace() {
        let mut router = FluxRouter::new();
        router.register_fluxcell_routes(
            "vote_cell",
            "/votes",
            &[RouteDefinition::new("POST", "/mutate", "Cast vote")],
        ).unwrap();
        let router = Arc::new(arc_swap::ArcSwap::from_pointee(router));

        let telemetry = Arc::new(crate::telemetry::TelemetryClient::new(
            "worker-http-test".to_string(),
            "nats".to_string(),
            None,
            100,
        ));

        struct SpanMockDispatcher;
        #[async_trait::async_trait]
        impl FluxcellHttpDispatcher for SpanMockDispatcher {
            async fn dispatch(
                &self,
                _fluxcell_name: &str,
                _relative_path: &str,
                _method: &str,
                _headers: Vec<(String, String)>,
                _body: Vec<u8>,
            ) -> Result<(u16, Vec<(String, String)>, Vec<u8>), anyhow::Error> {
                Ok((200, vec![("content-type".to_string(), "application/json".to_string())], b"{\"success\":true}".to_vec()))
            }

            async fn dispatch_with_spans(
                &self,
                _fluxcell_name: &str,
                _relative_path: &str,
                _method: &str,
                _headers: Vec<(String, String)>,
                _body: Vec<u8>,
            ) -> Result<(u16, Vec<(String, String)>, Vec<u8>, Vec<crate::telemetry::HostCallSpan>), anyhow::Error> {
                let spans = vec![
                    crate::telemetry::HostCallSpan {
                        call_type: "db:execute".to_string(),
                        target: "INSERT INTO votes ...".to_string(),
                        duration_us: 420,
                        status: "ok".to_string(),
                        detail: Some("rows: 1".to_string()),
                    }
                ];
                Ok((200, vec![("content-type".to_string(), "application/json".to_string())], b"{\"success\":true}".to_vec(), spans))
            }
        }

        let mem_storage = Arc::new(crate::storage::KevyStorage::new_in_memory().unwrap());
        let trace_storage = Arc::new(crate::telemetry::DomainTraceStorage::new(mem_storage));

        let req = Request::builder()
            .method("POST")
            .uri("/votes/mutate")
            .header("x-command-id", "0191f6a1-http-0000-8000-000000000002")
            .header("x-hlc", "2026-09-17T00:00:00.000Z-0001")
            .header("content-type", "application/json")
            .body(Full::new(bytes::Bytes::from(r#"{"operationName":"recordVote","proposalId":"p-999","value":1}"#)))
            .unwrap();

        let resp = handle_request(
            req,
            router.clone(),
            telemetry.clone(),
            Arc::new(SpanMockDispatcher),
            None,
            Some(trace_storage.clone()),
        ).await.unwrap();

        assert_eq!(resp.status(), StatusCode::OK);

        // Allow spawned trace recording task to complete
        tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;

        let trace = trace_storage.get_trace("0191f6a1-http-0000-8000-000000000002").await.unwrap();
        assert!(trace.is_some(), "Expected trace to be recorded in DomainTraceStorage");
        let trace = trace.unwrap();

        assert_eq!(trace.command_id, "0191f6a1-http-0000-8000-000000000002");
        assert_eq!(trace.hlc, "2026-09-17T00:00:00.000Z-0001");
        assert_eq!(trace.ingress, "HTTP");
        assert_eq!(trace.topic, "http:/votes/mutate");
        assert_eq!(trace.operation_name, "recordVote");
        assert_eq!(trace.status, "completed");
        assert_eq!(trace.steps.len(), 1);
        assert_eq!(trace.steps[0].fluxcell_name, "vote_cell");
        assert_eq!(trace.steps[0].host_calls.len(), 1);
        assert_eq!(trace.steps[0].host_calls[0].call_type, "db:execute");
    }

    #[tokio::test]
    async fn test_handle_request_404_records_trace() {
        let router = Arc::new(arc_swap::ArcSwap::from_pointee(FluxRouter::new()));
        let telemetry = Arc::new(crate::telemetry::TelemetryClient::new(
            "worker-test".to_string(),
            "in_memory".to_string(),
            None,
            100,
        ));
        let mem_storage = Arc::new(crate::storage::KevyStorage::new_in_memory().unwrap());
        let trace_storage = Arc::new(crate::telemetry::DomainTraceStorage::new(mem_storage));

        let req = Request::builder()
            .method("POST")
            .uri("/nonexistent/endpoint")
            .header("x-command-id", "0191f6a1-4040-7000-8000-000000000404")
            .header("x-hlc", "2026-09-17T00:00:00.000Z-0002")
            .header("content-type", "application/json")
            .body(Full::new(bytes::Bytes::from(r#"{"operationName":"missingOp","data":"none"}"#)))
            .unwrap();

        let resp = handle_request(
            req,
            router.clone(),
            telemetry.clone(),
            Arc::new(MockDispatcher {
                status: 200,
                headers: vec![],
                body: vec![],
                should_fail: false,
            }),
            None,
            Some(trace_storage.clone()),
        ).await.unwrap();

        assert_eq!(resp.status(), StatusCode::NOT_FOUND);

        // Allow trace task to finish
        tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;

        let trace = trace_storage.get_trace("0191f6a1-4040-7000-8000-000000000404").await.unwrap();
        assert!(trace.is_some(), "Expected 404 request to be recorded in DomainTraceStorage");
        let trace = trace.unwrap();

        assert_eq!(trace.command_id, "0191f6a1-4040-7000-8000-000000000404");
        assert_eq!(trace.ingress, "HTTP");
        assert_eq!(trace.topic, "http:/nonexistent/endpoint");
        assert_eq!(trace.operation_name, "missingOp");
        assert_eq!(trace.status, "failed");
        assert!(trace.error.unwrap().contains("404 NOT_FOUND"));
    }

    #[tokio::test]
    async fn test_admin_config_endpoint() {
        let router = Arc::new(arc_swap::ArcSwap::from_pointee(FluxRouter::new()));
        let telemetry = Arc::new(crate::telemetry::TelemetryClient::new(
            "worker-cfg-test".to_string(),
            "in_memory".to_string(),
            None,
            100,
        ));
        let dispatcher = Arc::new(MockDispatcher {
            status: 200,
            headers: vec![],
            body: vec![],
            should_fail: false,
        });

        let cfg = crate::config::FluxConfig::default_local();
        let config_summary = Arc::new(cfg.to_sanitized_json("test-config.toml"));

        // Test GET /admin/api/v1/config
        unsafe {
            std::env::set_var("FLUX_ADMIN_TOKEN", "phase1-test-admin-token");
        }
        let req = Request::builder()
            .method("GET")
            .uri("/admin/api/v1/config")
            .header("authorization", "Bearer phase1-test-admin-token")
            .body(Full::new(bytes::Bytes::new()))
            .unwrap();

        let resp = handle_request_with_config(
            req,
            router.clone(),
            telemetry.clone(),
            dispatcher.clone(),
            None,
            None,
            Some(config_summary.clone()),
        ).await.unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        let body_bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(json["configSource"], "test-config.toml");
        assert_eq!(json["host"], "0.0.0.0");
        assert_eq!(json["port"], 8081);
        assert_eq!(json["broker"]["method"], "in_memory");
        assert!(json["profiles"]["standard"].is_object());
        assert!(json["mailer"].is_object());
        assert!(json["mailer"]["provider"].is_string());

        // Test GET /admin/api/v1/overview includes config
        let req = Request::builder()
            .method("GET")
            .uri("/admin/api/v1/overview")
            .header("authorization", "Bearer phase1-test-admin-token")
            .body(Full::new(bytes::Bytes::new()))
            .unwrap();

        let resp = handle_request_with_config(
            req,
            router.clone(),
            telemetry.clone(),
            dispatcher.clone(),
            None,
            None,
            Some(config_summary.clone()),
        ).await.unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        let body_bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(json["workerId"], "worker-cfg-test");
        assert_eq!(json["config"]["configSource"], "test-config.toml");
    }

    #[tokio::test]
    async fn test_admin_control_plane_config_endpoints() {
        let router = Arc::new(arc_swap::ArcSwap::from_pointee(FluxRouter::new()));
        let telemetry = Arc::new(crate::telemetry::TelemetryClient::new(
            "worker-ctrl-test".to_string(),
            "in_memory".to_string(),
            None,
            100,
        ));
        let dispatcher = Arc::new(MockDispatcher {
            status: 200,
            headers: vec![],
            body: vec![],
            should_fail: false,
        });

        // Setup temporary config file on disk
        let tmp_dir = std::env::temp_dir().join(format!("spectra_flux_test_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let test_config_path = tmp_dir.join("test-spectra-flux.toml");

        let initial_toml = r#"
            port = 8081
            host = "0.0.0.0"

            [mailer]
            provider = "console"
            from_email = "default@example.com"
        "#;
        std::fs::write(&test_config_path, initial_toml).unwrap();

        let initial_state = crate::dynamic_state::DynamicChassisState::new_from_toml(
            initial_toml,
            test_config_path.to_string_lossy().to_string(),
            1,
        ).unwrap();
        let dynamic_state = Arc::new(arc_swap::ArcSwap::new(Arc::new(initial_state)));

        // 1. Test GET /admin/api/v1/config with dynamic state
        unsafe {
            std::env::set_var("FLUX_ADMIN_TOKEN", "phase1-test-admin-token");
        }
        let req = Request::builder()
            .method("GET")
            .uri("/admin/api/v1/config")
            .header("authorization", "Bearer phase1-test-admin-token")
            .body(Full::new(bytes::Bytes::new()))
            .unwrap();

        let resp = handle_request_with_dynamic_state(
            req,
            router.clone(),
            telemetry.clone(),
            dispatcher.clone(),
            None,
            None,
            None,
            Some(dynamic_state.clone()),
        ).await.unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        let body_bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(json["backend"], "file");
        assert_eq!(json["version"], 1);
        assert!(json["content"].as_str().unwrap().contains("default@example.com"));

        // 2. Test POST /admin/api/v1/config/validate with valid TOML
        let valid_candidate = r#"
            port = 8090
            host = "0.0.0.0"

            [mailer]
            provider = "console"

            [mailer.tenants.tenant_alpha]
            provider = "resend"
            api_key = "re_live_secret"
            from_email = "auth@tenant-alpha.example.com"
            from_name = "Tenant Alpha"
            app_name = "Tenant Alpha"
        "#;

        let validate_req = Request::builder()
            .method("POST")
            .uri("/admin/api/v1/config/validate")
            .header("Content-Type", "application/json")
            .header("authorization", "Bearer phase1-test-admin-token")
            .body(Full::new(bytes::Bytes::from(
                serde_json::json!({ "content": valid_candidate }).to_string()
            )))
            .unwrap();

        let resp = handle_request_with_dynamic_state(
            validate_req,
            router.clone(),
            telemetry.clone(),
            dispatcher.clone(),
            None,
            None,
            None,
            Some(dynamic_state.clone()),
        ).await.unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        let body_bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let val_json: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(val_json["valid"], true);
        assert_eq!(val_json["summary"]["tenants_count"], 1);
        assert_eq!(val_json["summary"]["port"], 8090);

        // 3. Test POST /admin/api/v1/config/validate with invalid TOML
        let invalid_req = Request::builder()
            .method("POST")
            .uri("/admin/api/v1/config/validate")
            .header("Content-Type", "application/json")
            .header("authorization", "Bearer phase1-test-admin-token")
            .body(Full::new(bytes::Bytes::from(
                serde_json::json!({ "content": "this is [invalid toml :::" }).to_string()
            )))
            .unwrap();

        let resp = handle_request_with_dynamic_state(
            invalid_req,
            router.clone(),
            telemetry.clone(),
            dispatcher.clone(),
            None,
            None,
            None,
            Some(dynamic_state.clone()),
        ).await.unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        let body_bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let inval_json: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(inval_json["valid"], false);
        assert!(!inval_json["errors"].as_array().unwrap().is_empty());

        // 4. Test POST /admin/api/v1/config (save & hot-reload)
        let save_req = Request::builder()
            .method("POST")
            .uri("/admin/api/v1/config")
            .header("Content-Type", "application/json")
            .header("authorization", "Bearer phase1-test-admin-token")
            .body(Full::new(bytes::Bytes::from(
                serde_json::json!({ "content": valid_candidate, "reload": true }).to_string()
            )))
            .unwrap();

        let resp = handle_request_with_dynamic_state(
            save_req,
            router.clone(),
            telemetry.clone(),
            dispatcher.clone(),
            None,
            None,
            None,
            Some(dynamic_state.clone()),
        ).await.unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        let body_bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let save_json: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(save_json["success"], true);
        assert_eq!(save_json["version"], 2);

        // Verify state is updated in memory
        let current_state = dynamic_state.load();
        assert_eq!(current_state.version, 2);
        assert_eq!(current_state.config.port, 8090);
        let alpha_cfg = current_state.mailer_registry.get_config(Some("tenant_alpha"));
        assert_eq!(alpha_cfg.from_email, "auth@tenant-alpha.example.com");

        // Verify written to disk
        let disk_content = std::fs::read_to_string(&test_config_path).unwrap();
        assert!(disk_content.contains("auth@tenant-alpha.example.com"));

        // 5. Test POST /admin/api/v1/config/reload (reload from disk)
        let reload_req = Request::builder()
            .method("POST")
            .uri("/admin/api/v1/config/reload")
            .header("authorization", "Bearer phase1-test-admin-token")
            .body(Full::new(bytes::Bytes::new()))
            .unwrap();

        let resp = handle_request_with_dynamic_state(
            reload_req,
            router.clone(),
            telemetry.clone(),
            dispatcher.clone(),
            None,
            None,
            None,
            Some(dynamic_state.clone()),
        ).await.unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        let body_bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let reload_json: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(reload_json["success"], true);
        assert_eq!(reload_json["version"], 3);

        // Clean up temporary directory
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn test_debug_diagnostics_endpoint() {
        let toml_str = r#"
            [debug]
            mailer = true
            auth = true

            [mailer]
            provider = "resend"
            api_key = "re_super_secret_123456"
            from_email = "noreply@example.com"
            base_url = "http://localhost:8081"
        "#;
        let state = crate::dynamic_state::DynamicChassisState::new_from_toml(
            toml_str,
            "test-diag.toml".to_string(),
            1,
        )
        .unwrap();
        let dynamic_state = Arc::new(arc_swap::ArcSwap::new(Arc::new(state)));
        let router = Arc::new(arc_swap::ArcSwap::from_pointee(FluxRouter::new()));
        let telemetry = Arc::new(crate::telemetry::TelemetryClient::new("test-diag".to_string(), "nats".to_string(), None, 50));
        let dispatcher = Arc::new(MockDispatcher {
            status: 200,
            headers: vec![],
            body: vec![],
            should_fail: false,
        });

        unsafe {
            std::env::set_var("FLUX_ADMIN_TOKEN", "phase1-test-admin-token");
        }
        let req = Request::builder()
            .method("GET")
            .uri("/_flux/debug/diagnostics")
            .header("authorization", "Bearer phase1-test-admin-token")
            .body(Full::new(bytes::Bytes::new()))
            .unwrap();

        let resp = handle_request_with_dynamic_state(
            req,
            router,
            telemetry,
            dispatcher,
            None,
            None,
            None,
            Some(dynamic_state),
        )
        .await
        .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        let body_bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let body_str = String::from_utf8(body_bytes.to_vec()).unwrap();
        // Never leak raw API key
        assert!(!body_str.contains("super_secret"));
        let json: serde_json::Value = serde_json::from_str(&body_str).unwrap();
        assert_eq!(json["debug"]["mailer"], true);
        assert_eq!(json["debug"]["auth"], true);
        assert_eq!(json["debug"]["http"], false);
        assert_eq!(json["mailer"]["provider"], "resend");
        assert!(json["warnings"].as_array().unwrap().iter().any(|w| w.as_str().unwrap_or("").contains("placeholder domain")));
    }
}
