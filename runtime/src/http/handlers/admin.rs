use super::{error_response, json_response};
pub use super::admin_ui::{handle_dashboard, handle_favicon};
use crate::http::FluxRouter;
use crate::telemetry::{DomainTraceStorage, TelemetryClient};
use http_body_util::Full;
use hyper::{Request, Response, StatusCode};
use std::sync::atomic::Ordering;
use std::sync::Arc;

pub fn handle_logs(telemetry: &TelemetryClient) -> Response<Full<bytes::Bytes>> {
    let logs = telemetry.get_recent_logs();
    let body = serde_json::to_string(&logs).unwrap_or_else(|_| "[]".to_string());
    json_response(StatusCode::OK, body)
}

pub fn handle_overview(
    telemetry: &TelemetryClient,
    router: &arc_swap::ArcSwap<FluxRouter>,
    config_summary: Option<&serde_json::Value>,
) -> Response<Full<bytes::Bytes>> {
    let uptime = telemetry.started_at.elapsed().as_secs();
    let processed = telemetry.processed_events.load(Ordering::Relaxed);
    let errors = telemetry.error_count.load(Ordering::Relaxed);
    let cells = router.load().get_fluxcells_summary();
    let rss_bytes = get_process_rss_bytes().unwrap_or(0);
    let rss_mb = (rss_bytes as f64) / (1024.0 * 1024.0);
    let mut val = serde_json::json!({
        "workerId": telemetry.worker_id,
        "uptimeSeconds": uptime,
        "processedEvents": processed,
        "errors": errors,
        "fluxcells": cells,
        "memory": {
            "processRssBytes": rss_bytes,
            "processRssMb": (rss_mb * 100.0).round() / 100.0,
        }
    });
    if let Some(cfg) = config_summary {
        val["config"] = cfg.clone();
    }
    json_response(StatusCode::OK, val.to_string())
}

#[cfg(target_os = "linux")]
fn get_process_rss_bytes() -> Option<u64> {
    std::fs::read_to_string("/proc/self/statm").ok().and_then(|s| {
        s.split_whitespace().nth(1)?.parse::<u64>().ok().map(|pages| pages * 4096)
    })
}

#[cfg(target_os = "macos")]
fn get_process_rss_bytes() -> Option<u64> {
    std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
        .ok()
        .and_then(|out| {
            let s = String::from_utf8_lossy(&out.stdout);
            s.trim().parse::<u64>().ok().map(|kb| kb * 1024)
        })
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn get_process_rss_bytes() -> Option<u64> {
    None
}


/// Constant-time string comparison using `subtle::ConstantTimeEq` to prevent timing side-channel attacks.
pub fn constant_time_eq(a: &str, b: &str) -> bool {
    use subtle::ConstantTimeEq;
    let a_bytes = a.as_bytes();
    let b_bytes = b.as_bytes();
    if a_bytes.len() != b_bytes.len() {
        return false;
    }
    bool::from(a_bytes.ct_eq(b_bytes))
}

fn check_token_match(
    headers: &hyper::HeaderMap,
    _query_string: Option<&str>,
    expected: &str,
    header_names: &[&str],
    _query_keys: &[&str],
) -> bool {
    let expected_trimmed = expected.trim();
    if let Some(auth) = headers.get(hyper::header::AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        if let Some(token) = auth.strip_prefix("Bearer ").or_else(|| auth.strip_prefix("bearer ")) {
            if constant_time_eq(token.trim(), expected_trimmed) {
                return true;
            }
        }
    }

    for header_name in header_names {
        if let Some(val) = headers.get(*header_name).and_then(|v| v.to_str().ok()) {
            if constant_time_eq(val.trim(), expected_trimmed) {
                return true;
            }
        }
    }

    false
}

pub fn is_admin_authorized(headers: &hyper::HeaderMap, query_string: Option<&str>) -> bool {
    let expected = match std::env::var("FLUX_ADMIN_TOKEN")
        .ok()
        .filter(|s| !s.trim().is_empty())
    {
        Some(t) => t,
        None => {
            log::warn!("Rejected admin operation: FLUX_ADMIN_TOKEN is not configured (fail-closed)");
            return false;
        }
    };

    check_token_match(
        headers,
        query_string,
        &expected,
        &["x-flux-admin-token", "x-admin-token"],
        &[],
    )
}

pub fn is_deployer_authorized(headers: &hyper::HeaderMap, query_string: Option<&str>) -> bool {
    let expected = match std::env::var("FLUX_ADMIN_TOKEN")
        .ok()
        .filter(|s| !s.trim().is_empty())
    {
        Some(t) => t,
        None => {
            log::warn!("Rejected deployer operation: FLUX_ADMIN_TOKEN is not configured (fail-closed)");
            return false;
        }
    };

    check_token_match(
        headers,
        query_string,
        &expected,
        &["x-flux-admin-token", "x-admin-token", "x-deploy-token", "x-spectra-deploy-key"],
        &[],
    )
}

/// Redact sensitive TOML values (API keys, passwords, tokens, DB credentials) before returning config over HTTP.
pub fn redact_toml_secrets(raw: &str) -> String {
    let sensitive_keys = ["password", "secret", "token", "api_key", "smtp_pass"];
    raw.lines()
        .map(|line| {
            let trimmed = line.trim_start();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('[') {
                return line.to_string();
            }
            if let Some((lhs, rhs)) = line.split_once('=') {
                let key_lower = lhs.trim().to_ascii_lowercase();
                if sensitive_keys.iter().any(|k| key_lower.contains(k)) {
                    return format!("{} = \"[REDACTED]\"", lhs.trim_end());
                }
                // Redact credentials embedded in connection URLs (e.g. postgresql://user:pass@host)
                if let Some(scheme_idx) = rhs.find("://") {
                    let after_scheme = &rhs[scheme_idx + 3..];
                    if let Some(at_idx) = after_scheme.find('@') {
                        let creds = &after_scheme[..at_idx];
                        if let Some(colon_idx) = creds.find(':') {
                            let user = &creds[..colon_idx];
                            let rest = &after_scheme[at_idx..];
                            return format!("{}={}://{}:***[REDACTED]{}", lhs, &rhs[..scheme_idx], user, rest);
                        }
                    }
                }
            }
            line.to_string()
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn handle_config(config_summary: Option<&serde_json::Value>) -> Response<Full<bytes::Bytes>> {
    handle_config_get(None, None, None, config_summary)
}

pub fn handle_config_get(
    headers: Option<&hyper::HeaderMap>,
    query_string: Option<&str>,
    dynamic_state: Option<&Arc<arc_swap::ArcSwap<crate::dynamic_state::DynamicChassisState>>>,
    config_summary: Option<&serde_json::Value>,
) -> Response<Full<bytes::Bytes>> {
    if let Some(hdrs) = headers {
        if !is_admin_authorized(hdrs, query_string) {
            return json_response(
                StatusCode::UNAUTHORIZED,
                r#"{"error":"UNAUTHORIZED","message":"Valid admin token required (FLUX_ADMIN_TOKEN)"}"#,
            );
        }
    }
    if let Some(ds) = dynamic_state {
        let state = ds.load();
        let mut sanitized = state.config.to_sanitized_json(&state.config_path);
        let redacted_raw = redact_toml_secrets(state.raw_config.as_str());
        if let Some(obj) = sanitized.as_object_mut() {
            obj.insert("backend".to_string(), serde_json::json!("disk"));
            obj.insert("descriptor".to_string(), serde_json::json!(format!("file://{}", state.config_path)));
            obj.insert("version".to_string(), serde_json::json!(state.version));
            obj.insert("updated_at_epoch_ms".to_string(), serde_json::json!(state.updated_at_epoch_ms));
            obj.insert("hash".to_string(), serde_json::json!(state.config_hash));
            obj.insert("content".to_string(), serde_json::json!(redacted_raw));
            obj.insert("sourcePath".to_string(), serde_json::json!(state.config_path));
        }
        json_response(StatusCode::OK, sanitized.to_string())
    } else if let Some(cfg) = config_summary {
        let mut val = cfg.clone();
        if let Some(obj) = val.as_object_mut() {
            obj.insert("backend".to_string(), serde_json::json!("disk"));
            obj.insert("descriptor".to_string(), serde_json::json!("file://spectra-flux.toml"));
            obj.insert("version".to_string(), serde_json::json!(1));
            obj.insert("updated_at_epoch_ms".to_string(), serde_json::json!(0));
            obj.insert("hash".to_string(), serde_json::json!("untracked"));
            obj.insert("content".to_string(), serde_json::json!(""));
        }
        json_response(StatusCode::OK, val.to_string())
    } else {
        json_response(StatusCode::OK, "{}".to_string())
    }
}

pub async fn handle_config_validate<B>(req: Request<B>) -> Response<Full<bytes::Bytes>>
where
    B: hyper::body::Body + Send + 'static,
    B::Data: Send,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    let body_bytes = match super::collect_limited_body(req.into_body(), super::MAX_ADMIN_BODY_BYTES).await {
        Ok(b) => b,
        Err(err_resp) => return err_resp,
    };

    let content = if let Ok(json_req) = serde_json::from_slice::<serde_json::Value>(&body_bytes) {
        if let Some(c) = json_req.get("content").and_then(|v| v.as_str()) {
            c.to_string()
        } else {
            String::from_utf8_lossy(&body_bytes).to_string()
        }
    } else {
        String::from_utf8_lossy(&body_bytes).to_string()
    };

    match crate::config::FluxConfig::from_toml_str(&content) {
        Ok(cfg) => {
            let mut warnings = Vec::new();
            if cfg.fluxcells.is_empty() {
                warnings.push("No fluxcells configured".to_string());
            }

            let mut apps: Vec<String> = cfg.mailer.apps.keys().cloned().collect();
            apps.sort();

            let summary = serde_json::json!({
                "host": cfg.host,
                "port": cfg.port,
                "broker_method": cfg.broker.method,
                "broker_addr": cfg.broker.addr,
                "storage_backend": cfg.storage.backend,
                "database_configured": cfg.database.url.is_some() || !cfg.databases.is_empty(),
                "named_databases_count": cfg.databases.len(),
                "fluxcells_count": cfg.fluxcells.len(),
                "profiles_count": cfg.profiles.len(),
                "mailer_provider": cfg.mailer.provider.as_deref().unwrap_or("console"),
                "apps_count": cfg.mailer.apps.len(),
                "apps": apps,
                "tenants_count": cfg.mailer.apps.len(),
                "tenants": apps,
            });

            json_response(
                StatusCode::OK,
                serde_json::json!({
                    "valid": true,
                    "errors": [],
                    "warnings": warnings,
                    "summary": summary,
                }).to_string(),
            )
        }
        Err(e) => {
            json_response(
                StatusCode::OK,
                serde_json::json!({
                    "valid": false,
                    "errors": [e.to_string()],
                    "warnings": [],
                    "summary": null,
                }).to_string(),
            )
        }
    }
}

pub async fn handle_config_update<B>(
    req: Request<B>,
    query_string: Option<&str>,
    dynamic_state: Option<&Arc<arc_swap::ArcSwap<crate::dynamic_state::DynamicChassisState>>>,
    telemetry: &crate::telemetry::TelemetryClient,
) -> Response<Full<bytes::Bytes>>
where
    B: hyper::body::Body + Send + 'static,
    B::Data: Send,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    if !is_admin_authorized(req.headers(), query_string) {
        return json_response(
            StatusCode::UNAUTHORIZED,
            serde_json::json!({
                "error": "Unauthorized",
                "message": "Missing or invalid admin authorization token (set FLUX_ADMIN_TOKEN or provide valid Authorization: Bearer <token>)"
            }).to_string(),
        );
    }

    let ds = match dynamic_state {
        Some(ds) => ds,
        None => {
            return json_response(
                StatusCode::SERVICE_UNAVAILABLE,
                serde_json::json!({
                    "error": "DynamicStateUnavailable",
                    "message": "Chassis dynamic state is not active on this node"
                }).to_string(),
            );
        }
    };

    let body_bytes = match super::collect_limited_body(req.into_body(), super::MAX_ADMIN_BODY_BYTES).await {
        Ok(b) => b,
        Err(err_resp) => return err_resp,
    };

    let (content, reload) = if let Ok(json_req) = serde_json::from_slice::<serde_json::Value>(&body_bytes) {
        let content = json_req.get("content").and_then(|v| v.as_str()).map(|s| s.to_string())
            .unwrap_or_else(|| String::from_utf8_lossy(&body_bytes).to_string());
        let reload = json_req.get("reload").and_then(|v| v.as_bool()).unwrap_or(true);
        (content, reload)
    } else {
        (String::from_utf8_lossy(&body_bytes).to_string(), true)
    };

    let parsed_cfg = match crate::config::FluxConfig::from_toml_str(&content) {
        Ok(cfg) => cfg,
        Err(e) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                serde_json::json!({
                    "error": "Invalid Configuration",
                    "message": format!("Configuration parsing error: {}", e)
                }).to_string(),
            );
        }
    };

    let current_state = ds.load();
    let target_path = if !current_state.config_path.is_empty() && current_state.config_path != "built-in default (in-memory)" {
        current_state.config_path.clone()
    } else {
        "spectra-flux.toml".to_string()
    };

    // Persist to disk
    if let Err(e) = std::fs::write(&target_path, &content) {
        log::error!("Failed to persist configuration to disk at '{}': {}", target_path, e);
        return json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            serde_json::json!({
                "error": "Storage Error",
                "message": format!("Failed to persist configuration to disk ({}): {}", target_path, e)
            }).to_string(),
        );
    }

    log::info!("Admin Control Plane: Successfully persisted configuration to '{}'", target_path);

    let (version, hash, updated_at) = if reload {
        let new_version = current_state.version + 1;
        let new_state = crate::dynamic_state::DynamicChassisState::new(
            parsed_cfg,
            content,
            target_path,
            new_version,
        );
        let v = new_state.version;
        let h = new_state.config_hash.clone();
        let u = new_state.updated_at_epoch_ms;
        ds.store(Arc::new(new_state));
        telemetry.record_log("INFO", &format!("Admin: Hot-reloaded configuration to revision #{}", v), None);
        log::info!("Admin: Hot-reloaded configuration to revision #{}", v);
        (v, h, u)
    } else {
        (current_state.version, current_state.config_hash.clone(), current_state.updated_at_epoch_ms)
    };

    json_response(
        StatusCode::OK,
        serde_json::json!({
            "success": true,
            "version": version,
            "hash": hash,
            "updated_at_epoch_ms": updated_at,
            "reloaded": reload,
            "message": if reload {
                "Configuration saved to disk and runtime hot-reloaded successfully".to_string()
            } else {
                "Configuration saved to disk (hot-reload skipped)".to_string()
            },
        }).to_string(),
    )
}

pub async fn handle_config_reload<B>(
    req: Request<B>,
    query_string: Option<&str>,
    dynamic_state: Option<&Arc<arc_swap::ArcSwap<crate::dynamic_state::DynamicChassisState>>>,
    telemetry: &crate::telemetry::TelemetryClient,
) -> Response<Full<bytes::Bytes>>
where
    B: hyper::body::Body + Send + 'static,
    B::Data: Send,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    if !is_admin_authorized(req.headers(), query_string) {
        return json_response(
            StatusCode::UNAUTHORIZED,
            serde_json::json!({
                "error": "Unauthorized",
                "message": "Missing or invalid admin authorization token (set FLUX_ADMIN_TOKEN or provide valid Authorization: Bearer <token>)"
            }).to_string(),
        );
    }

    let ds = match dynamic_state {
        Some(ds) => ds,
        None => {
            return json_response(
                StatusCode::SERVICE_UNAVAILABLE,
                serde_json::json!({
                    "error": "DynamicStateUnavailable",
                    "message": "Chassis dynamic state is not active on this node"
                }).to_string(),
            );
        }
    };

    let current_state = ds.load();
    let target_path = if !current_state.config_path.is_empty() && current_state.config_path != "built-in default (in-memory)" {
        current_state.config_path.clone()
    } else {
        "spectra-flux.toml".to_string()
    };

    let content = match std::fs::read_to_string(&target_path) {
        Ok(c) => c,
        Err(e) => {
            return json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                serde_json::json!({
                    "error": "Read Error",
                    "message": format!("Failed to read configuration file '{}': {}", target_path, e)
                }).to_string(),
            );
        }
    };

    let parsed_cfg = match crate::config::FluxConfig::from_toml_str(&content) {
        Ok(cfg) => cfg,
        Err(e) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                serde_json::json!({
                    "error": "Invalid Configuration",
                    "message": format!("Configuration parsing error: {}", e)
                }).to_string(),
            );
        }
    };

    let new_version = current_state.version + 1;
    let new_state = crate::dynamic_state::DynamicChassisState::new(
        parsed_cfg,
        content,
        target_path,
        new_version,
    );
    let v = new_state.version;
    let h = new_state.config_hash.clone();
    let u = new_state.updated_at_epoch_ms;
    ds.store(Arc::new(new_state));
    telemetry.record_log("INFO", &format!("Admin: Hot-reloaded configuration from disk to revision #{}", v), None);
    log::info!("Admin: Hot-reloaded configuration from disk to revision #{}", v);

    json_response(
        StatusCode::OK,
        serde_json::json!({
            "success": true,
            "version": v,
            "hash": h,
            "updated_at_epoch_ms": u,
            "reloaded": true,
            "message": "Configuration reloaded from disk and applied successfully"
        }).to_string(),
    )
}

pub async fn handle_traces(
    trace_storage: Option<&Arc<DomainTraceStorage>>,
    query_string: Option<&str>,
) -> Response<Full<bytes::Bytes>> {
    if let Some(ts) = trace_storage {
        let limit = query_string
            .and_then(|q| {
                for param in q.split('&') {
                    let mut kv = param.split('=');
                    if let (Some("limit"), Some(v)) = (kv.next(), kv.next()) {
                        return v.parse::<usize>().ok();
                    }
                }
                None
            })
            .unwrap_or(50);

        let summaries = ts.list_recent_traces(limit).await.unwrap_or_default();
        let body = serde_json::to_string(&summaries).unwrap_or_else(|_| "[]".to_string());
        json_response(StatusCode::OK, body)
    } else {
        json_response(StatusCode::OK, "[]")
    }
}

pub async fn handle_trace_by_id(
    trace_storage: Option<&Arc<DomainTraceStorage>>,
    cmd_id: &str,
) -> Response<Full<bytes::Bytes>> {
    if let Some(ts) = trace_storage {
        match ts.get_trace(cmd_id).await {
            Ok(Some(trace)) => {
                let body = serde_json::to_string(&trace).unwrap_or_default();
                json_response(StatusCode::OK, body)
            }
            Ok(None) => json_response(
                StatusCode::NOT_FOUND,
                serde_json::json!({
                    "error": "TRACE_NOT_FOUND",
                    "commandId": cmd_id
                })
                .to_string(),
            ),
            Err(e) => json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                serde_json::json!({
                    "error": "STORAGE_ERROR",
                    "message": e.to_string()
                })
                .to_string(),
            ),
        }
    } else {
        json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "{\"error\":\"TRACE_STORAGE_NOT_ENABLED\"}",
        )
    }
}

pub fn handle_checkpoints(cmd_id: &str) -> Response<Full<bytes::Bytes>> {
    let body = serde_json::json!({
        "commandId": cmd_id,
        "status": "active",
        "memoized": true
    });
    json_response(StatusCode::OK, body.to_string())
}

#[derive(serde::Deserialize)]
struct UpdateTracePayloadModeRequest {
    trace_payload_mode: String,
    #[serde(default)]
    duration_secs: Option<u64>,
}

pub fn handle_trace_payload_mode_get(
    trace_storage: Option<&Arc<DomainTraceStorage>>,
) -> Response<Full<bytes::Bytes>> {
    let Some(ts) = trace_storage else {
        return json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            r#"{"error":"TRACE_STORAGE_NOT_ENABLED"}"#,
        );
    };
    let body = serde_json::json!({
        "trace_payload_mode": ts.payload_mode(),
        "default_trace_payload_mode": ts.default_payload_mode(),
        "max_trace_payload_mode": ts.max_payload_mode(),
        "trace_payload_mode_revert_at_ms": ts.payload_mode_revert_at_ms(),
    });
    json_response(StatusCode::OK, body.to_string())
}

pub async fn handle_trace_payload_mode_post<B>(
    req: Request<B>,
    query_string: Option<&str>,
    trace_storage: Option<&Arc<DomainTraceStorage>>,
) -> Response<Full<bytes::Bytes>>
where
    B: hyper::body::Body + Send + 'static,
    B::Data: Send,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    if !is_admin_authorized(req.headers(), query_string) {
        return json_response(
            StatusCode::UNAUTHORIZED,
            r#"{"error":"UNAUTHORIZED","message":"Valid admin token required to update trace payload mode"}"#,
        );
    }
    let Some(ts) = trace_storage else {
        return json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            r#"{"error":"TRACE_STORAGE_NOT_ENABLED"}"#,
        );
    };
    let body_bytes = match super::collect_limited_body(req.into_body(), 16 * 1024).await {
        Ok(b) => b,
        Err(err_resp) => return err_resp,
    };
    let payload: UpdateTracePayloadModeRequest = match serde_json::from_slice(&body_bytes) {
        Ok(p) => p,
        Err(e) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "error": format!("Invalid JSON body: {}", e) }).to_string(),
            );
        }
    };
    let Some(next_mode) = crate::telemetry::TracePayloadMode::from_str_lossy(&payload.trace_payload_mode) else {
        return json_response(
            StatusCode::BAD_REQUEST,
            serde_json::json!({
                "error": "Invalid trace_payload_mode; expected one of: none, redacted, safe, raw"
            })
            .to_string(),
        );
    };
    match ts.set_payload_mode(next_mode, payload.duration_secs) {
        Ok((prev, revert_at_ms)) => {
            if next_mode == crate::telemetry::TracePayloadMode::Raw {
                log::warn!(
                    "Admin escalated telemetry.trace_payload_mode: {:?} -> Raw (duration_secs={:?})",
                    prev,
                    payload.duration_secs
                );
            } else {
                log::info!(
                    "Admin updated telemetry.trace_payload_mode: {:?} -> {:?} (duration_secs={:?})",
                    prev,
                    next_mode,
                    payload.duration_secs
                );
            }
            let body = serde_json::json!({
                "status": "ok",
                "previous_mode": prev,
                "trace_payload_mode": next_mode,
                "default_trace_payload_mode": ts.default_payload_mode(),
                "max_trace_payload_mode": ts.max_payload_mode(),
                "trace_payload_mode_revert_at_ms": revert_at_ms,
            });
            json_response(StatusCode::OK, body.to_string())
        }
        Err(msg) => json_response(
            StatusCode::FORBIDDEN,
            serde_json::json!({
                "error": msg,
                "max_trace_payload_mode": ts.max_payload_mode(),
            })
            .to_string(),
        ),
    }
}

pub fn handle_lockdown(
    headers: &hyper::HeaderMap,
    query_string: Option<&str>,
    deployer: Option<&Arc<crate::deployer::FluxcellDeployer>>,
) -> Response<Full<bytes::Bytes>> {
    if !is_admin_authorized(headers, query_string) {
        return json_response(
            StatusCode::UNAUTHORIZED,
            r#"{"error":"UNAUTHORIZED","message":"Valid admin token required for emergency lockdown"}"#,
        );
    }
    if let Some(dep) = deployer {
        dep.guard().emergency_lockdown();
        let body = serde_json::json!({
            "status": "locked_down",
            "external_deploy_enabled": dep.guard().is_external_deploy_allowed(),
            "dev_upload_enabled": dep.guard().is_dev_upload_allowed(),
            "message": "Emergency lockdown activated. All deployments frozen."
        });
        json_response(StatusCode::OK, body.to_string())
    } else {
        json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "{\"error\":\"DEPLOYER_NOT_ENABLED\"}",
        )
    }
}

pub async fn handle_services_health(
    registry: Option<&crate::services::ServiceRegistry>,
) -> Response<Full<bytes::Bytes>> {
    match registry {
        Some(reg) => {
            let report = reg.check_all_health().await;
            let body = serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_string());
            json_response(StatusCode::OK, body)
        }
        None => {
            let empty = serde_json::json!({
                "status": "healthy",
                "checked_at": chrono::Utc::now().to_rfc3339(),
                "total": 0,
                "healthy": 0,
                "services": {}
            });
            json_response(StatusCode::OK, empty.to_string())
        }
    }
}

pub async fn handle_service_health_single(
    registry: Option<&crate::services::ServiceRegistry>,
    service_name: &str,
) -> Response<Full<bytes::Bytes>> {
    match registry {
        Some(reg) => {
            if let Some(report) = reg.check_service_health(service_name).await {
                let body = serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_string());
                json_response(StatusCode::OK, body)
            } else {
                json_response(
                    StatusCode::NOT_FOUND,
                    serde_json::json!({ "error": format!("Service '{}' not found", service_name) }).to_string(),
                )
            }
        }
        None => {
            json_response(
                StatusCode::NOT_FOUND,
                serde_json::json!({ "error": "No service registry configured on this chassis" }).to_string(),
            )
        }
    }
}

/// `GET /_flux/admin/authn/apps/:app/users/:user_id/roles`
pub async fn handle_authn_user_roles_get(
    app_id: &str,
    user_id: &str,
    wasm_host: Option<&Arc<crate::wasm::WasmHost>>,
    dynamic_state: Option<&Arc<arc_swap::ArcSwap<crate::dynamic_state::DynamicChassisState>>>,
) -> Response<Full<bytes::Bytes>> {
    let auth_cfg = dynamic_state
        .map(|ds| ds.load().config.auth.clone())
        .unwrap_or_default();
    let app_opt = if app_id.is_empty() || app_id == "default" { None } else { Some(app_id) };
    let policy = auth_cfg.resolve_for_app(app_opt);

    #[cfg(feature = "postgres")]
    {
        let Some(pool) = wasm_host.and_then(|h| h.default_pg_pool()) else {
            return error_response(StatusCode::SERVICE_UNAVAILABLE, "DATABASE_UNAVAILABLE", "PostgreSQL pool not configured");
        };
        match crate::auth_core::repo::load_user_roles(&pool, &policy.app_id, user_id, &policy.default_roles).await {
            Ok(rp) => json_response(
                StatusCode::OK,
                serde_json::json!({
                    "app_id": policy.app_id,
                    "user_id": user_id,
                    "roles": rp.roles,
                    "permissions": rp.permissions,
                    "allowed_roles": policy.allowed_roles,
                })
                .to_string(),
            ),
            Err(e) => error_response(StatusCode::INTERNAL_SERVER_ERROR, "DATABASE_ERROR", &e.to_string()),
        }
    }
    #[cfg(not(feature = "postgres"))]
    {
        let _ = (user_id, wasm_host, policy);
        error_response(StatusCode::SERVICE_UNAVAILABLE, "POSTGRES_REQUIRED", "PostgreSQL feature required")
    }
}

/// `PUT /_flux/admin/authn/apps/:app/users/:user_id/roles`
pub async fn handle_authn_user_roles_put<B>(
    req: Request<B>,
    app_id: &str,
    user_id: &str,
    wasm_host: Option<&Arc<crate::wasm::WasmHost>>,
    dynamic_state: Option<&Arc<arc_swap::ArcSwap<crate::dynamic_state::DynamicChassisState>>>,
) -> Response<Full<bytes::Bytes>>
where
    B: hyper::body::Body + Send + 'static,
    B::Data: Send,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    let body_bytes = match super::collect_limited_body(req.into_body(), super::MAX_ADMIN_BODY_BYTES).await {
        Ok(b) => b,
        Err(err_resp) => return err_resp,
    };
    let val: serde_json::Value = match serde_json::from_slice(&body_bytes) {
        Ok(v) => v,
        Err(e) => return error_response(StatusCode::BAD_REQUEST, "INVALID_JSON", &e.to_string()),
    };

    let roles: Vec<String> = val
        .get("roles")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|s| s.as_str().map(|x| x.trim().to_string())).filter(|s| !s.is_empty()).collect())
        .unwrap_or_default();
    let permissions: Vec<String> = val
        .get("permissions")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|s| s.as_str().map(|x| x.trim().to_string())).filter(|s| !s.is_empty()).collect())
        .unwrap_or_default();

    let auth_cfg = dynamic_state
        .map(|ds| ds.load().config.auth.clone())
        .unwrap_or_default();
    let app_opt = if app_id.is_empty() || app_id == "default" { None } else { Some(app_id) };
    let policy = auth_cfg.resolve_for_app(app_opt);

    if !policy.allowed_roles.is_empty() {
        for r in &roles {
            if !policy.allowed_roles.iter().any(|allowed| allowed == r) {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    "INVALID_ROLE",
                    &format!("Role '{}' is not in allowed_roles for app '{}'", r, policy.app_id),
                );
            }
        }
    }

    #[cfg(feature = "postgres")]
    {
        let Some(pool) = wasm_host.and_then(|h| h.default_pg_pool()) else {
            return error_response(StatusCode::SERVICE_UNAVAILABLE, "DATABASE_UNAVAILABLE", "PostgreSQL pool not configured");
        };
        match crate::auth_core::repo::upsert_user_roles(&pool, &policy.app_id, user_id, &roles, &permissions).await {
            Ok(()) => json_response(
                StatusCode::OK,
                serde_json::json!({
                    "status": "UPDATED",
                    "app_id": policy.app_id,
                    "user_id": user_id,
                    "roles": roles,
                    "permissions": permissions,
                })
                .to_string(),
            ),
            Err(e) => error_response(StatusCode::INTERNAL_SERVER_ERROR, "DATABASE_ERROR", &e.to_string()),
        }
    }
    #[cfg(not(feature = "postgres"))]
    {
        let _ = (user_id, wasm_host, roles, permissions);
        error_response(StatusCode::SERVICE_UNAVAILABLE, "POSTGRES_REQUIRED", "PostgreSQL feature required")
    }
}

/// Sanitized runtime diagnostics snapshot for troubleshooting external integrations
/// (mailer provider/keys, auth policies, broker, database, routes, and recent logs).
/// Protected by `is_admin_authorized` and NEVER exposes raw secrets or API keys.
pub fn handle_diagnostics(
    headers: &hyper::HeaderMap,
    query_string: Option<&str>,
    telemetry: &TelemetryClient,
    router: &arc_swap::ArcSwap<FluxRouter>,
    dynamic_state: Option<&Arc<arc_swap::ArcSwap<crate::dynamic_state::DynamicChassisState>>>,
) -> Response<Full<bytes::Bytes>> {
    if !is_admin_authorized(headers, query_string) {
        return json_response(
            StatusCode::UNAUTHORIZED,
            r#"{"error":"UNAUTHORIZED","message":"Valid admin token required (FLUX_ADMIN_TOKEN)"}"#,
        );
    }

    let routes = router.load().get_fluxcells_summary();

    let recent_logs: Vec<_> = telemetry
        .get_recent_logs()
        .into_iter()
        .rev()
        .take(25)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();

    let (config_source, debug_json, mailer_json, auth_json, broker_json, warnings) =
        if let Some(ds) = dynamic_state {
            let state = ds.load();
            let cfg = &state.config;
            let mut warns = state.mailer_registry.diagnose_all();
            if cfg.database.url.is_none() && cfg.databases.is_empty() {
                if cfg.fluxcells.get("authn").map(|c| c.enabled).unwrap_or(false) {
                    warns.push(
                        "[database] 'authn' fluxcell is enabled but no PostgreSQL database URL is configured (set DATABASE_URL or FLUX__DATABASE__URL).".to_string(),
                    );
                }
            }
            let mut auth_apps: Vec<&String> = cfg.auth.apps.keys().collect();
            auth_apps.sort();
            let auth_val = serde_json::json!({
                "signupMode": format!("{:?}", cfg.auth.signup_mode),
                "allowMagicLinkLogin": cfg.auth.allow_magic_link_login,
                "allowPasswordLogin": cfg.auth.allow_password_login,
                "magicLinkTtlSecs": cfg.auth.magic_link_ttl_secs,
                "allowedDomains": cfg.auth.allowed_domains,
                "apps": auth_apps,
            });
            let debug_val = serde_json::json!({
                "enabled": cfg.debug.enabled,
                "logStartupConfig": cfg.debug.startup_config_enabled(),
                "http": cfg.debug.http_enabled(),
                "broker": cfg.debug.broker_enabled(),
                "auth": cfg.debug.auth_enabled(),
                "mailer": cfg.debug.mailer_enabled(),
            });
            let broker_val = serde_json::json!({
                "method": cfg.broker.method,
                "addr": cfg.broker.addr,
                "stream": cfg.broker.stream,
                "consumerGroup": cfg.broker.consumer_group,
            });
            (
                state.config_path.clone(),
                debug_val,
                state.mailer_registry.to_sanitized_json(),
                auth_val,
                broker_val,
                warns,
            )
        } else {
            let m = crate::mailer::MailerConfig::from_env();
            let d = crate::config::DebugConfig::from_env();
            let warns = m.diagnose(None);
            (
                "env-only (no dynamic state)".to_string(),
                serde_json::json!({
                    "enabled": d.enabled,
                    "logStartupConfig": d.startup_config_enabled(),
                    "http": d.http_enabled(),
                    "broker": d.broker_enabled(),
                    "auth": d.auth_enabled(),
                    "mailer": d.mailer_enabled(),
                }),
                m.to_sanitized_json(),
                serde_json::Value::Null,
                serde_json::Value::Null,
                warns,
            )
        };

    let body = serde_json::json!({
        "workerId": telemetry.worker_id,
        "uptimeSeconds": telemetry.started_at.elapsed().as_secs(),
        "configSource": config_source,
        "debug": debug_json,
        "warnings": warnings,
        "mailer": mailer_json,
        "auth": auth_json,
        "broker": broker_json,
        "fluxcells": routes,
        "recentLogs": recent_logs,
    });
    json_response(StatusCode::OK, body.to_string())
}
