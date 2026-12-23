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

/// Parse the `[section.name]` header from a TOML line, ignoring trailing `#` comments.
fn parse_toml_section_header(line: &str) -> Option<String> {
    let trimmed = line.trim();
    if !trimmed.starts_with('[') || trimmed.starts_with("[[") {
        return None;
    }
    let without_comment = trimmed.split('#').next().unwrap_or(trimmed).trim();
    if without_comment.starts_with('[') && without_comment.ends_with(']') {
        let inner = without_comment[1..without_comment.len() - 1].trim();
        if !inner.is_empty() {
            return Some(inner.to_string());
        }
    }
    None
}

/// Restore any unchanged `"[REDACTED]"` or `***[REDACTED]` placeholders from `previous_raw`
/// before parsing and persisting an edited TOML document, preventing UI round-trips from
/// overwriting real secrets on disk with literal `[REDACTED]` strings.
pub fn restore_redacted_toml_secrets(incoming: &str, previous_raw: &str) -> Result<String, String> {
    use std::collections::HashMap;

    let mut orig_lines: HashMap<(String, String), String> = HashMap::new();
    let mut section = String::new();
    for line in previous_raw.lines() {
        if let Some(hdr) = parse_toml_section_header(line) {
            section = hdr.to_ascii_lowercase();
            continue;
        }
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((lhs, _)) = line.split_once('=') {
            let key = lhs.trim().to_ascii_lowercase();
            if !key.is_empty() {
                orig_lines.insert((section.clone(), key), line.to_string());
            }
        }
    }

    let mut out = Vec::new();
    let mut cur_section = String::new();
    for line in incoming.lines() {
        if let Some(hdr) = parse_toml_section_header(line) {
            cur_section = hdr.to_ascii_lowercase();
            out.push(line.to_string());
            continue;
        }
        let trimmed = line.trim_start();
        if !trimmed.is_empty() && !trimmed.starts_with('#') {
            if let Some((lhs, rhs)) = line.split_once('=') {
                if rhs.contains("[REDACTED]") {
                    let key = lhs.trim().to_ascii_lowercase();
                    if let Some(original) = orig_lines.get(&(cur_section.clone(), key.clone())) {
                        out.push(original.clone());
                        continue;
                    }
                    let qualified = if cur_section.is_empty() {
                        key
                    } else {
                        format!("{}.{}", cur_section, key)
                    };
                    return Err(format!(
                        "Refusing to persist placeholder '[REDACTED]' for '{}' (no prior secret value exists)",
                        qualified
                    ));
                }
            }
        }
        out.push(line.to_string());
    }

    let mut result = out.join("\n");
    if incoming.ends_with('\n') {
        result.push('\n');
    }
    Ok(result)
}

fn toml_quote(val: &str) -> String {
    serde_json::to_string(val).unwrap_or_else(|_| format!("\"{}\"", val.replace('"', "\\\"")))
}

fn render_service_toml_block(service_name: &str, cfg: &crate::config::ServiceConfig) -> String {
    let svc_type = match cfg.service_type {
        crate::config::ServiceType::Gql => "gql",
        crate::config::ServiceType::Rest => "rest",
    };
    let mut lines = vec![
        format!("[services.{}]", service_name),
        format!("url = {}", toml_quote(&cfg.url)),
        format!("service_type = {}", toml_quote(svc_type)),
    ];
    if cfg.timeout_ms != 10_000 {
        lines.push(format!("timeout_ms = {}", cfg.timeout_ms));
    }
    if let Some(ref p) = cfg.health_check_path {
        if !p.trim().is_empty() {
            lines.push(format!("health_check_path = {}", toml_quote(p.trim())));
        }
    }
    if let Some(ref q) = cfg.health_check_query {
        if !q.trim().is_empty() {
            lines.push(format!("health_check_query = {}", toml_quote(q.trim())));
        }
    }
    if let Some(ref env_name) = cfg.auth_token_env {
        if !env_name.trim().is_empty() {
            lines.push(format!("auth_token_env = {}", toml_quote(env_name.trim())));
        }
    }
    if cfg.allow_self_signed_certs {
        lines.push("allow_self_signed_certs = true".to_string());
    }
    if !cfg.headers.is_empty() {
        lines.push(String::new());
        lines.push(format!("[services.{}.headers]", service_name));
        let mut keys: Vec<&String> = cfg.headers.keys().collect();
        keys.sort();
        for k in keys {
            if let Some(v) = cfg.headers.get(k) {
                lines.push(format!("{} = {}", toml_quote(k), toml_quote(v)));
            }
        }
    }
    if let Some(ref cb) = cfg.circuit_breaker {
        lines.push(String::new());
        lines.push(format!("[services.{}.circuit_breaker]", service_name));
        lines.push(format!(
            "consecutive_failure_threshold = {}",
            cb.consecutive_failure_threshold
        ));
        lines.push(format!("cooloff_duration_ms = {}", cb.cooloff_duration_ms));
    }
    lines.join("\n")
}

/// Surgically replaces or appends `[services.<service_name>]` (and its subtables) in raw TOML,
/// preserving all unrelated sections, comments, and unredacted secrets.
pub fn upsert_service_in_toml(
    raw_toml: &str,
    service_name: &str,
    cfg: &crate::config::ServiceConfig,
) -> String {
    let target_header = format!("services.{}", service_name);
    let target_sub_prefix = format!("services.{}.", service_name);
    let rendered = render_service_toml_block(service_name, cfg);

    let mut out: Vec<String> = Vec::new();
    let mut skipping = false;
    let mut replaced = false;

    for line in raw_toml.lines() {
        if let Some(hdr) = parse_toml_section_header(line) {
            let is_target = hdr == target_header || hdr.starts_with(&target_sub_prefix);
            if is_target {
                if !replaced {
                    out.push(rendered.clone());
                    replaced = true;
                }
                skipping = true;
                continue;
            } else {
                if skipping {
                    if !out.last().map(|l| l.is_empty()).unwrap_or(true) {
                        out.push(String::new());
                    }
                    skipping = false;
                }
            }
        }
        if !skipping {
            out.push(line.to_string());
        }
    }

    if !replaced {
        while out.last().map(|l| l.trim().is_empty()).unwrap_or(false) {
            out.pop();
        }
        if !out.is_empty() {
            out.push(String::new());
        }
        out.push(rendered);
    }

    let mut result = out.join("\n");
    if !result.ends_with('\n') {
        result.push('\n');
    }
    result
}

/// Normalize a TOML table header to a granular section key:
/// - `services.<name>` and `services.<name>.*` map to `services.<name>`
/// - Other tables map to their top-level section (e.g. `mailer.apps.foo` -> `mailer`)
fn canonical_section_key(header: &str) -> String {
    let parts: Vec<&str> = header.split('.').map(str::trim).filter(|s| !s.is_empty()).collect();
    if parts.len() >= 2 && parts[0] == "services" {
        format!("services.{}", parts[1])
    } else if let Some(first) = parts.first() {
        (*first).to_string()
    } else {
        String::new()
    }
}

fn header_matches_section(header: &str, section: &str) -> bool {
    header == section || header.starts_with(&format!("{}.", section))
}

/// Extract `[<section>]` and any subtables `[<section>.*]` from raw TOML.
pub fn extract_toml_section(raw_toml: &str, section: &str) -> Option<String> {
    let mut out = Vec::new();
    let mut capturing = false;

    for line in raw_toml.lines() {
        if let Some(hdr) = parse_toml_section_header(line) {
            capturing = header_matches_section(&hdr, section);
        }
        if capturing {
            out.push(line.to_string());
        }
    }

    while out.last().map(|l| l.trim().is_empty()).unwrap_or(false) {
        out.pop();
    }
    if out.is_empty() {
        None
    } else {
        Some(out.join("\n"))
    }
}

/// Replace or remove `[<section>]` (and subtables `[<section>.*]`) in raw TOML.
pub fn replace_or_remove_toml_section(
    raw_toml: &str,
    section: &str,
    replacement: Option<&str>,
) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut skipping = false;
    let mut inserted = false;

    for line in raw_toml.lines() {
        if let Some(hdr) = parse_toml_section_header(line) {
            if header_matches_section(&hdr, section) {
                if !inserted {
                    if let Some(rep) = replacement {
                        out.push(rep.to_string());
                    }
                    inserted = true;
                }
                skipping = true;
                continue;
            } else if skipping {
                if !out.last().map(|l| l.is_empty()).unwrap_or(true) {
                    out.push(String::new());
                }
                skipping = false;
            }
        }
        if !skipping {
            out.push(line.to_string());
        }
    }

    if !inserted {
        if let Some(rep) = replacement {
            while out.last().map(|l| l.trim().is_empty()).unwrap_or(false) {
                out.pop();
            }
            if !out.is_empty() {
                out.push(String::new());
            }
            out.push(rep.to_string());
        }
    }

    let mut result = out.join("\n");
    if !result.ends_with('\n') && !result.is_empty() {
        result.push('\n');
    }
    result
}

/// Computes which granular TOML sections (`services.<name>`, `mailer`, `debug`, `root`, etc.)
/// differ between `active_toml` and `seed_toml`, ignoring comments and blank lines.
pub fn compute_overridden_sections(active_toml: &str, seed_toml: &str) -> Vec<String> {
    use std::collections::{BTreeMap, BTreeSet};

    let collect = |raw: &str| -> BTreeMap<String, Vec<String>> {
        let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut cur_key = "root".to_string();
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if let Some(hdr) = parse_toml_section_header(trimmed) {
                cur_key = canonical_section_key(&hdr);
                map.entry(cur_key.clone()).or_default().push(format!("[{}]", hdr));
            } else {
                map.entry(cur_key.clone()).or_default().push(trimmed.to_string());
            }
        }
        map
    };

    let active_map = collect(active_toml);
    let seed_map = collect(seed_toml);

    let mut keys: BTreeSet<&String> = BTreeSet::new();
    keys.extend(active_map.keys());
    keys.extend(seed_map.keys());

    keys.into_iter()
        .filter(|k| active_map.get(*k) != seed_map.get(*k))
        .cloned()
        .collect()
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
        let overridden_sections = if state.using_override {
            compute_overridden_sections(state.raw_config.as_str(), state.seed_raw_config.as_str())
        } else {
            Vec::new()
        };
        let tier = if state.using_override {
            "local_override"
        } else if state.shared_store.is_some() {
            "shared"
        } else if !state.seed_config_path.is_empty()
            && state.seed_config_path != "built-in default (in-memory)"
        {
            "seed"
        } else {
            "default"
        };
        if let Some(obj) = sanitized.as_object_mut() {
            obj.insert("backend".to_string(), serde_json::json!(state.local_store.backend_name()));
            obj.insert("descriptor".to_string(), serde_json::json!(state.local_store.descriptor()));
            obj.insert("persistent".to_string(), serde_json::json!(state.local_store.is_persistent()));
            obj.insert("version".to_string(), serde_json::json!(state.version));
            obj.insert("updated_at_epoch_ms".to_string(), serde_json::json!(state.updated_at_epoch_ms));
            obj.insert("hash".to_string(), serde_json::json!(state.config_hash));
            obj.insert("content".to_string(), serde_json::json!(redacted_raw));
            obj.insert("sourcePath".to_string(), serde_json::json!(state.config_path));
            obj.insert("seedPath".to_string(), serde_json::json!(state.seed_config_path));
            obj.insert("using_override".to_string(), serde_json::json!(state.using_override));
            obj.insert("overridden_sections".to_string(), serde_json::json!(overridden_sections));
            obj.insert("tier".to_string(), serde_json::json!(tier));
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

    let current_state = ds.load();
    let effective_content = match restore_redacted_toml_secrets(&content, current_state.raw_config.as_str()) {
        Ok(c) => c,
        Err(msg) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                serde_json::json!({
                    "error": "RedactedSecretConflict",
                    "message": msg
                }).to_string(),
            );
        }
    };

    let parsed_cfg = match crate::config::FluxConfig::from_tiered_toml(Some(&effective_content)) {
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

    let target_descriptor = current_state.local_store.descriptor();
    let target_path = current_state
        .local_store
        .file_path()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|| target_descriptor.clone());
    let is_separate_override = current_state
        .local_store
        .file_path()
        .map(|p| p != std::path::Path::new(&current_state.seed_config_path))
        .unwrap_or(true);

    // Persist via pluggable PersistentConfigStore (defaults to /data/spectra-flux.toml when
    // seed /etc/spectraflux/spectra-flux.toml is mounted read-only).
    let (persisted, persist_warning) = match current_state.local_store.save_config(&effective_content).await {
        Ok(()) if current_state.local_store.is_persistent() => {
            log::info!(
                "Admin Control Plane: Persisted configuration via {} ('{}')",
                current_state.local_store.backend_name(),
                target_descriptor
            );
            (true, None)
        }
        Ok(()) => {
            let warn_msg = format!(
                "Applied in memory (hot-reloaded), using ephemeral store '{}'. Mount a writable /data volume or configure FLUX_CONFIG_STORE to persist across restarts.",
                target_descriptor
            );
            (false, Some(warn_msg))
        }
        Err(e) if reload => {
            let warn_msg = format!(
                "Applied in memory (hot-reloaded), but '{}' could not be written ({}). Mount a writable /data volume or update your mounted config file to persist across restarts.",
                target_descriptor, e
            );
            log::warn!("Admin Control Plane: {}", warn_msg);
            (false, Some(warn_msg))
        }
        Err(e) => {
            log::error!("Failed to persist configuration to '{}': {}", target_descriptor, e);
            return json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                serde_json::json!({
                    "error": "Storage Error",
                    "message": format!("Failed to persist configuration to '{}': {}", target_descriptor, e)
                }).to_string(),
            );
        }
    };

    let overridden_sections = if is_separate_override {
        compute_overridden_sections(&effective_content, current_state.seed_raw_config.as_str())
    } else {
        Vec::new()
    };
    let next_using_override = is_separate_override && !overridden_sections.is_empty();

    let (version, hash, updated_at) = if reload {
        let new_version = current_state.version + 1;
        let new_state = crate::dynamic_state::DynamicChassisState::new(
            parsed_cfg,
            effective_content,
            target_path.clone(),
            new_version,
        )
        .with_broker_registry(current_state.broker_registry.clone())
        .with_config_stores(
            current_state.seed_config_path.clone(),
            current_state.seed_raw_config.clone(),
            next_using_override,
            current_state.local_store.clone(),
            current_state.shared_store.clone(),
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
            "persisted": persisted,
            "backend": current_state.local_store.backend_name(),
            "descriptor": target_descriptor,
            "sourcePath": target_path,
            "using_override": next_using_override,
            "overridden_sections": overridden_sections,
            "persist_warning": persist_warning,
            "message": if reload && persisted {
                format!("Configuration saved to '{}' and runtime hot-reloaded successfully", target_path)
            } else if reload {
                "Configuration hot-reloaded in memory (no writable config store)".to_string()
            } else {
                format!("Configuration saved to '{}' (hot-reload skipped)", target_path)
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

    // Refresh Tier 3 seed/shared TOML
    let seed_file_raw = if !current_state.seed_config_path.is_empty()
        && current_state.seed_config_path != "built-in default (in-memory)"
        && std::path::Path::new(&current_state.seed_config_path).exists()
    {
        std::fs::read_to_string(&current_state.seed_config_path).ok()
    } else {
        None
    };
    let shared_raw = if let Some(ref shared) = current_state.shared_store {
        shared.load_config().await.ok().flatten().filter(|s| !s.trim().is_empty())
    } else {
        None
    };
    let tier3_raw = shared_raw
        .or(seed_file_raw)
        .unwrap_or_else(|| current_state.seed_raw_config.as_ref().clone());

    let is_separate_override = current_state
        .local_store
        .file_path()
        .map(|p| p != std::path::Path::new(&current_state.seed_config_path))
        .unwrap_or(true);

    let local_raw = match current_state.local_store.load_config().await {
        Ok(opt) => opt.filter(|s| !s.trim().is_empty()),
        Err(e) => {
            return json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                serde_json::json!({
                    "error": "Read Error",
                    "message": format!("Failed to read config store '{}': {}", current_state.local_store.descriptor(), e)
                }).to_string(),
            );
        }
    };

    let (content, target_path, next_using_override) = if is_separate_override {
        if let Some(local_toml) = local_raw {
            let p = current_state
                .local_store
                .file_path()
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_else(|| current_state.local_store.descriptor());
            (local_toml, p, true)
        } else {
            (tier3_raw.clone(), current_state.seed_config_path.clone(), false)
        }
    } else if let Some(local_toml) = local_raw {
        (local_toml, current_state.seed_config_path.clone(), false)
    } else {
        return json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            serde_json::json!({
                "error": "Read Error",
                "message": format!("Configuration file '{}' not found on disk", current_state.seed_config_path)
            }).to_string(),
        );
    };

    let parsed_cfg = match crate::config::FluxConfig::from_tiered_toml(Some(&content)) {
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
        target_path.clone(),
        new_version,
    )
    .with_broker_registry(current_state.broker_registry.clone())
    .with_config_stores(
        current_state.seed_config_path.clone(),
        Arc::new(tier3_raw),
        next_using_override,
        current_state.local_store.clone(),
        current_state.shared_store.clone(),
    );
    let v = new_state.version;
    let h = new_state.config_hash.clone();
    let u = new_state.updated_at_epoch_ms;
    ds.store(Arc::new(new_state));
    telemetry.record_log("INFO", &format!("Admin: Hot-reloaded configuration from '{}' to revision #{}", target_path, v), None);
    log::info!("Admin: Hot-reloaded configuration from '{}' to revision #{}", target_path, v);

    json_response(
        StatusCode::OK,
        serde_json::json!({
            "success": true,
            "version": v,
            "hash": h,
            "updated_at_epoch_ms": u,
            "reloaded": true,
            "sourcePath": target_path,
            "using_override": next_using_override,
            "message": format!("Configuration reloaded from '{}' and applied successfully", target_path)
        }).to_string(),
    )
}

#[derive(serde::Deserialize, Default)]
struct ConfigResetRequest {
    #[serde(default)]
    section: Option<String>,
}

/// `POST /admin/api/v1/config/reset` — resets either a single section (e.g. `services.busbar`,
/// `mailer`, `debug`) or the entire local Tier 4 override back to Tier 3 (seed / shared store).
pub async fn handle_config_reset<B>(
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
    let reset_req: ConfigResetRequest = if body_bytes.is_empty() {
        ConfigResetRequest::default()
    } else {
        serde_json::from_slice(&body_bytes).unwrap_or_default()
    };

    let current_state = ds.load();
    let seed_raw = current_state.seed_raw_config.as_ref().clone();
    let is_separate_override = current_state
        .local_store
        .file_path()
        .map(|p| p != std::path::Path::new(&current_state.seed_config_path))
        .unwrap_or(true);

    let section_opt = reset_req
        .section
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && s != "all");

    let (next_toml, next_using_override, next_path) = if let Some(ref sec) = section_opt {
        let seed_section = extract_toml_section(&seed_raw, sec);
        let merged = replace_or_remove_toml_section(
            current_state.raw_config.as_str(),
            sec,
            seed_section.as_deref(),
        );
        let remaining = compute_overridden_sections(&merged, &seed_raw);
        if remaining.is_empty() && is_separate_override {
            let _ = current_state.local_store.clear_config().await;
            (seed_raw.clone(), false, current_state.seed_config_path.clone())
        } else {
            let _ = current_state.local_store.save_config(&merged).await;
            let p = current_state
                .local_store
                .file_path()
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_else(|| current_state.local_store.descriptor());
            (merged, is_separate_override && !remaining.is_empty(), p)
        }
    } else {
        if is_separate_override {
            let _ = current_state.local_store.clear_config().await;
        }
        (seed_raw.clone(), false, current_state.seed_config_path.clone())
    };

    let parsed_cfg = match crate::config::FluxConfig::from_tiered_toml(Some(&next_toml)) {
        Ok(cfg) => cfg,
        Err(e) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                serde_json::json!({
                    "error": "InvalidConfiguration",
                    "message": format!("Reset configuration failed validation: {}", e)
                }).to_string(),
            );
        }
    };

    let overridden_sections = if next_using_override {
        compute_overridden_sections(&next_toml, &seed_raw)
    } else {
        Vec::new()
    };

    let new_version = current_state.version + 1;
    let new_state = Arc::new(
        crate::dynamic_state::DynamicChassisState::new(
            parsed_cfg,
            next_toml,
            next_path.clone(),
            new_version,
        )
        .with_broker_registry(current_state.broker_registry.clone())
        .with_config_stores(
            current_state.seed_config_path.clone(),
            current_state.seed_raw_config.clone(),
            next_using_override,
            current_state.local_store.clone(),
            current_state.shared_store.clone(),
        ),
    );
    let v = new_state.version;
    let h = new_state.config_hash.clone();
    let new_registry = new_state.service_registry.clone();
    ds.store(new_state);

    let health = if let Some(svc_name) = section_opt.as_deref().and_then(|s| s.strip_prefix("services.")) {
        new_registry.check_service_health(svc_name).await
    } else {
        None
    };

    telemetry.record_log(
        "INFO",
        &format!(
            "Admin: Reset config ({}) to seed at revision #{}",
            section_opt.as_deref().unwrap_or("all"),
            v
        ),
        None,
    );

    json_response(
        StatusCode::OK,
        serde_json::json!({
            "success": true,
            "version": v,
            "hash": h,
            "reloaded": true,
            "section": section_opt,
            "sourcePath": next_path,
            "using_override": next_using_override,
            "overridden_sections": overridden_sections,
            "health": health,
            "message": match section_opt {
                Some(ref s) => format!("Reset [{}] back to seed configuration", s),
                None => format!("Reset all local overrides back to seed '{}'", current_state.seed_config_path),
            }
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

#[derive(serde::Deserialize)]
struct ServiceUpsertRequest {
    url: String,
    #[serde(default)]
    service_type: crate::config::ServiceType,
    #[serde(default)]
    timeout_ms: Option<u64>,
    #[serde(default)]
    headers: Option<std::collections::HashMap<String, String>>,
    #[serde(default)]
    auth_token_env: Option<String>,
    #[serde(default)]
    circuit_breaker: Option<crate::config::ServiceCircuitBreakerConfig>,
    #[serde(default)]
    health_check_path: Option<String>,
    #[serde(default)]
    health_check_query: Option<String>,
    #[serde(
        default,
        alias = "danger_accept_invalid_certs",
        alias = "insecure_skip_verify"
    )]
    allow_self_signed_certs: Option<bool>,
}

/// `PUT /admin/api/v1/services/:name` — surgically upsert `[services.<name>]` in config,
/// persist to disk, hot-reload `ServiceRegistry`, and immediately re-probe the service.
pub async fn handle_service_upsert<B>(
    req: Request<B>,
    query_string: Option<&str>,
    service_name: &str,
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

    if service_name.is_empty()
        || !service_name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return json_response(
            StatusCode::BAD_REQUEST,
            serde_json::json!({
                "error": "InvalidServiceName",
                "message": format!("Invalid service name '{}': use only ASCII letters, digits, '-' or '_'", service_name)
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

    let payload: ServiceUpsertRequest = match serde_json::from_slice(&body_bytes) {
        Ok(p) => p,
        Err(e) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                serde_json::json!({
                    "error": "InvalidPayload",
                    "message": format!("Invalid JSON service configuration: {}", e)
                }).to_string(),
            );
        }
    };

    let trimmed_url = payload.url.trim().to_string();
    if trimmed_url.is_empty()
        || !(trimmed_url.starts_with("http://") || trimmed_url.starts_with("https://"))
    {
        return json_response(
            StatusCode::BAD_REQUEST,
            serde_json::json!({
                "error": "InvalidServiceUrl",
                "message": "Service URL must be a non-empty http:// or https:// URL"
            }).to_string(),
        );
    }

    let current_state = ds.load();
    let existing = current_state.config.services.get(service_name);

    let clean_opt = |opt: Option<String>| -> Option<String> {
        opt.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
    };

    let next_cfg = crate::config::ServiceConfig {
        url: trimmed_url,
        service_type: payload.service_type,
        timeout_ms: payload
            .timeout_ms
            .filter(|&v| v >= 10)
            .unwrap_or_else(|| existing.map(|e| e.timeout_ms).unwrap_or(10_000)),
        headers: payload
            .headers
            .unwrap_or_else(|| existing.map(|e| e.headers.clone()).unwrap_or_default()),
        auth_token_env: clean_opt(payload.auth_token_env),
        circuit_breaker: payload
            .circuit_breaker
            .or_else(|| existing.and_then(|e| e.circuit_breaker.clone())),
        health_check_path: clean_opt(payload.health_check_path),
        health_check_query: clean_opt(payload.health_check_query),
        allow_self_signed_certs: payload
            .allow_self_signed_certs
            .unwrap_or_else(|| existing.map(|e| e.allow_self_signed_certs).unwrap_or(false)),
    };

    let updated_toml = upsert_service_in_toml(
        current_state.raw_config.as_str(),
        service_name,
        &next_cfg,
    );

    let parsed_cfg = match crate::config::FluxConfig::from_tiered_toml(Some(&updated_toml)) {
        Ok(cfg) => cfg,
        Err(e) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                serde_json::json!({
                    "error": "InvalidConfiguration",
                    "message": format!("Resulting configuration is invalid: {}", e)
                }).to_string(),
            );
        }
    };

    let target_descriptor = current_state.local_store.descriptor();
    let target_path = current_state
        .local_store
        .file_path()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|| target_descriptor.clone());
    let is_separate_override = current_state
        .local_store
        .file_path()
        .map(|p| p != std::path::Path::new(&current_state.seed_config_path))
        .unwrap_or(true);

    let (persisted, persist_warning) = match current_state.local_store.save_config(&updated_toml).await {
        Ok(()) if current_state.local_store.is_persistent() => (true, None),
        Ok(()) => {
            let warn_msg = format!(
                "Hot-reloaded [services.{}] in memory using ephemeral store '{}'. Mount a writable /data volume or set FLUX_CONFIG_STORE to persist across restarts.",
                service_name, target_descriptor
            );
            (false, Some(warn_msg))
        }
        Err(e) => {
            let warn_msg = format!(
                "Hot-reloaded [services.{}] in memory, but '{}' could not be written ({}). Mount a writable /data volume to persist across restarts.",
                service_name, target_descriptor, e
            );
            log::warn!("Admin Control Plane: {}", warn_msg);
            (false, Some(warn_msg))
        }
    };

    let overridden_sections = if is_separate_override {
        compute_overridden_sections(&updated_toml, current_state.seed_raw_config.as_str())
    } else {
        Vec::new()
    };
    let next_using_override = is_separate_override && !overridden_sections.is_empty();

    let new_version = current_state.version + 1;
    let new_state = Arc::new(
        crate::dynamic_state::DynamicChassisState::new(
            parsed_cfg,
            updated_toml,
            target_path.clone(),
            new_version,
        )
        .with_broker_registry(current_state.broker_registry.clone())
        .with_config_stores(
            current_state.seed_config_path.clone(),
            current_state.seed_raw_config.clone(),
            next_using_override,
            current_state.local_store.clone(),
            current_state.shared_store.clone(),
        ),
    );
    let version = new_state.version;
    let hash = new_state.config_hash.clone();
    let updated_at = new_state.updated_at_epoch_ms;
    let new_registry = new_state.service_registry.clone();
    ds.store(new_state);

    telemetry.record_log(
        "INFO",
        &format!(
            "Admin: Updated service '{}' and hot-reloaded configuration to revision #{}",
            service_name, version
        ),
        None,
    );

    let health = new_registry.check_service_health(service_name).await;

    json_response(
        StatusCode::OK,
        serde_json::json!({
            "success": true,
            "service": service_name,
            "version": version,
            "hash": hash,
            "updated_at_epoch_ms": updated_at,
            "reloaded": true,
            "persisted": persisted,
            "backend": current_state.local_store.backend_name(),
            "descriptor": target_descriptor,
            "sourcePath": target_path,
            "using_override": next_using_override,
            "overridden_sections": overridden_sections,
            "persist_warning": persist_warning,
            "health": health,
            "message": if persisted {
                format!("Service '{}' saved to '{}' and hot-reloaded successfully", service_name, target_path)
            } else {
                format!("Service '{}' hot-reloaded in memory (no writable config store)", service_name)
            },
        }).to_string(),
    )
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_restore_redacted_toml_secrets_preserves_original_values() {
        let original = r#"
port = 3001

[database]
url = "postgresql://admin:super_secret_pw@db.internal:5432/app"

[mailer]
provider = "resend"
api_key = "re_live_123456"
from_email = "noreply@example.com"
"#;
        let redacted = redact_toml_secrets(original);
        assert!(redacted.contains("[REDACTED]"));
        assert!(!redacted.contains("super_secret_pw"));
        assert!(!redacted.contains("re_live_123456"));

        let edited = redacted.replace("port = 3001", "port = 3002");
        let restored = restore_redacted_toml_secrets(&edited, original)
            .expect("should restore redacted secrets");
        assert!(restored.contains("port = 3002"));
        assert!(restored.contains("super_secret_pw"));
        assert!(restored.contains("re_live_123456"));
        assert!(!restored.contains("[REDACTED]"));
    }

    #[test]
    fn test_restore_redacted_toml_secrets_rejects_unknown_placeholder() {
        let original = "port = 3001\n";
        let incoming = "port = 3001\n[mailer]\napi_key = \"[REDACTED]\"\n";
        assert!(restore_redacted_toml_secrets(incoming, original).is_err());
    }

    #[test]
    fn test_upsert_service_in_toml_replaces_existing_and_preserves_comments() {
        let initial = r#"# Top comment
port = 3001

[services.spectragql]
url = "http://127.0.0.1:8000/graphql"
service_type = "rest"
health_check_path = "/healthz"

[mailer]
provider = "console"
"#;
        let cfg = crate::config::ServiceConfig {
            url: "http://127.0.0.1:8000/graphql".to_string(),
            service_type: crate::config::ServiceType::Gql,
            timeout_ms: 5000,
            headers: std::collections::HashMap::new(),
            auth_token_env: None,
            circuit_breaker: None,
            health_check_path: None,
            health_check_query: Some("{ __typename }".to_string()),
            allow_self_signed_certs: true,
        };
        let updated = upsert_service_in_toml(initial, "spectragql", &cfg);
        assert!(updated.contains("# Top comment"));
        assert!(updated.contains("[mailer]"));
        assert!(updated.contains("service_type = \"gql\""));
        assert!(updated.contains("allow_self_signed_certs = true"));
        assert!(!updated.contains("health_check_path"));

        let parsed = crate::config::FluxConfig::from_toml_str(&updated)
            .expect("updated TOML should parse");
        let svc = parsed.services.get("spectragql").expect("service present");
        assert_eq!(svc.service_type, crate::config::ServiceType::Gql);
        assert_eq!(svc.timeout_ms, 5000);
        assert!(svc.allow_self_signed_certs);
    }

    #[test]
    fn test_upsert_service_in_toml_appends_new_service() {
        let initial = "port = 3001\n";
        let cfg = crate::config::ServiceConfig {
            url: "https://api.example.com".to_string(),
            service_type: crate::config::ServiceType::Rest,
            ..Default::default()
        };
        let updated = upsert_service_in_toml(initial, "billing", &cfg);
        assert!(updated.contains("[services.billing]"));
        let parsed = crate::config::FluxConfig::from_toml_str(&updated)
            .expect("appended TOML should parse");
        assert!(parsed.services.contains_key("billing"));
    }

    #[test]
    fn test_compute_overridden_sections_and_per_section_reset() {
        let seed = r#"
port = 8081

[services.busbar]
url = "http://busbar:8000/graphql"
service_type = "rest"
health_check_path = "/healthz"

[mailer]
provider = "console"
"#;
        let active = r#"
port = 8081

[services.busbar]
url = "http://busbar:8000/graphql"
service_type = "gql"

[mailer]
provider = "resend"
"#;
        let diffs = compute_overridden_sections(active, seed);
        assert_eq!(diffs, vec!["mailer".to_string(), "services.busbar".to_string()]);

        // Reset ONLY services.busbar -> mailer stays overridden, busbar reverts to seed
        let seed_busbar = extract_toml_section(seed, "services.busbar");
        let after_reset = replace_or_remove_toml_section(active, "services.busbar", seed_busbar.as_deref());
        let remaining = compute_overridden_sections(&after_reset, seed);
        assert_eq!(remaining, vec!["mailer".to_string()]);
        assert!(after_reset.contains("health_check_path = \"/healthz\""));
        assert!(after_reset.contains("provider = \"resend\""));
    }
}
