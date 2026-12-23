use super::json_response;
use crate::http::{FluxRouter, FluxcellHttpDispatcher, RouterError};
use crate::telemetry::{DomainTraceStorage, TelemetryClient};
use http_body_util::Full;
use hyper::{Request, Response, StatusCode};
use std::sync::Arc;

pub async fn handle_fluxcell_dispatch<B>(
    req: Request<B>,
    path: &str,
    query_string: Option<&str>,
    method: &str,
    router: &arc_swap::ArcSwap<FluxRouter>,
    telemetry: &TelemetryClient,
    dispatcher: &dyn FluxcellHttpDispatcher,
    trace_storage: Option<&Arc<DomainTraceStorage>>,
    debug_http: bool,
) -> Response<Full<bytes::Bytes>>
where
    B: hyper::body::Body + Send + 'static,
    B::Data: Send,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    let start_instant = std::time::Instant::now();
    let started_at = chrono::Utc::now().to_rfc3339();

    // 1. Collect headers & body
    let headers: Vec<(String, String)> = req
        .headers()
        .iter()
        .filter_map(|(k, v)| v.to_str().ok().map(|val| (k.as_str().to_string(), val.to_string())))
        .collect();

    // V1 Mitigation & Detection: verify gateway edge attestation or flag unattested x-user-* headers
    let find_hdr = |name: &str| -> String {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    };
    let has_identity_hdr = !find_hdr("x-user-id").is_empty()
        || !find_hdr("x-tenant-id").is_empty()
        || !find_hdr("x-user-roles").is_empty();
    let require_attestation = std::env::var("FLUX_REQUIRE_ATTESTATION")
        .ok()
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false);
    if has_identity_hdr {
        if require_attestation {
            if let Ok(secret) = std::env::var("SPECTRA_ATTESTATION_SECRET") {
                if !secret.trim().is_empty() {
                    let att_hdr = find_hdr("x-spectra-attestation");
                    if let Err(reason) = crate::auth_core::detections::verify_edge_attestation(
                        secret.as_bytes(),
                        &att_hdr,
                        &find_hdr("x-spectra-request-id"),
                        &find_hdr("x-user-id"),
                        &find_hdr("x-tenant-id"),
                        &find_hdr("x-user-roles"),
                        &find_hdr("x-spectra-app"),
                        60,
                    ) {
                        crate::auth_core::detections::FluxSecurityDetections::global()
                            .record_unattested_gateway_headers(path, &reason);
                        let env = crate::error_codes::FLUX_SEC_0001
                            .envelope(format!("Invalid or missing X-Spectra-Attestation: {}", reason))
                            .with_context(serde_json::json!({ "path": path, "reason": reason }));
                        return super::diagnostic_response(env);
                    }
                }
            }
        } else if find_hdr("x-spectra-request-id").is_empty() {
            crate::auth_core::detections::FluxSecurityDetections::global()
                .record_unattested_gateway_headers(
                    path,
                    "x-user-* headers arrived without x-spectra-request-id (possible gateway bypass)",
                );
        }
    }

    let body_bytes = match super::collect_limited_body(req.into_body(), super::MAX_DISPATCH_BODY_BYTES).await {
        Ok(b) => b.to_vec(),
        Err(err_resp) => return err_resp,
    };

    let payload_val: serde_json::Value =
        serde_json::from_slice(&body_bytes).unwrap_or(serde_json::Value::Null);

    let command_id = headers
        .iter()
        .find(|(k, _)| {
            k.eq_ignore_ascii_case("x-command-id")
                || k.eq_ignore_ascii_case("x-spectra-request-id")
                || k.eq_ignore_ascii_case("x-request-id")
                || k.eq_ignore_ascii_case("idempotency-key")
        })
        .map(|(_, v)| v.clone())
        .or_else(|| {
            payload_val
                .get("commandId")
                .or_else(|| payload_val.get("command_id"))
                .or_else(|| payload_val.get("requestId"))
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
        })
        .unwrap_or_else(|| uuid::Uuid::now_v7().to_string());

    let hlc = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("x-spectra-hlc") || k.eq_ignore_ascii_case("x-hlc"))
        .map(|(_, v)| v.clone())
        .or_else(|| {
            payload_val
                .get("hlc")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
        })
        .unwrap_or_else(|| {
            format!(
                "{}.000001",
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis()
            )
        });
    let trace_id_resp = command_id.clone();
    let hlc_resp = hlc.clone();

    let operation_name = payload_val
        .get("operationName")
        .or_else(|| payload_val.get("operation_name"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .unwrap_or_else(|| format!("{} {}", method, path));

    // 2. Lock-free lookup in FluxRouter
    let (fluxcell_name, relative_path_matched) = {
        let router_guard = router.load();
        match router_guard.lookup(method, path) {
            Ok(m) => (m.fluxcell_name.to_string(), m.matched_relative_path),
            Err(RouterError::NotFound { .. }) => {
                let duration_ms = start_instant.elapsed().as_secs_f64() * 1000.0;
                let completed_at = chrono::Utc::now().to_rfc3339();
                telemetry.increment_error();
                if debug_http {
                    log::info!(
                        "[DEBUG:http] {} '{}' -> 404 NOT_FOUND ({:.2}ms)",
                        method,
                        path,
                        duration_ms
                    );
                }
                telemetry.record_log(
                    "WARN",
                    &format!("HTTP {} '{}' -> 404 NOT_FOUND: No fluxcell route matches request", method, path),
                    Some(hlc.clone()),
                );

                if let Some(store) = trace_storage {
                    let trace = crate::telemetry::DomainOperationTrace {
                        command_id,
                        hlc,
                        topic: format!("http:{}", path),
                        operation_name,
                        ingress: "HTTP".to_string(),
                        worker_id: "chassis-http".to_string(),
                        status: "failed".to_string(),
                        total_duration_ms: duration_ms,
                        started_at: started_at.clone(),
                        completed_at,
                        initial_input: payload_val,
                        steps: vec![crate::telemetry::FluxcellStepSpan {
                            fluxcell_name: "router".to_string(),
                            topic: format!("http:{}", path),
                            function_name: "route_lookup".to_string(),
                            start_time: started_at.clone(),
                            duration_ms,
                            status: "error".to_string(),
                            input_preview: None,
                            output_preview: None,
                            error: Some("404 NOT_FOUND: No fluxcell route matches request".to_string()),
                            host_calls: Vec::new(),
                        }],
                        terminal_output: None,
                        error: Some("404 NOT_FOUND: No fluxcell route matches request".to_string()),
                    };
                    let store_clone = (*store).clone();
                    tokio::spawn(async move {
                        let _ = store_clone.record_trace(&trace).await;
                    });
                }

                let env = crate::error_codes::FLUX_REQ_0001
                    .envelope("No fluxcell route matches request")
                    .with_http_status(404)
                    .with_trace_id(&trace_id_resp)
                    .with_hlc(&hlc_resp)
                    .with_context(serde_json::json!({ "method": method, "path": path }));
                return super::json_response_with_trace(
                    StatusCode::NOT_FOUND,
                    env.to_json().to_string(),
                    &trace_id_resp,
                    Some(&hlc_resp),
                );
            }
            Err(RouterError::MethodNotAllowed { allowed, .. }) => {
                let allow_header = allowed.join(", ");
                let duration_ms = start_instant.elapsed().as_secs_f64() * 1000.0;
                let completed_at = chrono::Utc::now().to_rfc3339();
                telemetry.increment_error();

                if let Some(store) = trace_storage {
                    let trace = crate::telemetry::DomainOperationTrace {
                        command_id,
                        hlc,
                        topic: format!("http:{}", path),
                        operation_name,
                        ingress: "HTTP".to_string(),
                        worker_id: "chassis-http".to_string(),
                        status: "failed".to_string(),
                        total_duration_ms: duration_ms,
                        started_at: started_at.clone(),
                        completed_at,
                        initial_input: payload_val,
                        steps: vec![crate::telemetry::FluxcellStepSpan {
                            fluxcell_name: "router".to_string(),
                            topic: format!("http:{}", path),
                            function_name: "route_lookup".to_string(),
                            start_time: started_at,
                            duration_ms,
                            status: "error".to_string(),
                            input_preview: None,
                            output_preview: None,
                            error: Some(format!("405 METHOD_NOT_ALLOWED: Allowed: {}", allow_header)),
                            host_calls: Vec::new(),
                        }],
                        terminal_output: None,
                        error: Some(format!("405 METHOD_NOT_ALLOWED: Allowed: {}", allow_header)),
                    };
                    let store_clone = (*store).clone();
                    tokio::spawn(async move {
                        let _ = store_clone.record_trace(&trace).await;
                    });
                }

                let env = crate::error_codes::FLUX_REQ_0001
                    .envelope(format!("Method '{}' is not allowed for path '{}'", method, path))
                    .with_http_status(405)
                    .with_trace_id(&trace_id_resp)
                    .with_hlc(&hlc_resp)
                    .with_context(serde_json::json!({ "method": method, "path": path, "allow": allow_header }));
                return Response::builder()
                    .status(StatusCode::METHOD_NOT_ALLOWED)
                    .header("Content-Type", "application/json")
                    .header("Allow", allow_header)
                    .header(
                        crate::error_codes::HEADER_DIAGNOSTIC_SCHEMA,
                        crate::error_codes::DIAGNOSTIC_ENVELOPE_SCHEMA,
                    )
                    .header(crate::error_codes::HEADER_ERROR_CODE, env.code())
                    .header(crate::error_codes::HEADER_TRACE_ID, &trace_id_resp)
                    .header(crate::error_codes::HEADER_HLC, &hlc_resp)
                    .body(Full::new(bytes::Bytes::from(env.to_json().to_string())))
                    .unwrap_or_else(|_| Response::new(Full::new(bytes::Bytes::new())));
            }
            Err(e) => {
                let env = crate::error_codes::FLUX_RUN_0001
                    .envelope(format!("Router error: {}", e))
                    .with_trace_id(&trace_id_resp)
                    .with_hlc(&hlc_resp);
                return super::json_response_with_trace(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    env.to_json().to_string(),
                    &trace_id_resp,
                    Some(&hlc_resp),
                );
            }
        }
    };

    // 3. Prepare path and tracing metadata
    let relative_path = if let Some(q) = query_string {
        format!("{}?{}", relative_path_matched, q)
    } else {
        relative_path_matched
    };

    // 4. Dispatch to Fluxcell guest via dispatcher
    match dispatcher
        .dispatch_with_spans(&fluxcell_name, &relative_path, method, headers, body_bytes)
        .await
    {
        Ok((status_code, resp_headers, resp_body, host_calls)) => {
            let duration_ms = start_instant.elapsed().as_secs_f64() * 1000.0;
            let completed_at = chrono::Utc::now().to_rfc3339();
            let is_ok = status_code < 400;

            if is_ok {
                telemetry.increment_processed(None);
            } else {
                telemetry.increment_error();
            }

            if debug_http {
                log::info!(
                    "[DEBUG:http] {} '{}' -> fluxcell='{}' rel='{}' status={} ({:.2}ms)",
                    method,
                    path,
                    fluxcell_name,
                    relative_path,
                    status_code,
                    duration_ms
                );
            }

            telemetry.record_log(
                if is_ok { "INFO" } else { "ERROR" },
                &format!(
                    "HTTP {} '{}' [{}] -> HTTP {} ({:.2}ms)",
                    method, path, operation_name, status_code, duration_ms
                ),
                Some(hlc.clone()),
            );

            if let Some(store) = trace_storage {
                let resp_val: serde_json::Value =
                    serde_json::from_slice(&resp_body).unwrap_or_else(|_| {
                        if let Ok(s) = std::str::from_utf8(&resp_body) {
                            serde_json::Value::String(s.to_string())
                        } else {
                            serde_json::Value::Null
                        }
                    });

                let step_status = if is_ok {
                    "ok".to_string()
                } else {
                    "error".to_string()
                };
                let step = crate::telemetry::FluxcellStepSpan {
                    fluxcell_name: fluxcell_name.clone(),
                    topic: format!("http:{}", path),
                    function_name: "handle_http".to_string(),
                    start_time: started_at.clone(),
                    duration_ms,
                    status: step_status,
                    input_preview: if payload_val.is_null() {
                        None
                    } else {
                        Some(payload_val.clone())
                    },
                    output_preview: Some(resp_val.clone()),
                    error: if is_ok {
                        None
                    } else {
                        Some(format!("HTTP {}", status_code))
                    },
                    host_calls,
                };

                let trace = crate::telemetry::DomainOperationTrace {
                    command_id,
                    hlc,
                    topic: format!("http:{}", path),
                    operation_name,
                    ingress: "HTTP".to_string(),
                    worker_id: "chassis-http".to_string(),
                    status: if is_ok {
                        "completed".to_string()
                    } else {
                        "failed".to_string()
                    },
                    total_duration_ms: duration_ms,
                    started_at,
                    completed_at,
                    initial_input: payload_val,
                    steps: vec![step],
                    terminal_output: Some(resp_val),
                    error: if is_ok {
                        None
                    } else {
                        Some(format!("HTTP {}", status_code))
                    },
                };

                let store_clone = (*store).clone();
                tokio::spawn(async move {
                    let _ = store_clone.record_trace(&trace).await;
                });
            }

            let mut builder = Response::builder().status(status_code);
            for (k, v) in resp_headers {
                builder = builder.header(k, v);
            }
            builder
                .body(Full::new(bytes::Bytes::from(resp_body)))
                .unwrap_or_else(|_| Response::new(Full::new(bytes::Bytes::new())))
        }
        Err(e) => {
            telemetry.increment_error();
            let duration_ms = start_instant.elapsed().as_secs_f64() * 1000.0;
            let completed_at = chrono::Utc::now().to_rfc3339();
            if debug_http {
                log::error!(
                    "[DEBUG:http] {} '{}' -> fluxcell='{}' DISPATCH ERROR ({:.2}ms): {}",
                    method,
                    path,
                    fluxcell_name,
                    duration_ms,
                    e
                );
            }

            telemetry.record_log(
                "ERROR",
                &format!(
                    "HTTP {} '{}' [{}] dispatch failed: {}",
                    method, path, operation_name, e
                ),
                Some(hlc.clone()),
            );

            if let Some(store) = trace_storage {
                let step = crate::telemetry::FluxcellStepSpan {
                    fluxcell_name: fluxcell_name.clone(),
                    topic: format!("http:{}", path),
                    function_name: "handle_http".to_string(),
                    start_time: started_at.clone(),
                    duration_ms,
                    status: "error".to_string(),
                    input_preview: if payload_val.is_null() {
                        None
                    } else {
                        Some(payload_val.clone())
                    },
                    output_preview: None,
                    error: Some(e.to_string()),
                    host_calls: Vec::new(),
                };

                let trace = crate::telemetry::DomainOperationTrace {
                    command_id,
                    hlc,
                    topic: format!("http:{}", path),
                    operation_name,
                    ingress: "HTTP".to_string(),
                    worker_id: "chassis-http".to_string(),
                    status: "failed".to_string(),
                    total_duration_ms: duration_ms,
                    started_at,
                    completed_at,
                    initial_input: payload_val,
                    steps: vec![step],
                    terminal_output: None,
                    error: Some(e.to_string()),
                };

                let store_clone = (*store).clone();
                tokio::spawn(async move {
                    let _ = store_clone.record_trace(&trace).await;
                });
            }

            let err_str = e.to_string();
            let err_lower = err_str.to_ascii_lowercase();
            let diag_def = if err_lower.contains("circuit") && err_lower.contains("open") {
                &crate::error_codes::FLUX_RUN_0004
            } else if err_lower.contains("epoch") || err_lower.contains("timed out") || err_lower.contains("timeout") {
                &crate::error_codes::FLUX_RUN_0003
            } else if err_lower.contains("out of memory") || err_lower.contains("oom") || err_lower.contains("memory") && err_lower.contains("limit") {
                &crate::error_codes::FLUX_RUN_0002
            } else {
                &crate::error_codes::FLUX_RUN_0001
            };
            let env = diag_def
                .envelope(&err_str)
                .with_trace_id(&trace_id_resp)
                .with_hlc(&hlc_resp)
                .with_context(serde_json::json!({ "fluxcell": fluxcell_name, "path": path }));
            let status = StatusCode::from_u16(env.http_status())
                .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            Response::builder()
                .status(status)
                .header("Content-Type", "application/json")
                .header(
                    crate::error_codes::HEADER_DIAGNOSTIC_SCHEMA,
                    crate::error_codes::DIAGNOSTIC_ENVELOPE_SCHEMA,
                )
                .header(crate::error_codes::HEADER_ERROR_CODE, env.code())
                .header(crate::error_codes::HEADER_TRACE_ID, &trace_id_resp)
                .header(crate::error_codes::HEADER_HLC, &hlc_resp)
                .body(Full::new(bytes::Bytes::from(env.to_json().to_string())))
                .unwrap_or_else(|_| Response::new(Full::new(bytes::Bytes::new())))
        }
    }
}
