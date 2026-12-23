use super::{diagnostic_response, json_response};
use crate::deployer::FluxcellDeployer;
use crate::http::simple_url_decode;
use http_body_util::Full;
use hyper::{Request, Response, StatusCode};
use std::sync::Arc;

pub fn handle_status(
    deployer: Option<&Arc<FluxcellDeployer>>,
) -> Response<Full<bytes::Bytes>> {
    if let Some(dep) = deployer {
        let records = dep.registry().list_records();
        let body = serde_json::json!({
            "external_deploy_enabled": dep.guard().is_external_deploy_allowed(),
            "dev_upload_enabled": dep.guard().is_dev_upload_allowed(),
            "auto_activate": dep.config().auto_activate,
            "fluxcells": records,
        });
        json_response(StatusCode::OK, body.to_string())
    } else {
        diagnostic_response(
            crate::error_codes::FLUX_CFG_0003.envelope("Dynamic Fluxcell deployer is not enabled"),
        )
    }
}

pub fn handle_history(
    deployer: Option<&Arc<FluxcellDeployer>>,
) -> Response<Full<bytes::Bytes>> {
    if let Some(dep) = deployer {
        let events = dep.registry().list_audit_events();
        let body = serde_json::json!({ "events": events });
        json_response(StatusCode::OK, body.to_string())
    } else {
        diagnostic_response(
            crate::error_codes::FLUX_CFG_0003.envelope("Dynamic Fluxcell deployer is not enabled"),
        )
    }
}

pub async fn handle_upload<B>(
    deployer: Option<&Arc<FluxcellDeployer>>,
    req: Request<B>,
    query_string: Option<&str>,
) -> Response<Full<bytes::Bytes>>
where
    B: hyper::body::Body + Send + 'static,
    B::Data: Send,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    if !super::admin::is_deployer_authorized(req.headers(), query_string) {
        return diagnostic_response(
            crate::error_codes::FLUX_CFG_0002
                .envelope("Valid admin token required (FLUX_ADMIN_TOKEN)"),
        );
    }

    let dep = match deployer {
        Some(d) => d,
        None => {
            return diagnostic_response(
                crate::error_codes::FLUX_CFG_0003
                    .envelope("Dynamic Fluxcell deployer is not enabled"),
            );
        }
    };

    let mut name = req
        .headers()
        .get("X-Fluxcell-Name")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let mut mount = req
        .headers()
        .get("X-Fluxcell-Mount")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let mut auto_activate = req
        .headers()
        .get("X-Fluxcell-Auto-Activate")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.eq_ignore_ascii_case("true") || s == "1")
        .unwrap_or(false);

    let mut timeout_ms = None;

    if let Some(q) = query_string {
        for param in q.split('&') {
            let mut kv = param.split('=');
            if let (Some(k), Some(v)) = (kv.next(), kv.next()) {
                if k == "name" && name.is_none() {
                    name = Some(simple_url_decode(v));
                } else if (k == "mount" || k == "mount_path") && mount.is_none() {
                    mount = Some(simple_url_decode(v));
                } else if k == "auto_activate" || k == "activate" {
                    auto_activate = v.eq_ignore_ascii_case("true") || v == "1";
                } else if k == "timeout_ms" {
                    timeout_ms = v.parse::<u64>().ok();
                }
            }
        }
    }

    let cell_name = match name {
        Some(n) if !n.trim().is_empty() => n.trim().to_string(),
        _ => {
            return json_response(
                StatusCode::BAD_REQUEST,
                "{\"error\":\"Missing required 'name' parameter or 'X-Fluxcell-Name' header\"}",
            );
        }
    };

    let mount_path = match mount {
        Some(m) if !m.trim().is_empty() => m.trim().to_string(),
        _ => format!("/api/{}", cell_name),
    };

    let max_wasm_bytes = dep.config().max_wasm_size_bytes;
    let body_bytes = match super::collect_limited_body(req.into_body(), max_wasm_bytes).await {
        Ok(b) => b.to_vec(),
        Err(err_resp) => return err_resp,
    };

    let effective_timeout = timeout_ms.or(Some(10_000));
    let dep_clone = Arc::clone(dep);
    let cell_name_clone = cell_name.clone();
    let mount_path_clone = mount_path.clone();
    let stage_res = tokio::task::spawn_blocking(move || {
        dep_clone.stage_uploaded_artifact(
            &cell_name_clone,
            body_bytes,
            &mount_path_clone,
            effective_timeout,
            None,
        )
    })
    .await
    .map_err(|e| anyhow::anyhow!("Deployer worker task failed: {}", e))
    .and_then(|r| r);

    match stage_res {
        Ok(mut record) => {
            if auto_activate {
                match dep.activate(&cell_name, &record.sha256) {
                    Ok(active_rec) => {
                        record = active_rec;
                    }
                    Err(e) => {
                        log::warn!(
                            "Artifact staged but auto-activation failed for '{}': {}",
                            cell_name,
                            e
                        );
                    }
                }
            }
            let body = serde_json::to_string(&record).unwrap_or_default();
            json_response(StatusCode::CREATED, body)
        }
        Err(e) => {
            let msg = e.to_string();
            let lower = msg.to_ascii_lowercase();
            let diag_def = if !dep.guard().is_dev_upload_allowed()
                || lower.contains("lockdown")
                || lower.contains("ssrf")
                || lower.contains("disabled")
            {
                &crate::error_codes::FLUX_DEP_0001
            } else if lower.contains("mount") || lower.contains("reserved") || lower.contains("collision") {
                &crate::error_codes::FLUX_DEP_0004
            } else {
                &crate::error_codes::FLUX_DEP_0002
            };
            diagnostic_response(diag_def.envelope(msg))
        }
    }
}

pub async fn handle_activate<B>(
    deployer: Option<&Arc<FluxcellDeployer>>,
    req: Request<B>,
    query_string: Option<&str>,
) -> Response<Full<bytes::Bytes>>
where
    B: hyper::body::Body + Send + 'static,
    B::Data: Send,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    if !super::admin::is_deployer_authorized(req.headers(), query_string) {
        return diagnostic_response(
            crate::error_codes::FLUX_CFG_0002
                .envelope("Valid admin token required (FLUX_ADMIN_TOKEN)"),
        );
    }

    let dep = match deployer {
        Some(d) => d,
        None => {
            return diagnostic_response(
                crate::error_codes::FLUX_CFG_0003
                    .envelope("Dynamic Fluxcell deployer is not enabled"),
            );
        }
    };

    let body_bytes = match super::collect_limited_body(req.into_body(), super::MAX_ADMIN_BODY_BYTES).await {
        Ok(b) => b.to_vec(),
        Err(err_resp) => return err_resp,
    };

    #[derive(serde::Deserialize)]
    struct ActivateRequest {
        name: String,
        sha256: String,
    }

    let activate_req: ActivateRequest = match serde_json::from_slice(&body_bytes) {
        Ok(r) => r,
        Err(e) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                serde_json::json!({
                    "error": "INVALID_PAYLOAD",
                    "message": e.to_string()
                })
                .to_string(),
            );
        }
    };

    match dep.activate(&activate_req.name, &activate_req.sha256) {
        Ok(record) => {
            let body = serde_json::to_string(&record).unwrap_or_default();
            json_response(StatusCode::OK, body)
        }
        Err(e) => diagnostic_response(
            crate::error_codes::FLUX_DEP_0005.envelope(e.to_string()),
        ),
    }
}

pub fn handle_remove(
    deployer: Option<&Arc<FluxcellDeployer>>,
    headers: &hyper::HeaderMap,
    path: &str,
    query_string: Option<&str>,
) -> Response<Full<bytes::Bytes>> {
    if !super::admin::is_deployer_authorized(headers, query_string) {
        return diagnostic_response(
            crate::error_codes::FLUX_CFG_0002
                .envelope("Valid admin token required (FLUX_ADMIN_TOKEN)"),
        );
    }

    let dep = match deployer {
        Some(d) => d,
        None => {
            return diagnostic_response(
                crate::error_codes::FLUX_CFG_0003
                    .envelope("Dynamic Fluxcell deployer is not enabled"),
            );
        }
    };

    let cell_name = if path.len() > "/_flux/deployer/fluxcells/".len() {
        path["/_flux/deployer/fluxcells/".len()..].trim_matches('/').to_string()
    } else {
        let mut q_name = None;
        if let Some(q) = query_string {
            for param in q.split('&') {
                let mut kv = param.split('=');
                if let (Some("name"), Some(v)) = (kv.next(), kv.next()) {
                    q_name = Some(v.to_string());
                }
            }
        }
        q_name.unwrap_or_default()
    };

    if cell_name.is_empty() {
        return json_response(
            StatusCode::BAD_REQUEST,
            "{\"error\":\"Fluxcell name required\"}",
        );
    }

    match dep.remove(&cell_name) {
        Ok(record) => json_response(
            StatusCode::OK,
            serde_json::json!({
                "status": "removed",
                "fluxcell": record
            })
            .to_string(),
        ),
        Err(e) => json_response(
            StatusCode::BAD_REQUEST,
            serde_json::json!({
                "error": "REMOVE_ERROR",
                "message": e.to_string()
            })
            .to_string(),
        ),
    }
}
