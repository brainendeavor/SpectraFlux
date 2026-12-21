use super::WasmHost;
use anyhow::{anyhow, Result};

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

        let (res, spans) = self
            .invoke_http_with_spans_async(
                fluxcell_name,
                relative_path,
                method,
                headers.clone(),
                body.clone(),
            )
            .await;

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
