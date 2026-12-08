use crate::wasm::abi::{read_string_from_caller, write_string_to_caller_async};
use crate::wasm::host_state::HostState;
use crate::wasm::WasmHost;
use anyhow::{anyhow, Context, Result};
use wasmtime::{Caller, Linker};

impl WasmHost {
    pub(super) fn bind_host_service(&self, linker: &mut Linker<HostState>) -> Result<()> {
        fn handler<'a>(
            mut caller: Caller<'a, HostState>,
            (req_ptr, req_len): (u32, u32),
        ) -> Box<dyn std::future::Future<Output = u64> + Send + 'a> {
            Box::new(async move {
                let start = std::time::Instant::now();
                let mut captured_service = None;
                let mut captured_method = None;

                let res: Result<crate::services::ServiceResponseEnvelope> = async {
                    if !caller.data().has_capability("services") {
                        return Err(anyhow!(
                            "Capability 'services' not granted to fluxcell '{}'",
                            caller.data().fluxcell_name
                        ));
                    }
                    let req_json = read_string_from_caller(&mut caller, req_ptr, req_len)?;
                    let req: crate::services::ServiceRequestEnvelope =
                        serde_json::from_str(&req_json)
                            .context("Failed to deserialize ServiceRequestEnvelope from guest")?;
                    captured_service = Some(req.service.clone());
                    captured_method = Some(req.method.clone());

                    let registry = caller
                        .data()
                        .get_service_registry()
                        .ok_or_else(|| anyhow!("No service registry configured on this chassis"))?;

                    registry.call(&req).await
                }
                .await;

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
                write_string_to_caller_async(&mut caller, &resp.to_string())
                    .await
                    .unwrap_or(0)
            })
        }

        linker
            .func_wrap_async("host_service", "call", handler)
            .map_err(|e| anyhow!("{:#}", e))?;
        linker
            .func_wrap_async("host-service", "call", handler)
            .map_err(|e| anyhow!("{:#}", e))?;

        fn health_handler<'a>(
            mut caller: Caller<'a, HostState>,
            (name_ptr, name_len): (u32, u32),
        ) -> Box<dyn std::future::Future<Output = u64> + Send + 'a> {
            Box::new(async move {
                let res: Result<crate::services::ServiceHealthReport> = async {
                    if !caller.data().has_capability("services") {
                        return Err(anyhow!(
                            "Capability 'services' not granted to fluxcell '{}'",
                            caller.data().fluxcell_name
                        ));
                    }
                    let name = read_string_from_caller(&mut caller, name_ptr, name_len)?;
                    let registry = caller
                        .data()
                        .get_service_registry()
                        .ok_or_else(|| anyhow!("No service registry configured on this chassis"))?;

                    let report = registry
                        .check_service_health(&name)
                        .await
                        .ok_or_else(|| anyhow!("Service '{}' not found in registry", name))?;
                    Ok(report)
                }
                .await;

                let resp = match res {
                    Ok(report) => serde_json::json!({ "ok": report }),
                    Err(e) => serde_json::json!({ "err": format!("{:#}", e) }),
                };
                write_string_to_caller_async(&mut caller, &resp.to_string())
                    .await
                    .unwrap_or(0)
            })
        }

        linker
            .func_wrap_async("host_service", "check_health", health_handler)
            .map_err(|e| anyhow!("{:#}", e))?;
        linker
            .func_wrap_async("host-service", "check-health", health_handler)
            .map_err(|e| anyhow!("{:#}", e))?;

        Ok(())
    }
}
