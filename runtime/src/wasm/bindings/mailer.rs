use crate::wasm::abi::{read_string_from_caller, write_string_to_caller_async};
use crate::wasm::host_state::HostState;
use crate::wasm::WasmHost;
use anyhow::{anyhow, Result};
use wasmtime::{Caller, Linker};

impl WasmHost {
    pub(super) fn bind_host_mailer(&self, linker: &mut Linker<HostState>) -> Result<()> {
        fn send_handler<'a>(
            mut caller: Caller<'a, HostState>,
            (req_ptr, req_len): (u32, u32),
        ) -> Box<dyn std::future::Future<Output = u64> + Send + 'a> {
            Box::new(async move {
                let res: Result<()> = async {
                    if !caller.data().has_capability("mailer") {
                        return Err(anyhow!("Capability 'mailer' not granted"));
                    }
                    let req_str = read_string_from_caller(&mut caller, req_ptr, req_len)?;
                    let val: serde_json::Value = serde_json::from_str(&req_str)?;
                    let app_id = val.get("app_id").and_then(|v| v.as_str()).unwrap_or("");
                    let to = val
                        .get("to")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| anyhow!("Missing 'to'"))?;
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
                    crate::mailer::send_transactional_email_with_debug(
                        &mailer_cfg,
                        to,
                        subject,
                        html,
                        text,
                        debug_mailer,
                    )
                    .await
                    .map_err(|e| anyhow!("{}", e))
                }
                .await;
                let resp = match res {
                    Ok(()) => serde_json::json!({ "ok": true }),
                    Err(e) => serde_json::json!({ "err": format!("{:#}", e) }),
                };
                write_string_to_caller_async(&mut caller, &resp.to_string())
                    .await
                    .unwrap_or(0)
            })
        }

        fn branding_handler<'a>(
            mut caller: Caller<'a, HostState>,
            (app_ptr, app_len): (u32, u32),
        ) -> Box<dyn std::future::Future<Output = u64> + Send + 'a> {
            Box::new(async move {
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
                        ds.load()
                            .mailer_registry
                            .get_config(if app_id.is_empty() { None } else { Some(&app_id) })
                            .clone()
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
                write_string_to_caller_async(&mut caller, &resp.to_string())
                    .await
                    .unwrap_or(0)
            })
        }

        linker
            .func_wrap_async("host_mailer", "send", send_handler)
            .map_err(|e| anyhow!("{:#}", e))?;
        linker
            .func_wrap_async("host_mailer", "get_branding", branding_handler)
            .map_err(|e| anyhow!("{:#}", e))?;
        Ok(())
    }
}
