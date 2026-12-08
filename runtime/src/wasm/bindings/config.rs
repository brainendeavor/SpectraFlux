use crate::wasm::abi::{read_string_from_caller, write_string_to_caller_async};
use crate::wasm::host_state::HostState;
use crate::wasm::WasmHost;
use anyhow::{anyhow, Result};
use wasmtime::{Caller, Linker};

impl WasmHost {
    pub(super) fn bind_host_config(&self, linker: &mut Linker<HostState>) -> Result<()> {
        fn handler<'a>(
            mut caller: Caller<'a, HostState>,
            (key_ptr, key_len): (u32, u32),
        ) -> Box<dyn std::future::Future<Output = u64> + Send + 'a> {
            Box::new(async move {
                let res: Result<Option<String>> = (|| {
                    if !caller.data().has_capability("config") {
                        return Err(anyhow!(
                            "Capability 'config' not granted to fluxcell '{}'",
                            caller.data().fluxcell_name
                        ));
                    }
                    let key = read_string_from_caller(&mut caller, key_ptr, key_len)?;
                    Ok(caller.data().get_config(&key))
                })();

                let resp = match res {
                    Ok(Some(val)) => serde_json::json!({ "ok": val }),
                    Ok(None) => serde_json::json!({ "ok": null }),
                    Err(e) => serde_json::json!({ "err": format!("{:#}", e) }),
                };
                write_string_to_caller_async(&mut caller, &resp.to_string())
                    .await
                    .unwrap_or(0)
            })
        }

        linker
            .func_wrap_async("host_config", "get", handler)
            .map_err(|e| anyhow!("{:#}", e))?;
        linker
            .func_wrap_async("host-config", "get", handler)
            .map_err(|e| anyhow!("{:#}", e))?;

        fn app_cfg_handler<'a>(
            mut caller: Caller<'a, HostState>,
            (app_ptr, app_len): (u32, u32),
        ) -> Box<dyn std::future::Future<Output = u64> + Send + 'a> {
            Box::new(async move {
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
                write_string_to_caller_async(&mut caller, &resp.to_string())
                    .await
                    .unwrap_or(0)
            })
        }

        linker
            .func_wrap_async("host_config", "get_app_config", app_cfg_handler)
            .map_err(|e| anyhow!("{:#}", e))?;
        linker
            .func_wrap_async("host-config", "get_app_config", app_cfg_handler)
            .map_err(|e| anyhow!("{:#}", e))?;
        Ok(())
    }
}
