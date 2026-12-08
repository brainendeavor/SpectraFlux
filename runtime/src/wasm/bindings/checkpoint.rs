use crate::wasm::abi::{read_string_from_caller, run_async, write_string_to_caller};
use crate::wasm::host_state::HostState;
use crate::wasm::WasmHost;
use anyhow::{anyhow, Result};
use wasmtime::{Caller, Linker};

impl WasmHost {
    pub(super) fn bind_host_checkpoint(&self, linker: &mut Linker<HostState>) -> Result<()> {
        linker
            .func_wrap(
                "checkpoint",
                "get",
                |mut caller: Caller<'_, HostState>, step_ptr: u32, step_len: u32| -> u64 {
                    let start = std::time::Instant::now();
                    let (key_captured, res): (Option<String>, Result<Option<String>>) = match (|| {
                        if !caller.data().has_capability("kv") && !caller.data().has_capability("checkpoint") {
                            return Err(anyhow!("Capability 'kv'/'checkpoint' not granted to fluxcell '{}'", caller.data().fluxcell_name));
                        }
                        let step_name = read_string_from_caller(&mut caller, step_ptr, step_len)?;
                        let storage = caller
                            .data()
                            .internal_storage
                            .clone()
                            .ok_or_else(|| anyhow!("No internal storage configured on this chassis"))?;
                        let cmd_id = caller
                            .data()
                            .current_command_id
                            .clone()
                            .unwrap_or_else(|| "default".to_string());
                        let cell_scope = if caller.data().fluxcell_name.is_empty() {
                            "default"
                        } else {
                            caller.data().fluxcell_name.as_str()
                        };
                        let key = format!("chk:{}:{}:{}", cell_scope, cmd_id, step_name);
                        let val = run_async(storage.get(&key))?;
                        Ok((key, val))
                    })() {
                        Ok((k, v)) => (Some(k), Ok(v)),
                        Err(e) => (None, Err(e)),
                    };

                    let duration_us = start.elapsed().as_micros() as u64;
                    let status = match &res {
                        Ok(Some(_)) => "hit",
                        Ok(None) => "miss",
                        Err(_) => "error",
                    };
                    caller.data_mut().active_host_spans.push(crate::telemetry::HostCallSpan {
                        call_type: "checkpoint:get".to_string(),
                        target: key_captured.unwrap_or_else(|| "checkpoint".to_string()),
                        duration_us,
                        status: status.to_string(),
                        detail: None,
                    });

                    match res {
                        Ok(Some(cached_val)) => {
                            write_string_to_caller(&mut caller, &cached_val).unwrap_or(0)
                        }
                        _ => 0,
                    }
                },
            )
            .map_err(|e| anyhow!("{:#}", e))?;

        linker
            .func_wrap(
                "checkpoint",
                "save",
                |mut caller: Caller<'_, HostState>,
                 step_ptr: u32,
                 step_len: u32,
                 val_ptr: u32,
                 val_len: u32,
                 ttl_seconds: u64|
                 -> u32 {
                    let start = std::time::Instant::now();
                    let (key_captured, res): (Option<String>, Result<bool>) = match (|| {
                        if !caller.data().has_capability("kv") && !caller.data().has_capability("checkpoint") {
                            return Err(anyhow!("Capability 'kv'/'checkpoint' not granted to fluxcell '{}'", caller.data().fluxcell_name));
                        }
                        let step_name = read_string_from_caller(&mut caller, step_ptr, step_len)?;
                        let val_json = read_string_from_caller(&mut caller, val_ptr, val_len)?;
                        let storage = caller
                            .data()
                            .internal_storage
                            .clone()
                            .ok_or_else(|| anyhow!("No internal storage configured on this chassis"))?;
                        let cmd_id = caller
                            .data()
                            .current_command_id
                            .clone()
                            .unwrap_or_else(|| "default".to_string());
                        let cell_scope = if caller.data().fluxcell_name.is_empty() {
                            "default"
                        } else {
                            caller.data().fluxcell_name.as_str()
                        };
                        let key = format!("chk:{}:{}:{}", cell_scope, cmd_id, step_name);
                        let ttl = if ttl_seconds == 0 { 86_400 } else { ttl_seconds };
                        let ok = run_async(storage.set(&key, &val_json, ttl))?;
                        Ok((key, ok))
                    })() {
                        Ok((k, ok)) => (Some(k), Ok(ok)),
                        Err(e) => (None, Err(e)),
                    };

                    let duration_us = start.elapsed().as_micros() as u64;
                    let status = match &res {
                        Ok(true) => "ok",
                        _ => "error",
                    };
                    caller.data_mut().active_host_spans.push(crate::telemetry::HostCallSpan {
                        call_type: "checkpoint:save".to_string(),
                        target: key_captured.unwrap_or_else(|| "checkpoint".to_string()),
                        duration_us,
                        status: status.to_string(),
                        detail: Some(format!("ttl: {}s", if ttl_seconds == 0 { 86_400 } else { ttl_seconds })),
                    });

                    match res {
                        Ok(true) => 1,
                        _ => 0,
                    }
                },
            )
            .map_err(|e| anyhow!("{:#}", e))?;

        Ok(())
    }

}
