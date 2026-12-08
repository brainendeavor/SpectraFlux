use crate::wasm::abi::{read_string_from_caller, run_async, write_string_to_caller};
use crate::wasm::host_state::HostState;
use crate::wasm::WasmHost;
use anyhow::{anyhow, Result};
use wasmtime::{Caller, Linker};

impl WasmHost {
    pub(super) fn bind_host_kv(&self, linker: &mut Linker<HostState>) -> Result<()> {
        linker
            .func_wrap(
                "kv_store",
                "get",
                |mut caller: Caller<'_, HostState>, key_ptr: u32, key_len: u32| -> u64 {
                    let start = std::time::Instant::now();
                    let (key_captured, res): (Option<String>, Result<Option<String>>) = match (|| {
                        if !caller.data().has_capability("kv") {
                            return Err(anyhow!("Capability 'kv' not granted to this fluxcell"));
                        }
                        let raw_key = read_string_from_caller(&mut caller, key_ptr, key_len)?;
                        let key = caller.data().scoped_kv_key(&raw_key);
                        let storage = caller
                            .data()
                            .fluxcell_storage
                            .clone()
                            .ok_or_else(|| anyhow!("No fluxcell storage configured on this chassis"))?;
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
                        call_type: "kv:get".to_string(),
                        target: key_captured.unwrap_or_else(|| "kv".to_string()),
                        duration_us,
                        status: status.to_string(),
                        detail: None,
                    });

                    match res {
                        Ok(Some(val)) => write_string_to_caller(&mut caller, &val).unwrap_or(0),
                        _ => 0,
                    }
                },
            )
            .map_err(|e| anyhow!("{:#}", e))?;

        linker
            .func_wrap(
                "kv_store",
                "set",
                |mut caller: Caller<'_, HostState>,
                 key_ptr: u32,
                 key_len: u32,
                 val_ptr: u32,
                 val_len: u32,
                 ttl_seconds: u64|
                 -> u32 {
                    let start = std::time::Instant::now();
                    let (key_captured, res): (Option<String>, Result<bool>) = match (|| {
                        if !caller.data().has_capability("kv") {
                            return Err(anyhow!("Capability 'kv' not granted to this fluxcell"));
                        }
                        let raw_key = read_string_from_caller(&mut caller, key_ptr, key_len)?;
                        let key = caller.data().scoped_kv_key(&raw_key);
                        let val = read_string_from_caller(&mut caller, val_ptr, val_len)?;
                        let storage = caller
                            .data()
                            .fluxcell_storage
                            .clone()
                            .ok_or_else(|| anyhow!("No fluxcell storage configured on this chassis"))?;
                        let ok = run_async(storage.set(&key, &val, ttl_seconds))?;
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
                        call_type: "kv:set".to_string(),
                        target: key_captured.unwrap_or_else(|| "kv".to_string()),
                        duration_us,
                        status: status.to_string(),
                        detail: Some(format!("ttl: {}s", ttl_seconds)),
                    });

                    match res {
                        Ok(true) => 1,
                        _ => 0,
                    }
                },
            )
            .map_err(|e| anyhow!("{:#}", e))?;

        linker
            .func_wrap(
                "kv_store",
                "delete",
                |mut caller: Caller<'_, HostState>, key_ptr: u32, key_len: u32| -> u32 {
                    let start = std::time::Instant::now();
                    let (key_captured, res): (Option<String>, Result<bool>) = match (|| {
                        if !caller.data().has_capability("kv") {
                            return Err(anyhow!("Capability 'kv' not granted to this fluxcell"));
                        }
                        let raw_key = read_string_from_caller(&mut caller, key_ptr, key_len)?;
                        let key = caller.data().scoped_kv_key(&raw_key);
                        let storage = caller
                            .data()
                            .fluxcell_storage
                            .clone()
                            .ok_or_else(|| anyhow!("No fluxcell storage configured on this chassis"))?;
                        let ok = run_async(storage.delete(&key))?;
                        Ok((key, ok))
                    })() {
                        Ok((k, ok)) => (Some(k), Ok(ok)),
                        Err(e) => (None, Err(e)),
                    };

                    let duration_us = start.elapsed().as_micros() as u64;
                    let status = match &res {
                        Ok(true) => "ok",
                        _ => "not_found",
                    };
                    caller.data_mut().active_host_spans.push(crate::telemetry::HostCallSpan {
                        call_type: "kv:delete".to_string(),
                        target: key_captured.unwrap_or_else(|| "kv".to_string()),
                        duration_us,
                        status: status.to_string(),
                        detail: None,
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
