use crate::wasm::abi::{read_string_from_caller, write_string_to_caller_async};
use crate::wasm::host_state::HostState;
use crate::wasm::WasmHost;
use anyhow::{anyhow, Result};
use wasmtime::{Caller, Linker};

impl WasmHost {
    pub(super) fn bind_host_kv(&self, linker: &mut Linker<HostState>) -> Result<()> {
        linker
            .func_wrap_async(
                "kv_store",
                "get",
                |mut caller: Caller<'_, HostState>, (key_ptr, key_len): (u32, u32)| {
                    Box::new(async move {
                        let start = std::time::Instant::now();
                        let (key_captured, res): (Option<String>, Result<Option<String>>) =
                            match async {
                                if !caller.data().has_capability("kv") {
                                    return Err(anyhow!(
                                        "Capability 'kv' not granted to this fluxcell"
                                    ));
                                }
                                let raw_key =
                                    read_string_from_caller(&mut caller, key_ptr, key_len)?;
                                let key = caller.data().scoped_kv_key(&raw_key);
                                let storage = caller
                                    .data()
                                    .fluxcell_storage
                                    .clone()
                                    .ok_or_else(|| {
                                        anyhow!("No fluxcell storage configured on this chassis")
                                    })?;
                                let val = storage.get(&key).await?;
                                Ok((key, val))
                            }
                            .await
                            {
                                Ok((k, v)) => (Some(k), Ok(v)),
                                Err(e) => (None, Err(e)),
                            };

                        let duration_us = start.elapsed().as_micros() as u64;
                        let status = match &res {
                            Ok(Some(_)) => "hit",
                            Ok(None) => "miss",
                            Err(_) => "error",
                        };
                        let detail = res.as_ref().err().map(|e| {
                            let s = e.to_string();
                            let code = if s.contains("Capability") {
                                crate::error_codes::FLUX_ABI_0001.code
                            } else if s.contains("bounds") || s.contains("memory") {
                                crate::error_codes::FLUX_ABI_0002.code
                            } else {
                                crate::error_codes::FLUX_ABI_0003.code
                            };
                            format!("[{}] {}", code, s)
                        });
                        caller.data_mut().active_host_spans.push(crate::telemetry::HostCallSpan {
                            call_type: "kv:get".to_string(),
                            target: key_captured.unwrap_or_else(|| "kv".to_string()),
                            duration_us,
                            status: status.to_string(),
                            detail,
                        });

                        match res {
                            Ok(Some(val)) => write_string_to_caller_async(&mut caller, &val)
                                .await
                                .unwrap_or(0),
                            _ => 0u64,
                        }
                    })
                },
            )
            .map_err(|e| anyhow!("{:#}", e))?;

        linker
            .func_wrap_async(
                "kv_store",
                "set",
                |mut caller: Caller<'_, HostState>,
                 (key_ptr, key_len, val_ptr, val_len, ttl_seconds): (u32, u32, u32, u32, u64)| {
                    Box::new(async move {
                        let start = std::time::Instant::now();
                        let (key_captured, res): (Option<String>, Result<bool>) = match async {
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
                                .ok_or_else(|| {
                                    anyhow!("No fluxcell storage configured on this chassis")
                                })?;
                            let ok = storage.set(&key, &val, ttl_seconds).await?;
                            Ok((key, ok))
                        }
                        .await
                        {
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
                            Ok(true) => 1u32,
                            _ => 0u32,
                        }
                    })
                },
            )
            .map_err(|e| anyhow!("{:#}", e))?;

        linker
            .func_wrap_async(
                "kv_store",
                "delete",
                |mut caller: Caller<'_, HostState>, (key_ptr, key_len): (u32, u32)| {
                    Box::new(async move {
                        let start = std::time::Instant::now();
                        let (key_captured, res): (Option<String>, Result<bool>) = match async {
                            if !caller.data().has_capability("kv") {
                                return Err(anyhow!("Capability 'kv' not granted to this fluxcell"));
                            }
                            let raw_key = read_string_from_caller(&mut caller, key_ptr, key_len)?;
                            let key = caller.data().scoped_kv_key(&raw_key);
                            let storage = caller
                                .data()
                                .fluxcell_storage
                                .clone()
                                .ok_or_else(|| {
                                    anyhow!("No fluxcell storage configured on this chassis")
                                })?;
                            let ok = storage.delete(&key).await?;
                            Ok((key, ok))
                        }
                        .await
                        {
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
                            Ok(true) => 1u32,
                            _ => 0u32,
                        }
                    })
                },
            )
            .map_err(|e| anyhow!("{:#}", e))?;

        Ok(())
    }
}
