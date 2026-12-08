use crate::wasm::abi::{read_string_from_caller, write_string_to_caller_async};
use crate::wasm::host_state::HostState;
use crate::wasm::WasmHost;
use anyhow::{anyhow, Result};
use wasmtime::{Caller, Linker};

impl WasmHost {
    pub(super) fn bind_host_redis(&self, linker: &mut Linker<HostState>) -> Result<()> {
        linker
            .func_wrap_async(
                "host_redis",
                "execute",
                |mut caller: Caller<'_, HostState>,
                 (cmd_ptr, cmd_len, args_ptr, args_len): (u32, u32, u32, u32)| {
                    Box::new(async move {
                        let start = std::time::Instant::now();
                        let (cmd_captured, res): (Option<String>, Result<serde_json::Value>) =
                            match async {
                                if !caller.data().has_capability("kv")
                                    && !caller.data().has_capability("redis")
                                {
                                    return Err(anyhow!(
                                        "Capability 'kv'/'redis' not granted to fluxcell '{}'",
                                        caller.data().fluxcell_name
                                    ));
                                }
                                let cmd = read_string_from_caller(&mut caller, cmd_ptr, cmd_len)?;
                                let cmd_upper = cmd.trim().to_ascii_uppercase();
                                const ALLOWED_REDIS_CMDS: &[&str] = &[
                                    "PING", "GET", "SET", "SETEX", "SETNX", "GETDEL", "DEL", "EXISTS",
                                    "EXPIRE", "TTL", "PTTL", "INCR", "INCRBY", "DECR", "DECRBY",
                                    "HGET", "HSET", "HDEL", "HGETALL", "HEXISTS",
                                    "LPUSH", "RPUSH", "LPOP", "RPOP", "LRANGE", "LLEN",
                                    "SADD", "SREM", "SMEMBERS", "SISMEMBER", "SCARD",
                                    "ZADD", "ZREM", "ZRANGE", "ZSCORE", "ZCARD",
                                ];
                                if !ALLOWED_REDIS_CMDS.contains(&cmd_upper.as_str()) {
                                    return Err(anyhow!(
                                        "Redis command '{}' is not permitted for guest fluxcells",
                                        cmd_upper
                                    ));
                                }
                                let args_json =
                                    read_string_from_caller(&mut caller, args_ptr, args_len)?;
                                let mut args: Vec<String> = if args_json.trim().is_empty() {
                                    Vec::new()
                                } else {
                                    serde_json::from_str(&args_json).map_err(|e| {
                                        anyhow!("Invalid JSON array of arguments for redis command: {}", e)
                                    })?
                                };
                                // Enforce cross-fluxcell key isolation on fluxcell-storage
                                if cmd_upper != "PING" && !args.is_empty() {
                                    if cmd_upper == "DEL" || cmd_upper == "EXISTS" {
                                        for arg in &mut args {
                                            *arg = caller.data().scoped_kv_key(arg);
                                        }
                                    } else {
                                        args[0] = caller.data().scoped_kv_key(&args[0]);
                                    }
                                }
                                let storage = caller
                                    .data()
                                    .fluxcell_storage
                                    .clone()
                                    .ok_or_else(|| {
                                        anyhow!("No fluxcell storage/redis configured on this chassis")
                                    })?;
                                let val = storage.execute_cmd(&cmd_upper, &args).await?;
                                Ok((cmd_upper, val))
                            }
                            .await
                            {
                                Ok((c, v)) => (Some(c), Ok(v)),
                                Err(e) => (None, Err(e)),
                            };

                        let duration_us = start.elapsed().as_micros() as u64;
                        let status = if res.is_ok() { "ok" } else { "error" };
                        caller.data_mut().active_host_spans.push(crate::telemetry::HostCallSpan {
                            call_type: "redis:execute".to_string(),
                            target: cmd_captured.unwrap_or_else(|| "redis".to_string()),
                            duration_us,
                            status: status.to_string(),
                            detail: None,
                        });

                        let resp = match res {
                            Ok(val) => serde_json::json!({ "ok": val }),
                            Err(e) => serde_json::json!({ "err": format!("{:#}", e) }),
                        };
                        write_string_to_caller_async(&mut caller, &resp.to_string())
                            .await
                            .unwrap_or(0)
                    })
                },
            )
            .map_err(|e| anyhow!("{:#}", e))?;

        Ok(())
    }
}
