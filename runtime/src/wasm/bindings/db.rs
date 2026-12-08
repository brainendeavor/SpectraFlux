use crate::wasm::abi::{read_string_from_caller, run_async, write_string_to_caller};
use crate::wasm::host_state::HostState;
use crate::wasm::WasmHost;
use anyhow::{anyhow, Context, Result};
use wasmtime::{Caller, Linker};

impl WasmHost {
    pub(super) fn bind_host_db(&self, linker: &mut Linker<HostState>) -> Result<()> {
        linker
            .func_wrap(
                "host_db",
                "begin_tx",
                |mut caller: Caller<'_, HostState>, db_name_ptr: u32, db_name_len: u32| -> u64 {
                    let res: Result<u64> = (|| {
                        if !caller.data().has_capability("db") {
                            return Err(anyhow!("Capability 'db' not granted to fluxcell '{}'", caller.data().fluxcell_name));
                        }
                        let db_name = read_string_from_caller(&mut caller, db_name_ptr, db_name_len)?;
                        let reg = caller
                            .data()
                            .db_registry
                            .clone()
                            .ok_or_else(|| anyhow!("No database configured on this chassis"))?;
                        let db = reg
                            .get(&db_name)
                            .ok_or_else(|| anyhow!("Database '{}' not found in registry", db_name))?;
                        let tx = run_async(db.begin_tx())?;
                        let tx_id = caller.data().next_tx_id;
                        caller.data_mut().next_tx_id += 1;
                        caller.data_mut().active_transactions.insert(tx_id, tx);
                        Ok(tx_id)
                    })();

                    let resp = match res {
                        Ok(tx_id) => serde_json::json!({ "ok": tx_id }),
                        Err(e) => serde_json::json!({ "err": format!("{:#}", e) }),
                    };
                    write_string_to_caller(&mut caller, &resp.to_string()).unwrap_or(0)
                },
            )
            .map_err(|e| anyhow!("{:#}", e))?;

        linker
            .func_wrap(
                "host_db",
                "execute",
                |mut caller: Caller<'_, HostState>,
                 tx_id: u64,
                 sql_ptr: u32,
                 sql_len: u32,
                 params_ptr: u32,
                 params_len: u32|
                 -> u64 {
                    let start = std::time::Instant::now();
                    let (sql_captured, res): (Option<String>, Result<u64>) = match (|| -> Result<(String, u64)> {
                        let sql = read_string_from_caller(&mut caller, sql_ptr, sql_len)?;
                        let params_json = read_string_from_caller(&mut caller, params_ptr, params_len)?;
                        let params: Vec<serde_json::Value> = if params_json.trim().is_empty() {
                            Vec::new()
                        } else {
                            serde_json::from_str(&params_json)
                                .context("Failed to parse params-json as JSON array")?
                        };

                        let mut tx = caller
                            .data_mut()
                            .active_transactions
                            .remove(&tx_id)
                            .ok_or_else(|| anyhow!("Active transaction handle {} not found", tx_id))?;
                        let result = run_async(tx.execute(&sql, &params));
                        caller.data_mut().active_transactions.insert(tx_id, tx);
                        let rows = result?;
                        Ok((sql, rows))
                    })() {
                        Ok((sql, rows)) => (Some(sql), Ok(rows)),
                        Err(e) => (None, Err(e)),
                    };

                    let duration_us = start.elapsed().as_micros() as u64;
                    let (status, detail, target) = match &res {
                        Ok(rows) => ("ok", Some(format!("rows affected: {}", rows)), sql_captured.unwrap_or_default()),
                        Err(e) => ("error", Some(e.to_string()), sql_captured.unwrap_or_default()),
                    };
                    caller.data_mut().active_host_spans.push(crate::telemetry::HostCallSpan {
                        call_type: "db:execute".to_string(),
                        target,
                        duration_us,
                        status: status.to_string(),
                        detail,
                    });

                    let resp = match res {
                        Ok(rows) => serde_json::json!({ "ok": rows }),
                        Err(e) => serde_json::json!({ "err": format!("{:#}", e) }),
                    };
                    write_string_to_caller(&mut caller, &resp.to_string()).unwrap_or(0)
                },
            )
            .map_err(|e| anyhow!("{:#}", e))?;

        linker
            .func_wrap(
                "host_db",
                "query",
                |mut caller: Caller<'_, HostState>,
                 tx_id: u64,
                 sql_ptr: u32,
                 sql_len: u32,
                 params_ptr: u32,
                 params_len: u32|
                 -> u64 {
                    let start = std::time::Instant::now();
                    let (sql_captured, res): (Option<String>, Result<(usize, String)>) = match (|| {
                        let sql = read_string_from_caller(&mut caller, sql_ptr, sql_len)?;
                        let params_json = read_string_from_caller(&mut caller, params_ptr, params_len)?;
                        let params: Vec<serde_json::Value> = if params_json.trim().is_empty() {
                            Vec::new()
                        } else {
                            serde_json::from_str(&params_json)
                                .context("Failed to parse params-json as JSON array")?
                        };

                        let mut tx = caller
                            .data_mut()
                            .active_transactions
                            .remove(&tx_id)
                            .ok_or_else(|| anyhow!("Active transaction handle {} not found", tx_id))?;
                        let result = run_async(tx.query(&sql, &params));
                        caller.data_mut().active_transactions.insert(tx_id, tx);
                        let rows = result?;
                        let row_count = rows.len();
                        let json = serde_json::to_string(&rows).context("Failed to serialize query rows to JSON")?;
                        Ok((sql, row_count, json))
                    })() {
                        Ok((sql, count, json)) => (Some(sql), Ok((count, json))),
                        Err(e) => (None, Err(e)),
                    };

                    let duration_us = start.elapsed().as_micros() as u64;
                    let (status, detail, target) = match &res {
                        Ok((count, _)) => ("ok", Some(format!("rows returned: {}", count)), sql_captured.unwrap_or_default()),
                        Err(e) => ("error", Some(e.to_string()), sql_captured.unwrap_or_default()),
                    };
                    caller.data_mut().active_host_spans.push(crate::telemetry::HostCallSpan {
                        call_type: "db:query".to_string(),
                        target,
                        duration_us,
                        status: status.to_string(),
                        detail,
                    });

                    let resp = match res {
                        Ok((_, rows_str)) => serde_json::json!({ "ok": rows_str }),
                        Err(e) => serde_json::json!({ "err": format!("{:#}", e) }),
                    };
                    write_string_to_caller(&mut caller, &resp.to_string()).unwrap_or(0)
                },
            )
            .map_err(|e| anyhow!("{:#}", e))?;

        linker
            .func_wrap(
                "host_db",
                "commit_tx",
                |mut caller: Caller<'_, HostState>, tx_id: u64| -> u64 {
                    let start = std::time::Instant::now();
                    let res: Result<()> = (|| {
                        let tx = caller
                            .data_mut()
                            .active_transactions
                            .remove(&tx_id)
                            .ok_or_else(|| anyhow!("Active transaction handle {} not found", tx_id))?;
                        run_async(tx.commit())
                    })();
                    let duration_us = start.elapsed().as_micros() as u64;
                    let status = if res.is_ok() { "ok" } else { "error" };
                    caller.data_mut().active_host_spans.push(crate::telemetry::HostCallSpan {
                        call_type: "db:commit".to_string(),
                        target: format!("tx:{}", tx_id),
                        duration_us,
                        status: status.to_string(),
                        detail: None,
                    });

                    let resp = match res {
                        Ok(_) => serde_json::json!({ "ok": true }),
                        Err(e) => serde_json::json!({ "err": format!("{:#}", e) }),
                    };
                    write_string_to_caller(&mut caller, &resp.to_string()).unwrap_or(0)
                },
            )
            .map_err(|e| anyhow!("{:#}", e))?;

        linker
            .func_wrap(
                "host_db",
                "rollback_tx",
                |mut caller: Caller<'_, HostState>, tx_id: u64| -> u64 {
                    let start = std::time::Instant::now();
                    let res: Result<()> = (|| {
                        let tx = caller
                            .data_mut()
                            .active_transactions
                            .remove(&tx_id)
                            .ok_or_else(|| anyhow!("Active transaction handle {} not found", tx_id))?;
                        run_async(tx.rollback())
                    })();
                    let duration_us = start.elapsed().as_micros() as u64;
                    let status = if res.is_ok() { "ok" } else { "error" };
                    caller.data_mut().active_host_spans.push(crate::telemetry::HostCallSpan {
                        call_type: "db:rollback".to_string(),
                        target: format!("tx:{}", tx_id),
                        duration_us,
                        status: status.to_string(),
                        detail: None,
                    });

                    let resp = match res {
                        Ok(_) => serde_json::json!({ "ok": true }),
                        Err(e) => serde_json::json!({ "err": format!("{:#}", e) }),
                    };
                    write_string_to_caller(&mut caller, &resp.to_string()).unwrap_or(0)
                },
            )
            .map_err(|e| anyhow!("{:#}", e))?;

        Ok(())
    }

}
