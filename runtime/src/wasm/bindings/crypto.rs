use crate::wasm::abi::{read_string_from_caller, write_string_to_caller_async};
use crate::wasm::host_state::HostState;
use crate::wasm::WasmHost;
use anyhow::{anyhow, Result};
use wasmtime::{Caller, Linker};

impl WasmHost {
    pub(super) fn bind_host_crypto(&self, linker: &mut Linker<HostState>) -> Result<()> {
        fn hash_handler<'a>(
            mut caller: Caller<'a, HostState>,
            (pw_ptr, pw_len): (u32, u32),
        ) -> Box<dyn std::future::Future<Output = u64> + Send + 'a> {
            Box::new(async move {
                let res: Result<String> = async {
                    if !caller.data().has_capability("crypto.password") {
                        return Err(anyhow!("Capability 'crypto.password' not granted"));
                    }
                    let pw = read_string_from_caller(&mut caller, pw_ptr, pw_len)?;
                    crate::auth_core::password::hash_password(pw).await
                }
                .await;
                let resp = match res {
                    Ok(h) => serde_json::json!({ "ok": h }),
                    Err(e) => serde_json::json!({ "err": format!("{:#}", e) }),
                };
                write_string_to_caller_async(&mut caller, &resp.to_string())
                    .await
                    .unwrap_or(0)
            })
        }

        fn verify_handler<'a>(
            mut caller: Caller<'a, HostState>,
            (req_ptr, req_len): (u32, u32),
        ) -> Box<dyn std::future::Future<Output = u64> + Send + 'a> {
            Box::new(async move {
                let res: Result<bool> = async {
                    if !caller.data().has_capability("crypto.password") {
                        return Err(anyhow!("Capability 'crypto.password' not granted"));
                    }
                    let req_str = read_string_from_caller(&mut caller, req_ptr, req_len)?;
                    let val: serde_json::Value = serde_json::from_str(&req_str)?;
                    let pw = val
                        .get("password")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    let stored = val
                        .get("stored_hash")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string());
                    crate::auth_core::password::verify_password_constant_time(pw, stored).await
                }
                .await;
                let resp = match res {
                    Ok(ok) => serde_json::json!({ "ok": ok }),
                    Err(e) => serde_json::json!({ "err": format!("{:#}", e) }),
                };
                write_string_to_caller_async(&mut caller, &resp.to_string())
                    .await
                    .unwrap_or(0)
            })
        }

        fn jwt_sign_handler<'a>(
            mut caller: Caller<'a, HostState>,
            (req_ptr, req_len): (u32, u32),
        ) -> Box<dyn std::future::Future<Output = u64> + Send + 'a> {
            Box::new(async move {
                let res: Result<String> = async {
                    if !caller.data().has_capability("crypto.jwt") {
                        return Err(anyhow!("Capability 'crypto.jwt' not granted"));
                    }
                    let req_str = read_string_from_caller(&mut caller, req_ptr, req_len)?;
                    let val: serde_json::Value = serde_json::from_str(&req_str)?;
                    let app_id = val
                        .get("app_id")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    let claims: crate::auth_core::jwt::AccessTokenClaims = serde_json::from_value(
                        val.get("claims").cloned().unwrap_or(serde_json::Value::Null),
                    )?;
                    let signing_cfg = if let Some(ref ds) = caller.data().dynamic_state {
                        ds.load()
                            .config
                            .auth
                            .resolve_for_app(if app_id.is_empty() {
                                None
                            } else {
                                Some(&app_id)
                            })
                            .signing
                    } else {
                        crate::config::AuthSigningConfig::default()
                    };
                    let km = caller.data().key_manager.clone();
                    #[cfg(feature = "postgres")]
                    let pg_pool = caller
                        .data()
                        .db_registry
                        .as_ref()
                        .and_then(|r| r.default_pg_pool());
                    km.mint_jwt(
                        &app_id,
                        &claims,
                        &signing_cfg,
                        #[cfg(feature = "postgres")]
                        pg_pool.as_ref(),
                    )
                    .await
                }
                .await;
                let resp = match res {
                    Ok(jwt) => serde_json::json!({ "ok": jwt }),
                    Err(e) => serde_json::json!({ "err": format!("{:#}", e) }),
                };
                write_string_to_caller_async(&mut caller, &resp.to_string())
                    .await
                    .unwrap_or(0)
            })
        }

        fn jwt_verify_handler<'a>(
            mut caller: Caller<'a, HostState>,
            (req_ptr, req_len): (u32, u32),
        ) -> Box<dyn std::future::Future<Output = u64> + Send + 'a> {
                Box::new(async move {
                    let res: Result<crate::auth_core::jwt::AccessTokenClaims> = async {
                        if !caller.data().has_capability("crypto.jwt") {
                            return Err(anyhow!("Capability 'crypto.jwt' not granted"));
                        }
                        let req_str = read_string_from_caller(&mut caller, req_ptr, req_len)?;
                        let val: serde_json::Value = serde_json::from_str(&req_str)?;
                        let app_id = val
                            .get("app_id")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        let token = val
                            .get("token")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        let signing_cfg = if let Some(ref ds) = caller.data().dynamic_state {
                            ds.load()
                                .config
                                .auth
                                .resolve_for_app(if app_id.is_empty() {
                                    None
                                } else {
                                    Some(&app_id)
                                })
                                .signing
                        } else {
                            crate::config::AuthSigningConfig::default()
                        };
                        let km = caller.data().key_manager.clone();
                        #[cfg(feature = "postgres")]
                        let pg_pool = caller
                            .data()
                            .db_registry
                            .as_ref()
                            .and_then(|r| r.default_pg_pool());
                        km.verify_jwt(
                            &app_id,
                            &token,
                            &signing_cfg,
                            #[cfg(feature = "postgres")]
                            pg_pool.as_ref(),
                        )
                        .await
                    }
                    .await;
                    let resp = match res {
                        Ok(claims) => serde_json::json!({ "ok": claims }),
                        Err(e) => serde_json::json!({ "err": format!("{:#}", e) }),
                    };
                    write_string_to_caller_async(&mut caller, &resp.to_string())
                        .await
                        .unwrap_or(0)
                })
            }

        fn jwks_handler<'a>(
            mut caller: Caller<'a, HostState>,
            (app_ptr, app_len): (u32, u32),
        ) -> Box<dyn std::future::Future<Output = u64> + Send + 'a> {
            Box::new(async move {
                let res: Result<serde_json::Value> = async {
                    if !caller.data().has_capability("crypto.jwt") {
                        return Err(anyhow!("Capability 'crypto.jwt' not granted"));
                    }
                    let app_id = if app_len == 0 {
                        String::new()
                    } else {
                        read_string_from_caller(&mut caller, app_ptr, app_len)?
                    };
                    let signing_cfg = if let Some(ref ds) = caller.data().dynamic_state {
                        ds.load()
                            .config
                            .auth
                            .resolve_for_app(if app_id.is_empty() {
                                None
                            } else {
                                Some(&app_id)
                            })
                            .signing
                    } else {
                        crate::config::AuthSigningConfig::default()
                    };
                    let km = caller.data().key_manager.clone();
                    #[cfg(feature = "postgres")]
                    let pg_pool = caller
                        .data()
                        .db_registry
                        .as_ref()
                        .and_then(|r| r.default_pg_pool());
                    Ok(km
                        .get_jwks_json(
                            &app_id,
                            &signing_cfg,
                            #[cfg(feature = "postgres")]
                            pg_pool.as_ref(),
                        )
                        .await)
                }
                .await;
                let resp = match res {
                    Ok(jwks) => serde_json::json!({ "ok": jwks }),
                    Err(e) => serde_json::json!({ "err": format!("{:#}", e) }),
                };
                write_string_to_caller_async(&mut caller, &resp.to_string())
                    .await
                    .unwrap_or(0)
            })
        }

        linker
            .func_wrap_async("host_crypto", "argon2_hash", hash_handler)
            .map_err(|e| anyhow!("{:#}", e))?;
        linker
            .func_wrap_async("host_crypto", "argon2_verify_ct", verify_handler)
            .map_err(|e| anyhow!("{:#}", e))?;
        linker
            .func_wrap_async("host_crypto", "jwt_sign", jwt_sign_handler)
            .map_err(|e| anyhow!("{:#}", e))?;
        linker
            .func_wrap_async("host_crypto", "jwt_verify", jwt_verify_handler)
            .map_err(|e| anyhow!("{:#}", e))?;
        linker
            .func_wrap_async("host_crypto", "jwks_json", jwks_handler)
            .map_err(|e| anyhow!("{:#}", e))?;
        Ok(())
    }
}
