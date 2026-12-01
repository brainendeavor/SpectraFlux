//! Privileged Host Cryptographic Capabilities (`host_crypto`)
//!
//! Keeps Argon2id (19 MiB/hash native CPU) and private JWT signing keys strictly
//! inside the SpectraFlux host runtime — zero secrets ever enter WASM linear memory.
//! Requires `crypto.password` and/or `crypto.jwt` in `[fluxcells.<name>].capabilities`.

use serde::de::DeserializeOwned;
use serde::Serialize;

#[cfg(target_arch = "wasm32")]
mod host_crypto {
    #[link(wasm_import_module = "host_crypto")]
    unsafe extern "C" {
        pub fn argon2_hash(pw_ptr: u32, pw_len: u32) -> u64;
        pub fn argon2_verify_ct(req_ptr: u32, req_len: u32) -> u64;
        pub fn jwt_sign(req_ptr: u32, req_len: u32) -> u64;
        pub fn jwt_verify(req_ptr: u32, req_len: u32) -> u64;
        pub fn jwks_json(app_ptr: u32, app_len: u32) -> u64;
    }
}

#[cfg(target_arch = "wasm32")]
fn parse_resp<T: DeserializeOwned>(packed: u64) -> Result<T, String> {
    let s = crate::abi::read_guest_string(packed);
    let val: serde_json::Value = serde_json::from_str(&s)
        .map_err(|e| format!("Failed to parse host_crypto response: {}", e))?;
    if let Some(err) = val.get("err").and_then(|e| e.as_str()) {
        return Err(err.to_string());
    }
    if let Some(ok) = val.get("ok") {
        return serde_json::from_value(ok.clone())
            .map_err(|e| format!("Failed to decode host_crypto payload: {}", e));
    }
    Err("Malformed host_crypto response".to_string())
}

pub struct Crypto;

impl Crypto {
    /// Hashes a password with OWASP Argon2id on the host's native blocking pool.
    pub fn argon2_hash(password: &str) -> Result<String, String> {
        #[cfg(target_arch = "wasm32")]
        {
            let packed = unsafe { host_crypto::argon2_hash(password.as_ptr() as u32, password.len() as u32) };
            parse_resp(packed)
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = password;
            Err("host_crypto::argon2_hash requires wasm32 guest runtime".to_string())
        }
    }

    /// Verifies a password in constant time (executing dummy Argon2id work when `stored_hash` is `None`).
    pub fn argon2_verify_ct(password: &str, stored_hash: Option<&str>) -> Result<bool, String> {
        #[cfg(target_arch = "wasm32")]
        {
            let body = serde_json::json!({ "password": password, "stored_hash": stored_hash }).to_string();
            let packed = unsafe { host_crypto::argon2_verify_ct(body.as_ptr() as u32, body.len() as u32) };
            parse_resp(packed)
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = (password, stored_hash);
            Err("host_crypto::argon2_verify_ct requires wasm32 guest runtime".to_string())
        }
    }

    /// Mints a signed JWT using the host's `KeyManager` (RS256, EdDSA, or HS256).
    pub fn jwt_sign<C: Serialize>(app_id: &str, claims: &C) -> Result<String, String> {
        #[cfg(target_arch = "wasm32")]
        {
            let body = serde_json::json!({ "app_id": app_id, "claims": claims }).to_string();
            let packed = unsafe { host_crypto::jwt_sign(body.as_ptr() as u32, body.len() as u32) };
            parse_resp(packed)
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = (app_id, claims);
            Err("host_crypto::jwt_sign requires wasm32 guest runtime".to_string())
        }
    }

    /// Verifies a JWT issued by the host's `KeyManager`.
    pub fn jwt_verify<C: DeserializeOwned>(app_id: &str, token: &str) -> Result<C, String> {
        #[cfg(target_arch = "wasm32")]
        {
            let body = serde_json::json!({ "app_id": app_id, "token": token }).to_string();
            let packed = unsafe { host_crypto::jwt_verify(body.as_ptr() as u32, body.len() as u32) };
            parse_resp(packed)
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = (app_id, token);
            Err("host_crypto::jwt_verify requires wasm32 guest runtime".to_string())
        }
    }

    /// Fetches the public JWKS JSON document (`{ "keys": [...] }`) for an app (or global `""`).
    pub fn jwks_json(app_id: &str) -> Result<serde_json::Value, String> {
        #[cfg(target_arch = "wasm32")]
        {
            let packed = unsafe { host_crypto::jwks_json(app_id.as_ptr() as u32, app_id.len() as u32) };
            parse_resp(packed)
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = app_id;
            Ok(serde_json::json!({ "keys": [] }))
        }
    }
}
