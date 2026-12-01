//! Shared Chassis Configuration Access (`host_config`)
//!
//! Provides read-only access to centralized, hot-loadable chassis configuration
//! values across all sandboxed fluxcells.

use serde::de::DeserializeOwned;

#[cfg(target_arch = "wasm32")]
mod host_config {
    #[link(wasm_import_module = "host_config")]
    unsafe extern "C" {
        pub fn get(key_ptr: u32, key_len: u32) -> u64;
        pub fn get_app_config(app_ptr: u32, app_len: u32) -> u64;
    }
}

#[allow(dead_code)]
fn parse_host_json_resp<T: DeserializeOwned>(s: &str) -> Result<T, String> {
    let val: serde_json::Value = serde_json::from_str(s)
        .map_err(|e| format!("Failed to parse host response '{}': {}", s, e))?;
    if let Some(err) = val.get("err").and_then(|e| e.as_str()) {
        return Err(err.to_string());
    }
    if let Some(ok_val) = val.get("ok") {
        return serde_json::from_value(ok_val.clone())
            .map_err(|e| format!("Failed to deserialize host response value from '{}': {}", s, e));
    }
    Err("Unknown host config error".to_string())
}

#[cfg(target_arch = "wasm32")]
fn parse_host_resp<T: DeserializeOwned>(packed: u64) -> Result<T, String> {
    let s = crate::abi::read_guest_string(packed);
    parse_host_json_resp(&s)
}

/// Global client for reading shared chassis configuration.
pub struct Config;

impl Config {
    /// Retrieves a string configuration value for the given key.
    pub fn get(key: &str) -> Option<String> {
        #[cfg(target_arch = "wasm32")]
        {
            let packed = unsafe {
                host_config::get(key.as_ptr() as u32, key.len() as u32)
            };
            parse_host_resp::<Option<String>>(packed).unwrap_or(None)
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            std::env::var(key)
                .or_else(|_| std::env::var(format!("FLUX__CONFIG__{}", key.to_uppercase())))
                .ok()
        }
    }

    /// Retrieves a configuration value or returns the provided default.
    pub fn get_or(key: &str, default: &str) -> String {
        Self::get(key).unwrap_or_else(|| default.to_string())
    }

    /// Retrieves merged per-fluxcell, per-app configuration JSON (`[fluxcells.<name>.config]`
    /// overlaid with `[fluxcells.<name>.apps.<app_id>]`).
    pub fn get_app_config(app_id: &str) -> serde_json::Value {
        #[cfg(target_arch = "wasm32")]
        {
            let packed = unsafe { host_config::get_app_config(app_id.as_ptr() as u32, app_id.len() as u32) };
            parse_host_resp::<serde_json::Value>(packed).unwrap_or_else(|_| serde_json::json!({}))
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = app_id;
            serde_json::json!({})
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_config_get_or() {
        assert_eq!(Config::get_or("non_existent_key_123", "default_val"), "default_val");
    }
}
