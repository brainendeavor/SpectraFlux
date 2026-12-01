//! Privileged Host Transactional Mailer Capability (`host_mailer`)
//!
//! Dispatches branded emails through the host's configured provider (`[mailer.apps.<id>]`)
//! without exposing SMTP/API credentials to guest WASM fluxcells.
//! Requires `mailer` in `[fluxcells.<name>].capabilities`.

use serde::{Deserialize, Serialize};

#[cfg(target_arch = "wasm32")]
mod host_mailer {
    #[link(wasm_import_module = "host_mailer")]
    unsafe extern "C" {
        pub fn send(req_ptr: u32, req_len: u32) -> u64;
        pub fn get_branding(app_ptr: u32, app_len: u32) -> u64;
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AppEmailBranding {
    pub app_name: String,
    pub logo_url: Option<String>,
    pub accent_color: Option<String>,
    pub base_url: String,
}

#[cfg(target_arch = "wasm32")]
fn parse_resp<T: serde::de::DeserializeOwned>(packed: u64) -> Result<T, String> {
    let s = crate::abi::read_guest_string(packed);
    let val: serde_json::Value = serde_json::from_str(&s)
        .map_err(|e| format!("Failed to parse host_mailer response: {}", e))?;
    if let Some(err) = val.get("err").and_then(|e| e.as_str()) {
        return Err(err.to_string());
    }
    if let Some(ok) = val.get("ok") {
        return serde_json::from_value(ok.clone())
            .map_err(|e| format!("Failed to decode host_mailer payload: {}", e));
    }
    Err("Malformed host_mailer response".to_string())
}

pub struct Mailer;

impl Mailer {
    pub fn send(
        app_id: &str,
        to: &str,
        subject: &str,
        html: &str,
        text: &str,
    ) -> Result<(), String> {
        #[cfg(target_arch = "wasm32")]
        {
            let body = serde_json::json!({
                "app_id": app_id,
                "to": to,
                "subject": subject,
                "html": html,
                "text": text,
            })
            .to_string();
            let packed = unsafe { host_mailer::send(body.as_ptr() as u32, body.len() as u32) };
            let _: bool = parse_resp(packed)?;
            Ok(())
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = (app_id, to, subject, html, text);
            Ok(())
        }
    }

    pub fn get_branding(app_id: &str) -> Result<AppEmailBranding, String> {
        #[cfg(target_arch = "wasm32")]
        {
            let packed = unsafe { host_mailer::get_branding(app_id.as_ptr() as u32, app_id.len() as u32) };
            parse_resp(packed)
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = app_id;
            Ok(AppEmailBranding {
                app_name: "SpectraFlux".to_string(),
                logo_url: None,
                accent_color: Some("#38bdf8".to_string()),
                base_url: "http://127.0.0.1:8081".to_string(),
            })
        }
    }
}
