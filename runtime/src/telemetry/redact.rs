use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::time::{SystemTime, UNIX_EPOCH};

use super::trace::DomainOperationTrace;

/// Controls how HTTP/queue payloads (`initial_input`, `terminal_output`, step previews)
/// are captured and exposed in SpectraFlux domain traces.
///
/// Standardized with SpectraPG's `ParamCaptureMode` (`none | redacted | safe | raw`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TracePayloadMode {
    /// Do not capture or expose trace input/output payloads.
    None = 0,
    /// Strict compliance: preserve JSON structure/keys, mask every leaf value as `[REDACTED:<type>]`.
    Redacted = 1,
    /// Default (DX + safety): keep non-sensitive scalars visible while masking sensitive keys
    /// (passwords, tokens, secrets, OTPs, cookies, auth headers), emails, JWTs, API key prefixes,
    /// password hashes, and long strings (> 64 bytes).
    #[default]
    Safe = 2,
    /// Full payload capture (bounded per string value) for local debugging.
    Raw = 3,
}

impl TracePayloadMode {
    pub fn from_str_lossy(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "none" | "off" => Some(Self::None),
            "redacted" | "redact" | "masked" => Some(Self::Redacted),
            "safe" | "smart" => Some(Self::Safe),
            "raw" | "full" => Some(Self::Raw),
            _ => None,
        }
    }

    pub fn to_u8(self) -> u8 {
        match self {
            Self::None => 0,
            Self::Redacted => 1,
            Self::Safe => 2,
            Self::Raw => 3,
        }
    }

    pub fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::None,
            1 => Self::Redacted,
            2 => Self::Safe,
            3 => Self::Raw,
            _ => Self::Safe,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Redacted => "redacted",
            Self::Safe => "safe",
            Self::Raw => "raw",
        }
    }
}

pub(crate) fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub const DEFAULT_MAX_RAW_STRING_BYTES: usize = 512;

const SENSITIVE_KEY_FRAGMENTS: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "passphrase",
    "secret",
    "token",
    "api_key",
    "apikey",
    "auth",
    "bearer",
    "jwt",
    "session",
    "cookie",
    "credential",
    "private_key",
    "privatekey",
    "otp",
    "passcode",
    "pin",
    "ssn",
    "credit_card",
    "creditcard",
    "card_number",
    "cardnumber",
    "cvv",
    "cvc",
    "salt",
    "hash",
    "recovery_code",
    "verify_url",
    "magic_link",
];

const EXACT_SENSITIVE_KEYS: &[&str] = &["code", "pass", "key", "sig", "signature"];

pub fn is_sensitive_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    if EXACT_SENSITIVE_KEYS.iter().any(|k| *k == lower) {
        return true;
    }
    SENSITIVE_KEY_FRAGMENTS.iter().any(|frag| lower.contains(frag))
}

pub fn is_sensitive_text_value(val: &str) -> bool {
    let trimmed = val.trim();
    if trimmed.len() > 64 {
        return true;
    }
    // Email-like pattern: local@domain.tld
    if let Some((local, domain)) = trimmed.split_once('@') {
        if !local.is_empty() && domain.contains('.') && !trimmed.contains(' ') {
            return true;
        }
    }
    // JWT pattern: eyJ<base64>.<base64>.<base64>
    if trimmed.starts_with("eyJ") && trimmed.matches('.').count() == 2 {
        return true;
    }
    // Password hash prefixes (Argon2, bcrypt, scrypt, pbkdf2)
    if trimmed.starts_with("$argon2")
        || trimmed.starts_with("$2a$")
        || trimmed.starts_with("$2b$")
        || trimmed.starts_with("$2y$")
        || trimmed.starts_with("$scrypt$")
        || trimmed.starts_with("$pbkdf2")
    {
        return true;
    }
    // Common secret/token prefixes
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("bearer ")
        || lower.starts_with("basic ")
        || trimmed.starts_with("sk_")
        || trimmed.starts_with("pk_")
        || trimmed.starts_with("ghp_")
        || trimmed.starts_with("gho_")
        || trimmed.starts_with("xoxb-")
        || trimmed.starts_with("AKIA")
        || trimmed.starts_with("re_")
    {
        return true;
    }
    false
}

fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = s[..end].to_string();
    out.push_str("…");
    out
}

fn redacted_leaf(val: &Value) -> Value {
    let kind = match val {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    };
    Value::String(format!("[REDACTED:{}]", kind))
}

fn sanitize_value_inner(val: &Value, mode: TracePayloadMode, max_str_bytes: usize) -> Value {
    match mode {
        TracePayloadMode::None => Value::Null,
        TracePayloadMode::Redacted => match val {
            Value::Null => Value::Null,
            Value::Object(map) => {
                let mut out = Map::with_capacity(map.len());
                for (k, v) in map {
                    out.insert(k.clone(), sanitize_value_inner(v, mode, max_str_bytes));
                }
                Value::Object(out)
            }
            Value::Array(arr) => Value::Array(
                arr.iter()
                    .map(|v| sanitize_value_inner(v, mode, max_str_bytes))
                    .collect(),
            ),
            other => redacted_leaf(other),
        },
        TracePayloadMode::Safe => match val {
            Value::Null | Value::Bool(_) | Value::Number(_) => val.clone(),
            Value::String(s) => {
                if s.starts_with("[REDACTED") {
                    Value::String(s.clone())
                } else if is_sensitive_text_value(s) {
                    Value::String("[REDACTED:text]".to_string())
                } else {
                    Value::String(truncate_utf8(s, max_str_bytes))
                }
            }
            Value::Array(arr) => Value::Array(
                arr.iter()
                    .map(|v| sanitize_value_inner(v, mode, max_str_bytes))
                    .collect(),
            ),
            Value::Object(map) => {
                let mut out = Map::with_capacity(map.len());
                for (k, v) in map {
                    if is_sensitive_key(k) {
                        out.insert(
                            k.clone(),
                            Value::String("[REDACTED:sensitive]".to_string()),
                        );
                    } else {
                        out.insert(k.clone(), sanitize_value_inner(v, mode, max_str_bytes));
                    }
                }
                Value::Object(out)
            }
        },
        TracePayloadMode::Raw => match val {
            Value::String(s) => Value::String(truncate_utf8(s, max_str_bytes)),
            Value::Array(arr) => Value::Array(
                arr.iter()
                    .map(|v| sanitize_value_inner(v, mode, max_str_bytes))
                    .collect(),
            ),
            Value::Object(map) => {
                let mut out = Map::with_capacity(map.len());
                for (k, v) in map {
                    out.insert(k.clone(), sanitize_value_inner(v, mode, max_str_bytes));
                }
                Value::Object(out)
            }
            other => other.clone(),
        },
    }
}

pub fn sanitize_json_value(val: &Value, mode: TracePayloadMode) -> Value {
    sanitize_value_inner(val, mode, DEFAULT_MAX_RAW_STRING_BYTES)
}

pub fn sanitize_optional_json(val: &Option<Value>, mode: TracePayloadMode) -> Option<Value> {
    match mode {
        TracePayloadMode::None => None,
        _ => val.as_ref().map(|v| sanitize_json_value(v, mode)),
    }
}

/// Applies `mode` to all payload fields of a `DomainOperationTrace`.
///
/// Safe to call both on write (`record_trace`) and retroactively on read (`get_trace`),
/// ensuring that dialing to a stricter mode immediately redacts already-captured traces.
pub fn sanitize_trace(trace: &DomainOperationTrace, mode: TracePayloadMode) -> DomainOperationTrace {
    let mut out = trace.clone();
    out.initial_input = sanitize_json_value(&trace.initial_input, mode);
    out.terminal_output = sanitize_optional_json(&trace.terminal_output, mode);
    for step in &mut out.steps {
        step.input_preview = sanitize_optional_json(&step.input_preview, mode);
        step.output_preview = sanitize_optional_json(&step.output_preview, mode);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_safe_mode_redacts_authn_passwords_tokens_and_emails() {
        let login_req = json!({
            "email": "alice@example.com",
            "password": "CorrectHorseBatteryStaple!",
            "remember_me": true,
            "tenant_id": "app-42"
        });
        let safe = sanitize_json_value(&login_req, TracePayloadMode::Safe);
        assert_eq!(safe["email"], json!("[REDACTED:text]"));
        assert_eq!(safe["password"], json!("[REDACTED:sensitive]"));
        assert_eq!(safe["remember_me"], json!(true));
        assert_eq!(safe["tenant_id"], json!("app-42"));

        let login_resp = json!({
            "access_token": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig",
            "refresh_token": "short-refresh",
            "user": {
                "id": "usr-123",
                "password_hash": "$2b$12$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234"
            }
        });
        let safe_resp = sanitize_json_value(&login_resp, TracePayloadMode::Safe);
        assert_eq!(safe_resp["access_token"], json!("[REDACTED:sensitive]"));
        assert_eq!(safe_resp["refresh_token"], json!("[REDACTED:sensitive]"));
        assert_eq!(safe_resp["user"]["id"], json!("usr-123"));
        assert_eq!(safe_resp["user"]["password_hash"], json!("[REDACTED:sensitive]"));
    }

    #[test]
    fn test_redacted_and_none_modes() {
        let payload = json!({
            "orderId": "ord-42",
            "count": 3,
            "ok": true
        });
        let redacted = sanitize_json_value(&payload, TracePayloadMode::Redacted);
        assert_eq!(redacted["orderId"], json!("[REDACTED:string]"));
        assert_eq!(redacted["count"], json!("[REDACTED:number]"));
        assert_eq!(redacted["ok"], json!("[REDACTED:bool]"));

        let none = sanitize_json_value(&payload, TracePayloadMode::None);
        assert_eq!(none, Value::Null);
    }

    #[test]
    fn test_raw_mode_preserves_values_with_truncation() {
        let payload = json!({
            "email": "alice@example.com",
            "password": "secret-dev-password"
        });
        let raw = sanitize_json_value(&payload, TracePayloadMode::Raw);
        assert_eq!(raw["email"], json!("alice@example.com"));
        assert_eq!(raw["password"], json!("secret-dev-password"));
    }

    #[test]
    fn test_password_hash_value_detected_even_under_benign_key() {
        let payload = json!({
            "val": "$2b$12$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234"
        });
        let safe = sanitize_json_value(&payload, TracePayloadMode::Safe);
        assert_eq!(safe["val"], json!("[REDACTED:text]"));
    }
}
