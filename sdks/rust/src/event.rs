//! Asynchronous Event Processing & Verdict Envelopes
//!
//! Provides parsing, CloudEvents 1.0 extraction, and verdict encoding
//! for broker event streams dispatched by the SpectraFlux chassis.

use std::collections::HashMap;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

/// Standard CloudEvents 1.0 JSON structured envelope with HLC and GraphQL extension attributes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CloudEventEnvelope<T = serde_json::Value> {
    pub specversion: String,
    pub id: String,
    pub source: String,
    #[serde(rename = "type")]
    pub event_type: String,
    pub time: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub datacontenttype: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hlc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<T>,
}

/// Context of an incoming broker message dispatched to the Fluxcell.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventContext {
    pub specversion: String,
    pub event_id: String,
    pub source: String,
    pub event_type: String,
    pub time: String,
    pub topic: String,
    pub hlc: String,
    pub operation: String,
    #[serde(default)]
    pub headers: HashMap<String, String>,
    pub payload: Vec<u8>,
}

impl EventContext {
    /// Decodes an `EventContext` from raw payload bytes or structured JSON.
    pub fn from_bytes(bytes: &[u8]) -> Self {
        if let Ok(val) = serde_json::from_slice::<serde_json::Value>(bytes) {
            let specversion = val.pointer("/specversion")
                .and_then(|v| v.as_str())
                .unwrap_or("1.0")
                .to_string();

            let event_id = val.pointer("/id")
                .or_else(|| val.pointer("/requestId"))
                .or_else(|| val.pointer("/commandId"))
                .or_else(|| val.pointer("/event_id"))
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();

            let source = val.pointer("/source")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();

            let event_type = val.pointer("/type")
                .or_else(|| val.pointer("/event_type"))
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();

            let time = val.pointer("/time")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();

            let topic = val.pointer("/topic")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();

            let hlc = val.pointer("/hlc")
                .map(|v| {
                    if v.is_string() {
                        v.as_str().unwrap_or_default().to_string()
                    } else {
                        v.to_string()
                    }
                })
                .unwrap_or_default();

            let operation = val.pointer("/operation")
                .or_else(|| val.pointer("/operationName"))
                .or_else(|| val.pointer("/gql/operationName"))
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();

            let mut headers = HashMap::new();
            if let Some(h_val) = val.pointer("/headers").or_else(|| val.pointer("/_headers")) {
                if let Some(map) = h_val.as_object() {
                    for (k, v) in map {
                        if let Some(s) = v.as_str() {
                            headers.insert(k.clone(), s.to_string());
                        }
                    }
                }
            }

            Self {
                specversion,
                event_id,
                source,
                event_type,
                time,
                topic,
                hlc,
                operation,
                headers,
                payload: bytes.to_vec(),
            }
        } else {
            Self {
                specversion: "1.0".to_string(),
                event_id: String::new(),
                source: String::new(),
                event_type: String::new(),
                time: String::new(),
                topic: String::new(),
                hlc: String::new(),
                operation: String::new(),
                headers: HashMap::new(),
                payload: bytes.to_vec(),
            }
        }
    }

    /// Extracts the typed data payload from the event.
    ///
    /// Intelligently unwraps:
    /// 1. CloudEvents `data.variables` (GraphQL Mode B mutation variables)
    /// 2. CloudEvents `data.input`
    /// 3. Direct CloudEvents `data` object
    /// 4. Root payload fallback
    pub fn data<T: DeserializeOwned>(&self) -> Result<T, serde_json::Error> {
        if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&self.payload) {
            if let Some(data) = val.pointer("/data") {
                if let Some(vars) = data.pointer("/variables") {
                    if let Ok(res) = serde_json::from_value::<T>(vars.clone()) {
                        return Ok(res);
                    }
                }
                if let Some(input) = data.pointer("/input") {
                    if let Ok(res) = serde_json::from_value::<T>(input.clone()) {
                        return Ok(res);
                    }
                }
                if let Ok(res) = serde_json::from_value::<T>(data.clone()) {
                    return Ok(res);
                }
            }
            serde_json::from_value::<T>(val)
        } else {
            serde_json::from_slice::<T>(&self.payload)
        }
    }

    /// Deserializes the full typed `CloudEventEnvelope<T>`.
    pub fn cloudevent<T: DeserializeOwned>(&self) -> Result<CloudEventEnvelope<T>, serde_json::Error> {
        serde_json::from_slice(&self.payload)
    }

    /// Returns true if the message payload conforms to the CloudEvents 1.0 standard.
    pub fn is_cloudevent(&self) -> bool {
        self.specversion == "1.0" && !self.event_id.is_empty()
    }

    /// Retrieves an incoming transport or metadata header (case-insensitive lookup).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Deserializes the event payload as JSON into `T`.
    pub fn json<T: DeserializeOwned>(&self) -> Result<T, serde_json::Error> {
        serde_json::from_slice(&self.payload)
    }

    /// Extracts the authenticated user ID (`userId`, `user_id`, `sub`, or `http.headers.x-user-id`) if present.
    pub fn user_id(&self) -> Option<String> {
        if let Some(h) = self.header("x-user-id") {
            return Some(h.to_string());
        }
        if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&self.payload) {
            val.pointer("/userId")
                .or_else(|| val.pointer("/user_id"))
                .or_else(|| val.pointer("/sub"))
                .or_else(|| val.pointer("/data/userId"))
                .or_else(|| val.pointer("/data/variables/userId"))
                .or_else(|| val.pointer("/http/headers/x-user-id"))
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
        } else {
            None
        }
    }

    /// Extracts the tenant identifier (`tenantId`, `tenant_id`, `org_id`, or `http.headers.x-tenant-id`) if present.
    pub fn tenant_id(&self) -> Option<String> {
        if let Some(h) = self.header("x-tenant-id") {
            return Some(h.to_string());
        }
        if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&self.payload) {
            val.pointer("/tenantId")
                .or_else(|| val.pointer("/tenant_id"))
                .or_else(|| val.pointer("/org_id"))
                .or_else(|| val.pointer("/data/tenantId"))
                .or_else(|| val.pointer("/data/variables/tenantId"))
                .or_else(|| val.pointer("/http/headers/x-tenant-id"))
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
        } else {
            None
        }
    }

    /// Extracts the authenticated roles (`roles` array or comma-delimited `http.headers.x-user-roles`) if present.
    pub fn roles(&self) -> Vec<String> {
        if let Some(roles_str) = self.header("x-user-roles") {
            return roles_str
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
        }
        if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&self.payload) {
            if let Some(arr) = val.pointer("/roles").or_else(|| val.pointer("/data/roles")).and_then(|v| v.as_array()) {
                return arr
                    .iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect();
            }
            if let Some(roles_str) = val.pointer("/http/headers/x-user-roles").and_then(|v| v.as_str()) {
                return roles_str
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
            }
        }
        Vec::new()
    }

    /// Checks whether the caller possesses a specific role (case-insensitive).
    pub fn has_role(&self, role: &str) -> bool {
        self.roles().iter().any(|r| r.eq_ignore_ascii_case(role))
    }

    /// Executes a durable, idempotent step.
    /// If the step has already executed for this command/event ID,
    /// returns the cached result immediately without invoking `action`.
    pub fn step<F, T>(&self, step_name: &str, action: F) -> Result<T, String>
    where
        F: FnOnce() -> Result<T, String>,
        T: Serialize + DeserializeOwned,
    {
        if let Some(cached_json) = checkpoint::get_step(step_name) {
            if let Ok(val) = serde_json::from_str::<T>(&cached_json) {
                return Ok(val);
            }
        }

        let res = action()?;
        if let Ok(json_str) = serde_json::to_string(&res) {
            checkpoint::save_step(step_name, &json_str, 86_400);
        }
        Ok(res)
    }
}

pub mod checkpoint {
    #[cfg(target_arch = "wasm32")]
    #[link(wasm_import_module = "checkpoint")]
    unsafe extern "C" {
        safe fn get(step_ptr: u32, step_len: u32) -> u64;
        safe fn save(step_ptr: u32, step_len: u32, val_ptr: u32, val_len: u32, ttl_seconds: u64) -> u32;
    }

    /// Retrieves cached step result if present
    pub fn get_step(step_name: &str) -> Option<String> {
        #[cfg(target_arch = "wasm32")]
        {
            let bytes = step_name.as_bytes();
            let packed = get(bytes.as_ptr() as usize as u32, bytes.len() as u32);
            if packed == 0 {
                return None;
            }
            let ptr = (packed >> 32) as usize;
            let len = (packed & 0xFFFF_FFFF) as usize;
            let slice = unsafe { std::slice::from_raw_parts(ptr as *const u8, len) };
            let res = String::from_utf8(slice.to_vec()).ok();
            crate::abi::deallocate(ptr as *mut u8, len);
            res
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = step_name;
            None
        }
    }

    /// Saves step result with optional TTL in seconds
    pub fn save_step(step_name: &str, result_json: &str, ttl_seconds: u64) -> bool {
        #[cfg(target_arch = "wasm32")]
        {
            let s_bytes = step_name.as_bytes();
            let r_bytes = result_json.as_bytes();
            let res = save(
                s_bytes.as_ptr() as usize as u32,
                s_bytes.len() as u32,
                r_bytes.as_ptr() as usize as u32,
                r_bytes.len() as u32,
                ttl_seconds,
            );
            res != 0
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = (step_name, result_json, ttl_seconds);
            true
        }
    }
}

/// The outcome verdict returned after processing an event.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum EventVerdict {
    Ack,
    Nack(String),
    DeadLetter(String),
    IgnoredStaleHlc,
}

impl EventVerdict {
    /// Serializes the verdict into a standard JSON envelope matching the chassis expectation.
    pub fn to_json(&self) -> serde_json::Value {
        match self {
            Self::Ack => serde_json::json!({ "status": "ok" }),
            Self::Nack(err) => serde_json::json!({ "status": "nack", "error": err }),
            Self::DeadLetter(err) => serde_json::json!({ "status": "dead_letter", "error": err }),
            Self::IgnoredStaleHlc => serde_json::json!({ "status": "IGNORED_STALE_HLC" }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
    struct RecordVoteInput {
        #[serde(rename = "candidateId")]
        candidate_id: String,
        #[serde(rename = "voterId")]
        voter_id: String,
    }

    #[test]
    fn test_cloudevent_envelope_decoding() {
        let raw = serde_json::json!({
            "specversion": "1.0",
            "id": "019245fa-7b3c-71a2-9e8e-4a6f8b1c2d3e",
            "source": "/spectragql/edge-1",
            "type": "io.spectragql.command.recordvote",
            "time": "2026-10-03T22:15:30Z",
            "datacontenttype": "application/cloudevents+json",
            "hlc": "1727993730123-0001",
            "operation": "recordVote",
            "data": {
                "variables": {
                    "candidateId": "cand-42",
                    "voterId": "usr-99"
                }
            },
            "headers": {
                "ce-id": "019245fa-7b3c-71a2-9e8e-4a6f8b1c2d3e",
                "x-user-id": "usr-99",
                "x-user-roles": "voter,verified"
            }
        });

        let bytes = serde_json::to_vec(&raw).unwrap();
        let ctx = EventContext::from_bytes(&bytes);

        assert!(ctx.is_cloudevent());
        assert_eq!(ctx.specversion, "1.0");
        assert_eq!(ctx.event_id, "019245fa-7b3c-71a2-9e8e-4a6f8b1c2d3e");
        assert_eq!(ctx.source, "/spectragql/edge-1");
        assert_eq!(ctx.event_type, "io.spectragql.command.recordvote");
        assert_eq!(ctx.hlc, "1727993730123-0001");
        assert_eq!(ctx.operation, "recordVote");
        assert_eq!(ctx.header("ce-id"), Some("019245fa-7b3c-71a2-9e8e-4a6f8b1c2d3e"));
        assert_eq!(ctx.user_id(), Some("usr-99".to_string()));
        assert!(ctx.has_role("voter"));
        assert!(ctx.has_role("verified"));
        assert!(!ctx.has_role("admin"));

        // Test typed data extraction
        let vote: RecordVoteInput = ctx.data().expect("Should extract RecordVoteInput");
        assert_eq!(vote.candidate_id, "cand-42");
        assert_eq!(vote.voter_id, "usr-99");
    }

    #[test]
    fn test_cloudevent_direct_data_decoding() {
        let raw = serde_json::json!({
            "specversion": "1.0",
            "id": "ce-12345",
            "source": "/test",
            "type": "io.test.event",
            "time": "2026-10-03T00:00:00Z",
            "data": {
                "candidateId": "cand-99",
                "voterId": "usr-1"
            }
        });

        let bytes = serde_json::to_vec(&raw).unwrap();
        let ctx = EventContext::from_bytes(&bytes);

        assert!(ctx.is_cloudevent());
        let vote: RecordVoteInput = ctx.data().unwrap();
        assert_eq!(vote.candidate_id, "cand-99");
    }

    #[test]
    fn test_backward_compatibility_flat_json() {
        let raw = serde_json::json!({
            "id": "legacy-cmd-1",
            "topic": "events.orders",
            "hlc": "123456",
            "userId": "usr-legacy"
        });

        let bytes = serde_json::to_vec(&raw).unwrap();
        let ctx = EventContext::from_bytes(&bytes);

        assert_eq!(ctx.event_id, "legacy-cmd-1");
        assert_eq!(ctx.topic, "events.orders");
        assert_eq!(ctx.hlc, "123456");
        assert_eq!(ctx.user_id(), Some("usr-legacy".to_string()));
    }
}
