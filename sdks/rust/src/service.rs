//! Sandboxed Downstream Microservice Client (`host_service`)
//!
//! Provides a safe, ergonomic interface for invoking registered REST and GraphQL
//! microservices across the enterprise without raw socket access.

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

#[cfg(target_arch = "wasm32")]
mod host_service {
    #[link(wasm_import_module = "host_service")]
    unsafe extern "C" {
        pub fn call(req_ptr: u32, req_len: u32) -> u64;
        pub fn check_health(name_ptr: u32, name_len: u32) -> u64;
    }
}

/// Raw request envelope passed to the host
#[derive(Debug, Clone, Serialize, Deserialize)]
struct ServiceRequestPayload<'a> {
    service: &'a str,
    method: &'a str,
    path: &'a str,
    headers: Vec<(&'a str, &'a str)>,
    #[serde(skip_serializing_if = "Option::is_none")]
    body: Option<&'a str>,
}

/// Outbound HTTP response returned from a downstream microservice
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServiceResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

impl ServiceResponse {
    /// Returns true if HTTP status code indicates success (200..=299)
    pub fn is_success(&self) -> bool {
        (200..=299).contains(&self.status)
    }

    /// Deserializes the response body string as JSON
    pub fn json<T: DeserializeOwned>(&self) -> Result<T, String> {
        serde_json::from_str(&self.body)
            .map_err(|e| format!("Failed to parse response body as JSON: {}", e))
    }

    /// Retrieves the first matching header value (case-insensitive)
    pub fn header(&self, name: &str) -> Option<&str> {
        for (k, v) in &self.headers {
            if k.eq_ignore_ascii_case(name) {
                return Some(v.as_str());
            }
        }
        None
    }
}

/// Health report for an individual microservice returned by the chassis
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceHealthReport {
    pub name: String,
    pub status: String,
    pub service_type: String,
    pub endpoint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    pub latency_ms: u64,
    pub circuit_breaker: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_response: Option<String>,
}

#[allow(dead_code)]
fn parse_host_service_resp(s: &str) -> Result<ServiceResponse, String> {
    let val: serde_json::Value = serde_json::from_str(s)
        .map_err(|e| format!("Failed to parse host response '{}': {}", s, e))?;
    if let Some(err) = val.get("err").and_then(|e| e.as_str()) {
        return Err(err.to_string());
    }
    if let Some(ok_val) = val.get("ok") {
        return serde_json::from_value(ok_val.clone())
            .map_err(|e| format!("Failed to deserialize ServiceResponse from '{}': {}", s, e));
    }
    Err("Unknown host service response".to_string())
}

#[allow(dead_code)]
fn parse_host_health_resp(s: &str) -> Result<ServiceHealthReport, String> {
    let val: serde_json::Value = serde_json::from_str(s)
        .map_err(|e| format!("Failed to parse host health response '{}': {}", s, e))?;
    if let Some(err) = val.get("err").and_then(|e| e.as_str()) {
        return Err(err.to_string());
    }
    if let Some(ok_val) = val.get("ok") {
        return serde_json::from_value(ok_val.clone())
            .map_err(|e| format!("Failed to deserialize ServiceHealthReport from '{}': {}", s, e));
    }
    Err("Unknown host health check response".to_string())
}

#[cfg(target_arch = "wasm32")]
fn execute_host_call(req_json: &str) -> Result<ServiceResponse, String> {
    let packed = unsafe {
        host_service::call(req_json.as_ptr() as u32, req_json.len() as u32)
    };
    let s = crate::abi::read_guest_string(packed);
    parse_host_service_resp(&s)
}

#[cfg(not(target_arch = "wasm32"))]
fn execute_host_call(req_json: &str) -> Result<ServiceResponse, String> {
    let req: serde_json::Value = serde_json::from_str(req_json).map_err(|e| e.to_string())?;
    let path = req.get("path").and_then(|p| p.as_str()).unwrap_or("");
    Ok(ServiceResponse {
        status: 200,
        headers: vec![("content-type".to_string(), "application/json".to_string())],
        body: format!(r#"{{"mock":true,"path":"{}"}}"#, path),
    })
}

#[cfg(target_arch = "wasm32")]
fn execute_health_check(service_name: &str) -> Result<ServiceHealthReport, String> {
    let packed = unsafe {
        host_service::check_health(service_name.as_ptr() as u32, service_name.len() as u32)
    };
    let s = crate::abi::read_guest_string(packed);
    parse_host_health_resp(&s)
}

#[cfg(not(target_arch = "wasm32"))]
fn execute_health_check(service_name: &str) -> Result<ServiceHealthReport, String> {
    Ok(ServiceHealthReport {
        name: service_name.to_string(),
        status: "healthy".to_string(),
        service_type: "rest".to_string(),
        endpoint: format!("http://mock.internal/{}", service_name),
        http_status: Some(200),
        latency_ms: 5,
        circuit_breaker: "closed".to_string(),
        error: None,
        raw_response: Some(r#"{"status":"ok"}"#.to_string()),
    })
}

/// Handle to a named downstream microservice registered in the chassis
#[derive(Debug, Clone)]
pub struct Service {
    name: String,
}

impl Service {
    /// Opens a handle to a registered service by its symbolic name (e.g. "billing", "spectragql")
    pub fn open(name: impl Into<String>) -> Self {
        Self { name: name.into() }
    }

    /// Checks the reachability and health of this registered service
    pub fn check_health(&self) -> Result<ServiceHealthReport, String> {
        execute_health_check(&self.name)
    }

    /// Returns true if the service reported a "healthy" status
    pub fn is_healthy(&self) -> bool {
        self.check_health().map(|r| r.status == "healthy").unwrap_or(false)
    }

    /// Sends an HTTP GET request
    pub fn get(&self, path: &str) -> Result<ServiceResponse, String> {
        self.call("GET", path, &[], None)
    }

    /// Sends an HTTP POST request with a serialized JSON body
    pub fn post<T: Serialize>(&self, path: &str, body: &T) -> Result<ServiceResponse, String> {
        let json_body = serde_json::to_string(body)
            .map_err(|e| format!("Failed to serialize POST body: {}", e))?;
        self.call("POST", path, &[("Content-Type", "application/json")], Some(&json_body))
    }

    /// Sends an HTTP PUT request with a serialized JSON body
    pub fn put<T: Serialize>(&self, path: &str, body: &T) -> Result<ServiceResponse, String> {
        let json_body = serde_json::to_string(body)
            .map_err(|e| format!("Failed to serialize PUT body: {}", e))?;
        self.call("PUT", path, &[("Content-Type", "application/json")], Some(&json_body))
    }

    /// Sends an HTTP DELETE request
    pub fn delete(&self, path: &str) -> Result<ServiceResponse, String> {
        self.call("DELETE", path, &[], None)
    }

    /// Sends an HTTP PATCH request with a serialized JSON body
    pub fn patch<T: Serialize>(&self, path: &str, body: &T) -> Result<ServiceResponse, String> {
        let json_body = serde_json::to_string(body)
            .map_err(|e| format!("Failed to serialize PATCH body: {}", e))?;
        self.call("PATCH", path, &[("Content-Type", "application/json")], Some(&json_body))
    }

    /// Generic HTTP dispatch with explicit method, path, headers, and optional body string
    pub fn call(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: Option<&str>,
    ) -> Result<ServiceResponse, String> {
        let payload = ServiceRequestPayload {
            service: &self.name,
            method,
            path,
            headers: headers.to_vec(),
            body,
        };
        let req_json = serde_json::to_string(&payload)
            .map_err(|e| format!("Failed to serialize ServiceRequest: {}", e))?;
        execute_host_call(&req_json)
    }

    /// Sends a GraphQL mutation or query to this service endpoint.
    ///
    /// Formats `{ "query": query, "variables": variables }` and sends as HTTP POST.
    /// Unpacks GraphQL partial errors and deserializes the `data` field into `R`.
    pub fn mutate<V: Serialize, R: DeserializeOwned>(
        &self,
        query: &str,
        variables: &V,
    ) -> Result<R, String> {
        let gql_body = serde_json::json!({
            "query": query,
            "variables": variables,
        });
        let json_str = gql_body.to_string();
        let resp = self.call("POST", "", &[("Content-Type", "application/json")], Some(&json_str))?;

        if !resp.is_success() {
            return Err(format!("GraphQL HTTP error: status {}", resp.status));
        }

        let parsed: serde_json::Value = serde_json::from_str(&resp.body)
            .map_err(|e| format!("Failed to parse GraphQL response: {}", e))?;

        if let Some(errors) = parsed.get("errors") {
            if parsed.get("data").is_none() || parsed["data"].is_null() {
                return Err(format!("GraphQL returned errors: {}", errors));
            }
        }

        let data_val = parsed.get("data").ok_or_else(|| {
            format!("GraphQL response missing 'data' field: {}", resp.body)
        })?;

        serde_json::from_value(data_val.clone())
            .map_err(|e| format!("Failed to deserialize GraphQL data: {}", e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_service_client_mock() {
        let svc = Service::open("billing");
        let resp = svc.get("/api/v1/invoices").unwrap();
        assert_eq!(resp.status, 200);
        assert!(resp.is_success());
        assert_eq!(resp.header("content-type"), Some("application/json"));
    }
}
