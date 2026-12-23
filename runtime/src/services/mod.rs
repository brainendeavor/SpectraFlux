pub use crate::config::{ServiceCircuitBreakerConfig, ServiceConfig, ServiceType};
use crate::wasm::{CircuitBreakerConfig, CircuitPermission, WasmCircuitBreaker};
use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

/// Serialized HTTP request envelope dispatched across the guest-host WASM boundary
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceRequestEnvelope {
    pub service: String,
    pub method: String,
    pub path: String,
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    #[serde(default)]
    pub body: Option<String>,
}

/// Serialized HTTP response envelope marshaled back to the guest WASM memory
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServiceResponseEnvelope {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

/// Health state of a downstream microservice
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HealthState {
    Healthy,
    Degraded,
    Unhealthy,
}

/// Detailed health check report for an individual microservice
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceHealthReport {
    pub name: String,
    pub status: HealthState,
    pub service_type: ServiceType,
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

impl ServiceHealthReport {
    pub fn alert_code(&self) -> Option<&'static str> {
        if self.circuit_breaker.eq_ignore_ascii_case("open") {
            Some(crate::error_codes::FLUX_ALT_0001.code)
        } else if self.status != HealthState::Healthy {
            Some(crate::error_codes::FLUX_ALT_0003.code)
        } else {
            None
        }
    }
}

/// Aggregated health check report across all registered microservices
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServicesHealthReport {
    pub status: HealthState,
    pub checked_at: String,
    pub total: usize,
    pub healthy: usize,
    pub services: HashMap<String, ServiceHealthReport>,
}

/// A configured, pooled downstream microservice client
pub struct RegisteredService {
    pub name: String,
    pub config: ServiceConfig,
    pub client: reqwest::Client,
    pub circuit_breaker: Arc<WasmCircuitBreaker>,
}

impl RegisteredService {
    pub fn new(name: impl Into<String>, config: ServiceConfig) -> Result<Self> {
        let name_str = name.into();
        let timeout = Duration::from_millis(config.timeout_ms.max(10));
        let client = reqwest::Client::builder()
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .pool_idle_timeout(Duration::from_secs(90))
            .tcp_keepalive(Duration::from_secs(30))
            .danger_accept_invalid_certs(config.allow_self_signed_certs)
            .build()
            .map_err(|e| anyhow!("Failed to build HTTP client for service '{}': {}", name_str, e))?;

        let cb_config = if let Some(ref cb) = config.circuit_breaker {
            CircuitBreakerConfig {
                consecutive_failure_threshold: cb.consecutive_failure_threshold.max(1),
                cooloff_duration: Duration::from_millis(cb.cooloff_duration_ms.max(100)),
            }
        } else {
            CircuitBreakerConfig::default()
        };

        let circuit_breaker = Arc::new(WasmCircuitBreaker::new(cb_config));

        Ok(Self {
            name: name_str,
            config,
            client,
            circuit_breaker,
        })
    }

    /// Executes an outbound HTTP request to this microservice upstream
    pub async fn execute_call(
        &self,
        method_str: &str,
        path: &str,
        extra_headers: &[(&str, &str)],
        body_opt: Option<&str>,
    ) -> Result<ServiceResponseEnvelope> {
        // 1. Circuit breaker gate
        match self.circuit_breaker.can_execute() {
            CircuitPermission::Allow | CircuitPermission::Probe => {}
            CircuitPermission::Denied => {
                return Err(anyhow!("Circuit breaker is OPEN for service '{}'", self.name));
            }
        }

        // 2. Build target URL
        let clean_base = self.config.url.trim_end_matches('/');
        let clean_path = if path.starts_with('/') {
            path.to_string()
        } else if path.is_empty() {
            String::new()
        } else {
            format!("/{}", path)
        };
        // Security: reject path traversal segments in guest-supplied path
        if clean_path.split('/').any(|seg| seg == "..") {
            return Err(anyhow!(
                "Security violation: path traversal ('..') is not permitted in service path '{}'",
                clean_path
            ));
        }

        let full_url = format!("{}{}", clean_base, clean_path);

        // 3. Security validation: enforce http/https scheme & block cloud metadata (including DNS resolution)
        let parsed_url = reqwest::Url::parse(&full_url)
            .map_err(|e| anyhow!("Invalid URL '{}' for service '{}': {}", full_url, self.name, e))?;
        if !matches!(parsed_url.scheme(), "http" | "https") {
            return Err(anyhow!(
                "Security violation: unsupported scheme '{}' for service '{}'",
                parsed_url.scheme(),
                self.name
            ));
        }

        if let Some(host) = parsed_url.host_str() {
            if is_cloud_metadata_host(host) {
                return Err(anyhow!(
                    "Security violation: access to cloud metadata host '{}' is blocked",
                    host
                ));
            }
            let port = parsed_url.port_or_known_default().unwrap_or(80);
            if let Ok(addrs) = tokio::net::lookup_host((host, port)).await {
                for sa in addrs {
                    let ip_str = sa.ip().to_string();
                    if is_cloud_metadata_host(&ip_str) {
                        return Err(anyhow!(
                            "Security violation: host '{}' resolved to cloud metadata IP '{}'",
                            host,
                            ip_str
                        ));
                    }
                }
            }
        }

        // 4. Map HTTP method
        let method = match method_str.to_uppercase().as_str() {
            "GET" => reqwest::Method::GET,
            "POST" => reqwest::Method::POST,
            "PUT" => reqwest::Method::PUT,
            "DELETE" => reqwest::Method::DELETE,
            "PATCH" => reqwest::Method::PATCH,
            "HEAD" => reqwest::Method::HEAD,
            other => {
                return Err(anyhow!("Unsupported HTTP method '{}'", other));
            }
        };

        // 5. Construct request
        let mut req_builder = self.client.request(method, parsed_url);

        // Extra headers from guest caller applied FIRST, stripping security-sensitive headers
        // so guests can never spoof Host or override service-configured Authorization.
        for (k, v) in extra_headers {
            let lower = k.to_ascii_lowercase();
            if matches!(lower.as_str(), "host" | "authorization" | "proxy-authorization") {
                continue;
            }
            req_builder = req_builder.header(*k, *v);
        }

        // Default headers from service configuration (take precedence over guest headers)
        for (k, v) in &self.config.headers {
            req_builder = req_builder.header(k, v);
        }

        // Secret injection from 12-factor environment variable (highest precedence)
        if let Some(ref env_var) = self.config.auth_token_env {
            if let Ok(token) = std::env::var(env_var) {
                let trimmed = token.trim();
                if !trimmed.is_empty() {
                    req_builder = req_builder.header("Authorization", format!("Bearer {}", trimmed));
                }
            }
        }

        // Body payload
        if let Some(body_content) = body_opt {
            req_builder = req_builder.body(body_content.to_string());
        }

        // 6. Send request
        let response_result = req_builder.send().await;
        match response_result {
            Ok(resp) => {
                let status_code = resp.status().as_u16();
                let mut resp_headers = Vec::new();
                for (k, v) in resp.headers() {
                    if let Ok(v_str) = v.to_str() {
                        resp_headers.push((k.as_str().to_string(), v_str.to_string()));
                    }
                }
                let body_str = resp.text().await.unwrap_or_default();

                if status_code >= 500 {
                    self.circuit_breaker.record_failure();
                } else {
                    self.circuit_breaker.record_success();
                }

                Ok(ServiceResponseEnvelope {
                    status: status_code,
                    headers: resp_headers,
                    body: body_str,
                })
            }
            Err(e) => {
                self.circuit_breaker.record_failure();
                Err(anyhow!("HTTP invocation failed for service '{}': {:#}", self.name, e))
            }
        }
    }

    /// Executes a health check probe against this microservice upstream
    pub async fn check_health(&self) -> ServiceHealthReport {
        match self.config.service_type {
            ServiceType::Rest => {
                if let Some(ref path) = self.config.health_check_path {
                    self.probe_http_endpoint(reqwest::Method::GET, path, None).await
                } else {
                    let primary = self.probe_http_endpoint(reqwest::Method::GET, "/health", None).await;
                    if primary.http_status == Some(404) {
                        let fallback = self.probe_http_endpoint(reqwest::Method::GET, "/healthz", None).await;
                        if fallback.status == HealthState::Healthy || fallback.http_status != Some(404) {
                            return fallback;
                        }
                    }
                    primary
                }
            }
            ServiceType::Gql => {
                if let Some(ref path) = self.config.health_check_path {
                    self.probe_http_endpoint(reqwest::Method::GET, path, None).await
                } else {
                    let query_str = self
                        .config
                        .health_check_query
                        .as_deref()
                        .unwrap_or("{ __typename }");
                    let body = serde_json::json!({ "query": query_str }).to_string();
                    self.probe_http_endpoint(reqwest::Method::POST, "", Some(body)).await
                }
            }
        }
    }

    async fn probe_http_endpoint(
        &self,
        method: reqwest::Method,
        health_path: &str,
        body_opt: Option<String>,
    ) -> ServiceHealthReport {
        let start = std::time::Instant::now();
        let parsed_url = match resolve_health_url(&self.config.url, health_path) {
            Ok(u) => u,
            Err(e) => {
                return ServiceHealthReport {
                    name: self.name.clone(),
                    status: HealthState::Unhealthy,
                    service_type: self.config.service_type,
                    endpoint: format!("{}{}", self.config.url, health_path),
                    http_status: None,
                    latency_ms: start.elapsed().as_millis() as u64,
                    circuit_breaker: format!("{:?}", self.circuit_breaker.state()).to_lowercase(),
                    error: Some(format!("Invalid URL: {}", e)),
                    raw_response: None,
                };
            }
        };
        let probe_endpoint = parsed_url.to_string();

        // SSRF check on probe target
        if let Some(host) = parsed_url.host_str() {
            if is_cloud_metadata_host(host) {
                return ServiceHealthReport {
                    name: self.name.clone(),
                    status: HealthState::Unhealthy,
                    service_type: self.config.service_type,
                    endpoint: probe_endpoint,
                    http_status: None,
                    latency_ms: start.elapsed().as_millis() as u64,
                    circuit_breaker: format!("{:?}", self.circuit_breaker.state()).to_lowercase(),
                    error: Some(format!("Security violation: access to cloud metadata host '{}' is blocked", host)),
                    raw_response: None,
                };
            }
        }

        // Build probe request
        let mut req_builder = self.client.request(method.clone(), parsed_url);
        for (k, v) in &self.config.headers {
            req_builder = req_builder.header(k, v);
        }
        if let Some(ref env_var) = self.config.auth_token_env {
            if let Ok(token) = std::env::var(env_var) {
                let trimmed = token.trim();
                if !trimmed.is_empty() {
                    req_builder = req_builder.header("Authorization", format!("Bearer {}", trimmed));
                }
            }
        }
        if method == reqwest::Method::POST {
            req_builder = req_builder.header("Content-Type", "application/json");
        }
        if let Some(ref b) = body_opt {
            req_builder = req_builder.body(b.clone());
        }

        // Send probe
        let resp_res = req_builder.send().await;
        let latency_ms = start.elapsed().as_millis() as u64;

        match resp_res {
            Ok(resp) => {
                let status_code = resp.status().as_u16();
                let body_text = resp.text().await.unwrap_or_default();
                let raw_resp = if body_text.is_empty() {
                    None
                } else if body_text.len() > 16384 {
                    Some(format!("{}... [truncated]", &body_text[..16384]))
                } else {
                    Some(body_text.clone())
                };

                if (200..=299).contains(&status_code) {
                    if self.config.service_type == ServiceType::Gql && body_opt.is_some() {
                        if let Ok(json) = serde_json::from_str::<serde_json::Value>(&body_text) {
                            if json.get("data").is_some() {
                                self.circuit_breaker.record_success();
                                return ServiceHealthReport {
                                    name: self.name.clone(),
                                    status: HealthState::Healthy,
                                    service_type: self.config.service_type,
                                    endpoint: probe_endpoint,
                                    http_status: Some(status_code),
                                    latency_ms,
                                    circuit_breaker: format!("{:?}", self.circuit_breaker.state()).to_lowercase(),
                                    error: None,
                                    raw_response: raw_resp,
                                };
                            } else if let Some(errors) = json.get("errors") {
                                return ServiceHealthReport {
                                    name: self.name.clone(),
                                    status: HealthState::Degraded,
                                    service_type: self.config.service_type,
                                    endpoint: probe_endpoint,
                                    http_status: Some(status_code),
                                    latency_ms,
                                    circuit_breaker: format!("{:?}", self.circuit_breaker.state()).to_lowercase(),
                                    error: Some(format!("GraphQL probe returned errors: {}", errors)),
                                    raw_response: raw_resp,
                                };
                            }
                        }
                    }

                    self.circuit_breaker.record_success();
                    ServiceHealthReport {
                        name: self.name.clone(),
                        status: HealthState::Healthy,
                        service_type: self.config.service_type,
                        endpoint: probe_endpoint,
                        http_status: Some(status_code),
                        latency_ms,
                        circuit_breaker: format!("{:?}", self.circuit_breaker.state()).to_lowercase(),
                        error: None,
                        raw_response: raw_resp,
                    }
                } else if (400..=499).contains(&status_code) {
                    ServiceHealthReport {
                        name: self.name.clone(),
                        status: HealthState::Degraded,
                        service_type: self.config.service_type,
                        endpoint: probe_endpoint,
                        http_status: Some(status_code),
                        latency_ms,
                        circuit_breaker: format!("{:?}", self.circuit_breaker.state()).to_lowercase(),
                        error: Some(format!("HTTP {}", status_code)),
                        raw_response: raw_resp,
                    }
                } else {
                    ServiceHealthReport {
                        name: self.name.clone(),
                        status: HealthState::Unhealthy,
                        service_type: self.config.service_type,
                        endpoint: probe_endpoint,
                        http_status: Some(status_code),
                        latency_ms,
                        circuit_breaker: format!("{:?}", self.circuit_breaker.state()).to_lowercase(),
                        error: Some(format!("HTTP {}", status_code)),
                        raw_response: raw_resp,
                    }
                }
            }
            Err(e) => {
                ServiceHealthReport {
                    name: self.name.clone(),
                    status: HealthState::Unhealthy,
                    service_type: self.config.service_type,
                    endpoint: probe_endpoint,
                    http_status: None,
                    latency_ms,
                    circuit_breaker: format!("{:?}", self.circuit_breaker.state()).to_lowercase(),
                    error: Some(format!("{:#}", e)),
                    raw_response: None,
                }
            }
        }
    }
}

/// Central registry of configured, pooled downstream microservices
pub struct ServiceRegistry {
    services: HashMap<String, Arc<RegisteredService>>,
}

impl ServiceRegistry {
    pub fn new(services: HashMap<String, Arc<RegisteredService>>) -> Self {
        Self { services }
    }

    pub fn from_config(config_map: &HashMap<String, ServiceConfig>) -> Result<Self> {
        let mut services = HashMap::new();
        for (name, cfg) in config_map {
            let registered = RegisteredService::new(name, cfg.clone())?;
            services.insert(name.clone(), Arc::new(registered));
        }
        Ok(Self { services })
    }

    pub fn get(&self, name: &str) -> Option<Arc<RegisteredService>> {
        self.services.get(name).cloned()
    }

    pub fn list(&self) -> Vec<String> {
        let mut names: Vec<String> = self.services.keys().cloned().collect();
        names.sort();
        names
    }

    pub fn is_empty(&self) -> bool {
        self.services.is_empty()
    }

    pub async fn call(&self, req: &ServiceRequestEnvelope) -> Result<ServiceResponseEnvelope> {
        let svc = self
            .get(&req.service)
            .ok_or_else(|| anyhow!("Service '{}' not found in chassis registry", req.service))?;

        let header_refs: Vec<(&str, &str)> = req
            .headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();

        svc.execute_call(
            &req.method,
            &req.path,
            &header_refs,
            req.body.as_deref(),
        )
        .await
    }

    pub async fn check_service_health(&self, name: &str) -> Option<ServiceHealthReport> {
        if let Some(svc) = self.get(name) {
            Some(svc.check_health().await)
        } else {
            None
        }
    }

    pub async fn check_all_health(&self) -> ServicesHealthReport {
        let mut reports = HashMap::new();
        let mut all_healthy = true;
        let mut any_healthy = false;
        let total = self.services.len();

        let mut futures = Vec::new();
        for (name, svc) in &self.services {
            let name_clone = name.clone();
            let svc_clone = svc.clone();
            futures.push(async move {
                (name_clone, svc_clone.check_health().await)
            });
        }

        let results = futures_util::future::join_all(futures).await;
        let mut healthy_count = 0;

        for (name, report) in results {
            if report.status == HealthState::Healthy {
                healthy_count += 1;
                any_healthy = true;
            } else {
                all_healthy = false;
            }
            reports.insert(name, report);
        }

        let overall_status = if total == 0 {
            HealthState::Healthy
        } else if all_healthy {
            HealthState::Healthy
        } else if any_healthy {
            HealthState::Degraded
        } else {
            HealthState::Unhealthy
        };

        let checked_at = chrono::Utc::now().to_rfc3339();

        ServicesHealthReport {
            status: overall_status,
            checked_at,
            total,
            healthy: healthy_count,
            services: reports,
        }
    }
}

impl Default for ServiceRegistry {
    fn default() -> Self {
        Self {
            services: HashMap::new(),
        }
    }
}

impl std::fmt::Debug for RegisteredService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegisteredService")
            .field("name", &self.name)
            .field("config", &self.config)
            .finish()
    }
}

impl std::fmt::Debug for ServiceRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServiceRegistry")
            .field("services", &self.list())
            .finish()
    }
}

/// Resolves a health check path against a registered service's base URL.
///
/// - Empty `health_path` returns `base_url` unchanged (used for GraphQL `POST` probes).
/// - Full `http://` or `https://` URLs are parsed directly.
/// - Leading-`/` paths (e.g. `"/healthz"`) resolve against the service's origin
///   (so `http://host:8000/graphql` + `"/healthz"` becomes `http://host:8000/healthz`).
/// - Relative paths without a leading `/` are appended to `base_url`.
pub fn resolve_health_url(base_url: &str, health_path: &str) -> Result<reqwest::Url> {
    let trimmed_path = health_path.trim();
    if trimmed_path.starts_with("http://") || trimmed_path.starts_with("https://") {
        return reqwest::Url::parse(trimmed_path)
            .map_err(|e| anyhow!("Invalid health URL '{}': {}", trimmed_path, e));
    }
    let base = reqwest::Url::parse(base_url.trim())
        .map_err(|e| anyhow!("Invalid base URL '{}': {}", base_url, e))?;
    if trimmed_path.is_empty() {
        return Ok(base);
    }
    if trimmed_path.starts_with('/') {
        return base
            .join(trimmed_path)
            .map_err(|e| anyhow!("Failed resolving origin-relative path '{}': {}", trimmed_path, e));
    }
    let combined = format!("{}/{}", base_url.trim().trim_end_matches('/'), trimmed_path);
    reqwest::Url::parse(&combined)
        .map_err(|e| anyhow!("Invalid combined health URL '{}': {}", combined, e))
}

/// Checks if a host name or IP string matches forbidden cloud metadata endpoints
pub fn is_cloud_metadata_host(host: &str) -> bool {
    let trimmed = host.trim().to_lowercase();
    if trimmed == "169.254.169.254"
        || trimmed == "metadata.google.internal"
        || trimmed == "instance-data"
        || trimmed == "metadata"
        || trimmed == "fd00:ec2::254"
    {
        return true;
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        if let IpAddr::V4(v4) = ip {
            let octets = v4.octets();
            // Link-local / Cloud metadata: 169.254.0.0/16
            if octets[0] == 169 && octets[1] == 254 {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cloud_metadata_blocking() {
        assert!(is_cloud_metadata_host("169.254.169.254"));
        assert!(is_cloud_metadata_host("169.254.1.1"));
        assert!(is_cloud_metadata_host("metadata.google.internal"));
        assert!(!is_cloud_metadata_host("localhost"));
        assert!(!is_cloud_metadata_host("billing.internal"));
        assert!(!is_cloud_metadata_host("10.0.0.1"));
    }

    #[tokio::test]
    async fn test_service_registry_creation() {
        let mut cfg = HashMap::new();
        cfg.insert(
            "billing".to_string(),
            ServiceConfig {
                url: "http://127.0.0.1:9099".to_string(),
                service_type: ServiceType::Rest,
                timeout_ms: 5000,
                headers: HashMap::from([("X-Test".to_string(), "val".to_string())]),
                auth_token_env: None,
                circuit_breaker: None,
                ..Default::default()
            },
        );

        let registry = ServiceRegistry::from_config(&cfg).unwrap();
        assert_eq!(registry.list(), vec!["billing".to_string()]);
        assert!(registry.get("billing").is_some());
        assert!(registry.get("nonexistent").is_none());
    }

    #[test]
    fn test_resolve_health_url_origin_and_relative() {
        // Leading '/' resolves against origin, not appended to /graphql
        let u1 = resolve_health_url("http://192.168.197.246:8000/graphql", "/healthz").unwrap();
        assert_eq!(u1.as_str(), "http://192.168.197.246:8000/healthz");

        let u2 = resolve_health_url("http://192.168.197.246:4000/graphql", "/health").unwrap();
        assert_eq!(u2.as_str(), "http://192.168.197.246:4000/health");

        // Empty path preserves full GraphQL endpoint URL
        let u3 = resolve_health_url("http://192.168.197.246:4000/graphql", "").unwrap();
        assert_eq!(u3.as_str(), "http://192.168.197.246:4000/graphql");

        // Relative path without leading '/' appends to base_url
        let u4 = resolve_health_url("http://127.0.0.1:8080/api/v1", "status").unwrap();
        assert_eq!(u4.as_str(), "http://127.0.0.1:8080/api/v1/status");
    }

    #[test]
    fn test_service_config_allow_self_signed_certs() {
        let default_cfg: ServiceConfig =
            serde_json::from_str(r#"{"url":"https://192.168.1.10:8787"}"#).unwrap();
        assert!(!default_cfg.allow_self_signed_certs);

        let opt_in: ServiceConfig = serde_json::from_str(
            r#"{"url":"https://192.168.1.10:8787","allow_self_signed_certs":true}"#,
        )
        .unwrap();
        assert!(opt_in.allow_self_signed_certs);
        assert!(RegisteredService::new("busbar", opt_in).is_ok());

        let alias_cfg: ServiceConfig = serde_json::from_str(
            r#"{"url":"https://192.168.1.10:8787","danger_accept_invalid_certs":true}"#,
        )
        .unwrap();
        assert!(alias_cfg.allow_self_signed_certs);
    }
}
