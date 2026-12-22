use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ServiceType {
    Rest,
    #[serde(alias = "graphql")]
    Gql,
}

impl Default for ServiceType {
    fn default() -> Self {
        Self::Rest
    }
}

fn default_service_type() -> ServiceType {
    ServiceType::Rest
}

fn default_service_timeout_ms() -> u64 {
    10_000
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServiceCircuitBreakerConfig {
    #[serde(default = "default_service_consecutive_failures")]
    pub consecutive_failure_threshold: u32,
    #[serde(default = "default_service_cooloff_ms")]
    pub cooloff_duration_ms: u64,
}

fn default_service_consecutive_failures() -> u32 {
    5
}

fn default_service_cooloff_ms() -> u64 {
    15_000
}

impl Default for ServiceCircuitBreakerConfig {
    fn default() -> Self {
        Self {
            consecutive_failure_threshold: default_service_consecutive_failures(),
            cooloff_duration_ms: default_service_cooloff_ms(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServiceConfig {
    pub url: String,
    #[serde(default = "default_service_type")]
    pub service_type: ServiceType,
    #[serde(default = "default_service_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default)]
    pub headers: HashMap<String, String>,
    #[serde(default)]
    pub auth_token_env: Option<String>,
    #[serde(default)]
    pub circuit_breaker: Option<ServiceCircuitBreakerConfig>,
    #[serde(default)]
    pub health_check_path: Option<String>,
    #[serde(default)]
    pub health_check_query: Option<String>,
    #[serde(
        default,
        alias = "danger_accept_invalid_certs",
        alias = "insecure_skip_verify"
    )]
    pub allow_self_signed_certs: bool,
}

impl Default for ServiceConfig {
    fn default() -> Self {
        Self {
            url: String::new(),
            service_type: ServiceType::Rest,
            timeout_ms: default_service_timeout_ms(),
            headers: HashMap::new(),
            auth_token_env: None,
            circuit_breaker: None,
            health_check_path: None,
            health_check_query: None,
            allow_self_signed_certs: false,
        }
    }
}
