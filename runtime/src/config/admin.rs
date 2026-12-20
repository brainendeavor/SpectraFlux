use super::default_true;
use anyhow::Result;
use serde::{Deserialize, Serialize};

fn default_admin_bind_addr() -> String {
    "127.0.0.1:3001".to_string()
}

/// Resolved binding mode for the SpectraFlux Admin & Deployer control plane (config-time only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FluxAdminBindMode {
    Disabled,
    /// Control plane shares the primary HTTP listener (`admin.bind_addr == host:port`).
    Shared(std::net::SocketAddr),
    /// Control plane runs on its own dedicated listener (`admin.bind_addr` on a distinct port).
    Dedicated(std::net::SocketAddr),
}

/// Control-plane listener & UI configuration (`[admin]` in `spectra-flux.toml`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FluxAdminConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_admin_bind_addr")]
    pub bind_addr: String,
    #[serde(default = "default_true")]
    pub enable_ui: bool,
}

impl Default for FluxAdminConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            bind_addr: default_admin_bind_addr(),
            enable_ui: true,
        }
    }
}

impl FluxAdminConfig {
    /// Validates `host:port` vs `admin.bind_addr` deterministically at config time (never via EADDRINUSE).
    pub fn resolve_bind_mode(&self, host: &str, port: u16) -> Result<FluxAdminBindMode> {
        if !self.enabled {
            return Ok(FluxAdminBindMode::Disabled);
        }
        let primary_ip: std::net::IpAddr = host
            .parse()
            .map_err(|e| anyhow::anyhow!("Invalid primary host '{}': {}", host, e))?;
        let primary_sock = std::net::SocketAddr::new(primary_ip, port);
        let admin_sock: std::net::SocketAddr = self
            .bind_addr
            .parse()
            .map_err(|e| anyhow::anyhow!("Invalid admin.bind_addr '{}': {}", self.bind_addr, e))?;

        if primary_sock == admin_sock {
            Ok(FluxAdminBindMode::Shared(admin_sock))
        } else if primary_sock.port() == admin_sock.port() {
            anyhow::bail!(
                "Conflicting bind addresses on port {}: primary listener is '{}' while admin.bind_addr is '{}'. \
                 Use identical addresses for shared-port mode, or a distinct port for dedicated admin binding.",
                primary_sock.port(),
                primary_sock,
                admin_sock
            );
        } else {
            Ok(FluxAdminBindMode::Dedicated(admin_sock))
        }
    }
}

/// Configurable runtime diagnostic & debugging flags.
///
/// Controlled via `[debug]` in `spectra-flux.toml`, `FLUX__DEBUG__*` env vars,
/// or the shorthand `FLUX_DEBUG` env var (e.g. `FLUX_DEBUG=true`, `FLUX_DEBUG=mailer,auth`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct DebugConfig {
    /// Master switch: when true, enables all diagnostic subsystems.
    #[serde(default)]
    pub enabled: bool,
    /// Log sanitized effective configuration and detected config warnings at startup.
    #[serde(default)]
    pub log_startup_config: bool,
    /// Log incoming HTTP fluxcell dispatch requests and responses.
    #[serde(default)]
    pub http: bool,
    /// Log incoming broker events, topic matching, and dispatch steps.
    #[serde(default)]
    pub broker: bool,
    /// Log auth & magic-link eligibility, rate limits, policy resolution, and OTP lifecycle steps.
    #[serde(default)]
    pub auth: bool,
    /// Log resolved mailer profile, provider, sender, and outbound API status/error details.
    #[serde(default)]
    pub mailer: bool,
}

impl DebugConfig {
    pub fn startup_config_enabled(&self) -> bool {
        self.enabled || self.log_startup_config
    }

    pub fn http_enabled(&self) -> bool {
        self.enabled || self.http
    }

    pub fn broker_enabled(&self) -> bool {
        self.enabled || self.broker
    }

    pub fn auth_enabled(&self) -> bool {
        self.enabled || self.auth
    }

    pub fn mailer_enabled(&self) -> bool {
        self.enabled || self.mailer
    }

    pub fn any_enabled(&self) -> bool {
        self.enabled
            || self.log_startup_config
            || self.http
            || self.broker
            || self.auth
            || self.mailer
    }

    /// Parses a `FLUX_DEBUG` specification such as `"true"`, `"all"`, `"*"`, `"false"`,
    /// or a comma-separated list of subsystems (`"mailer,auth,http,broker,startup"`).
    pub fn apply_spec(&mut self, spec: &str) {
        let trimmed = spec.trim();
        if trimmed.is_empty() {
            return;
        }
        match trimmed.to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" | "all" | "*" => {
                self.enabled = true;
                return;
            }
            "0" | "false" | "no" | "off" | "none" => {
                *self = Self::default();
                return;
            }
            _ => {}
        }
        for token in trimmed.split(',') {
            match token.trim().to_ascii_lowercase().as_str() {
                "all" | "*" => self.enabled = true,
                "startup" | "config" | "startup_config" | "log_startup_config" => {
                    self.log_startup_config = true;
                }
                "http" => self.http = true,
                "broker" | "events" => self.broker = true,
                "auth" | "authn" | "magic_link" | "magic-link" | "otp" => self.auth = true,
                "mailer" | "mail" | "email" => self.mailer = true,
                _ => {}
            }
        }
    }

    /// Loads `DebugConfig` from environment variables (`FLUX_DEBUG`, `FLUX__DEBUG__*`, `FLUX_DEBUG_*`).
    pub fn from_env() -> Self {
        let mut cfg = Self::default();
        cfg.apply_env_overrides();
        cfg
    }

    pub fn apply_env_overrides(&mut self) {
        if let Ok(spec) = std::env::var("FLUX_DEBUG") {
            self.apply_spec(&spec);
        }
        let parse_bool = |v: &str| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on");
        if let Ok(v) = std::env::var("FLUX_DEBUG_ENABLED").or_else(|_| std::env::var("FLUX__DEBUG__ENABLED")) {
            self.enabled = parse_bool(&v);
        }
        if let Ok(v) = std::env::var("FLUX_DEBUG_STARTUP_CONFIG")
            .or_else(|_| std::env::var("FLUX__DEBUG__LOG_STARTUP_CONFIG"))
        {
            self.log_startup_config = parse_bool(&v);
        }
        if let Ok(v) = std::env::var("FLUX_DEBUG_HTTP").or_else(|_| std::env::var("FLUX__DEBUG__HTTP")) {
            self.http = parse_bool(&v);
        }
        if let Ok(v) = std::env::var("FLUX_DEBUG_BROKER").or_else(|_| std::env::var("FLUX__DEBUG__BROKER")) {
            self.broker = parse_bool(&v);
        }
        if let Ok(v) = std::env::var("FLUX_DEBUG_AUTH").or_else(|_| std::env::var("FLUX__DEBUG__AUTH")) {
            self.auth = parse_bool(&v);
        }
        if let Ok(v) = std::env::var("FLUX_DEBUG_MAILER").or_else(|_| std::env::var("FLUX__DEBUG__MAILER")) {
            self.mailer = parse_bool(&v);
        }
    }
}

fn default_max_trace_payload_mode() -> crate::telemetry::TracePayloadMode {
    crate::telemetry::TracePayloadMode::Raw
}

/// Trace payload redaction settings (`[telemetry]` in `spectra-flux.toml`).
///
/// Standardized with SpectraPG (`none | redacted | safe | raw`):
/// - `trace_payload_mode` defaults to `"safe"` (redacts passwords, tokens, emails, hashes, etc.).
/// - `max_trace_payload_mode` defaults to `"raw"` for local DX; set to `"safe"` or `"redacted"`
///   in production to enforce a boot-time ceiling against runtime escalation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetryConfig {
    #[serde(default)]
    pub trace_payload_mode: crate::telemetry::TracePayloadMode,
    #[serde(default = "default_max_trace_payload_mode")]
    pub max_trace_payload_mode: crate::telemetry::TracePayloadMode,
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            trace_payload_mode: crate::telemetry::TracePayloadMode::Safe,
            max_trace_payload_mode: crate::telemetry::TracePayloadMode::Raw,
        }
    }
}
