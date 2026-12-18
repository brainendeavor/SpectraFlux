use serde_json::{json, Value};

pub const DOCS_BASE_URL: &str = "https://fullspectra.io/docs/errors";

/// Unique configuration & authentication error codes for SpectraFlux (`FLUX-CFG-*`).
pub struct FluxErrorCode {
    pub code: &'static str,
    pub title: &'static str,
    pub default_hint: &'static str,
}

impl FluxErrorCode {
    pub fn docs_url(&self) -> String {
        format!("{DOCS_BASE_URL}#{}", self.code.to_ascii_lowercase())
    }

    pub fn format_log(&self, detail: impl std::fmt::Display) -> String {
        format!(
            "[{}] {}: {} — {} (Docs: {})",
            self.code,
            self.title,
            detail,
            self.default_hint,
            self.docs_url()
        )
    }

    pub fn json_body(
        &self,
        error: &'static str,
        message: impl Into<String>,
        hint: Option<&str>,
    ) -> Value {
        json!({
            "error": error,
            "error_code": self.code,
            "title": self.title,
            "message": message.into(),
            "hint": hint.unwrap_or(self.default_hint),
            "docs_url": self.docs_url(),
        })
    }
}

pub const FLUX_CFG_0001: FluxErrorCode = FluxErrorCode {
    code: "FLUX-CFG-0001",
    title: "Admin API Token Required or Invalid",
    default_hint: "Set FLUX_ADMIN_TOKEN on SpectraFlux and configure the matching FLUX_ADMIN_TOKEN in SpectraConsole (or pass Authorization: Bearer <token>).",
};

pub const FLUX_CFG_0002: FluxErrorCode = FluxErrorCode {
    code: "FLUX-CFG-0002",
    title: "Deployer Token Required or Invalid",
    default_hint: "Set FLUX_ADMIN_TOKEN on SpectraFlux and pass it via Authorization: Bearer <token> or X-Flux-Admin-Token.",
};

pub const FLUX_CFG_0003: FluxErrorCode = FluxErrorCode {
    code: "FLUX-CFG-0003",
    title: "Deployer Not Enabled",
    default_hint: "Enable the dynamic Fluxcell deployer in spectra-flux.toml or via environment variables before calling /_flux/deployer/*.",
};

pub const FLUX_CFG_0004: FluxErrorCode = FluxErrorCode {
    code: "FLUX-CFG-0004",
    title: "Chassis Config File Unreadable or Invalid",
    default_hint: "Verify spectra-flux.toml syntax and file permissions, or supply 12-factor FLUX__* environment variables.",
};

pub const FLUX_CFG_0005: FluxErrorCode = FluxErrorCode {
    code: "FLUX-CFG-0005",
    title: "Broker Connection Configuration Error",
    default_hint: "Verify FLUX__BROKER__METHOD and FLUX__BROKER__ADDR point to a reachable NATS, Kafka, or Redis broker.",
};

pub const FLUX_CFG_0006: FluxErrorCode = FluxErrorCode {
    code: "FLUX-CFG-0006",
    title: "PostgreSQL Database Configuration Error",
    default_hint: "Verify FLUX__DATABASE__URL is a valid PostgreSQL connection string and the database is reachable.",
};

pub const FLUX_CFG_0007: FluxErrorCode = FluxErrorCode {
    code: "FLUX-CFG-0007",
    title: "Storage Tier Configuration Error",
    default_hint: "Verify internal-storage and fluxcell-storage paths/URLs are writable (defaults: kevy://embedded and kevy:///data/fluxcell-storage.kevy).",
};
