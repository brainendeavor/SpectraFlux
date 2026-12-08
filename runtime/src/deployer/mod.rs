pub mod guard;
pub mod registry;
pub mod ssrf_shield;

use anyhow::{anyhow, Context, Result};
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};

pub use guard::DeployerGuard;
pub use registry::{DeploymentAuditEvent, DeployerRegistry, FluxcellRecord, FluxcellStatus};
pub use ssrf_shield::SSRFShield;

/// Validates fluxcell name strictly (`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`) to prevent path traversal.
pub fn validate_fluxcell_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 64 {
        return Err(anyhow!(
            "Invalid fluxcell name '{}': must be 1..=64 ASCII characters",
            name
        ));
    }
    let mut chars = name.chars();
    let first = chars.next().unwrap_or(' ');
    if !first.is_ascii_alphanumeric() {
        return Err(anyhow!(
            "Invalid fluxcell name '{}': must start with an ASCII letter or digit",
            name
        ));
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
        return Err(anyhow!(
            "Invalid fluxcell name '{}': only ASCII alphanumerics, '-', and '_' are allowed",
            name
        ));
    }
    Ok(())
}

pub struct FluxcellDeployer {
    config: crate::config::DeployerConfig,
    guard: Arc<DeployerGuard>,
    registry: Arc<DeployerRegistry>,
    ssrf_shield: Arc<SSRFShield>,
    wasm_host: Arc<crate::wasm::WasmHost>,
    router: Arc<arc_swap::ArcSwap<crate::http::FluxRouter>>,
    router_write_lock: Mutex<()>,
    http_client: reqwest::Client,
}

impl FluxcellDeployer {
    pub fn new(
        config: crate::config::DeployerConfig,
        guard: Arc<DeployerGuard>,
        registry: Arc<DeployerRegistry>,
        wasm_host: Arc<crate::wasm::WasmHost>,
        router: Arc<arc_swap::ArcSwap<crate::http::FluxRouter>>,
    ) -> Self {
        let ssrf_shield = Arc::new(SSRFShield::new(
            config.allowed_artifact_hosts.clone(),
            config.require_https,
            config.block_private_networks,
        ));

        let http_client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(15))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap_or_default();

        Self {
            config,
            guard,
            registry,
            ssrf_shield,
            wasm_host,
            router,
            router_write_lock: Mutex::new(()),
            http_client,
        }
    }

    pub fn config(&self) -> &crate::config::DeployerConfig {
        &self.config
    }

    pub fn wasm_host(&self) -> &Arc<crate::wasm::WasmHost> {
        &self.wasm_host
    }

    pub fn guard(&self) -> &Arc<DeployerGuard> {
        &self.guard
    }

    pub fn registry(&self) -> &Arc<DeployerRegistry> {
        &self.registry
    }

    /// Fetches a remote WASM artifact via HTTPS, verifies its SHA-256 hash, and stages it.
    pub async fn stage_remote_artifact(
        &self,
        name: &str,
        artifact_url: &str,
        expected_sha256: &str,
        mount_path: &str,
        timeout_ms: Option<u64>,
        max_memory_mb: Option<usize>,
        auth_header: Option<&str>,
    ) -> Result<FluxcellRecord> {
        if !self.guard.is_external_deploy_allowed() {
            let err_msg = "External CI/CD deployments are locked down or disabled in configuration";
            self.registry.record_audit("REJECT", name, expected_sha256, err_msg);
            return Err(anyhow!(err_msg));
        }

        validate_fluxcell_name(name).map_err(|e| {
            self.registry.record_audit("REJECT", name, expected_sha256, &e.to_string());
            e
        })?;

        // 1. SSRF and Host Whitelist Validation + DNS Pinning
        let (validated_url, pinned_addrs) = self
            .ssrf_shield
            .validate_and_resolve(artifact_url)
            .await
            .map_err(|e| {
                self.registry.record_audit("REJECT", name, expected_sha256, &e.to_string());
                e
            })?;

        // 2. Fetch artifact stream using pinned DNS addresses (prevents DNS rebinding TOCTOU)
        let fetch_client = if !pinned_addrs.is_empty() {
            if let Some(host) = validated_url.host_str() {
                reqwest::Client::builder()
                    .timeout(std::time::Duration::from_secs(15))
                    .redirect(reqwest::redirect::Policy::none())
                    .resolve_to_addrs(host, &pinned_addrs)
                    .build()
                    .context("Failed to construct pinned-DNS HTTP client")?
            } else {
                self.http_client.clone()
            }
        } else {
            self.http_client.clone()
        };

        let mut req_builder = fetch_client.get(validated_url.as_str());
        if let Some(auth) = auth_header {
            req_builder = req_builder.header("Authorization", auth);
        }

        let mut resp = req_builder
            .send()
            .await
            .with_context(|| format!("Failed to connect to artifact URL '{}'", artifact_url))?;

        if !resp.status().is_success() {
            let err_msg = format!("Artifact server responded with HTTP {}", resp.status());
            self.registry.record_audit("REJECT", name, expected_sha256, &err_msg);
            return Err(anyhow!(err_msg));
        }

        // Stream chunks with strict memory ceiling to prevent OOM DoS
        let mut body_bytes = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .context("Failed to read artifact body stream")?
        {
            if body_bytes.len().saturating_add(chunk.len()) > self.config.max_wasm_size_bytes {
                let err_msg = format!(
                    "Artifact size exceeds max limit {} bytes",
                    self.config.max_wasm_size_bytes
                );
                self.registry.record_audit("REJECT", name, expected_sha256, &err_msg);
                return Err(anyhow!(err_msg));
            }
            body_bytes.extend_from_slice(&chunk);
        }

        // 3. Cryptographic Checksum Pinning
        let mut hasher = Sha256::new();
        hasher.update(&body_bytes);
        let computed_sha256 = format!("{:x}", hasher.finalize());

        if !computed_sha256.eq_ignore_ascii_case(expected_sha256) {
            let err_msg = format!(
                "SHA-256 checksum mismatch: expected '{}', computed '{}'",
                expected_sha256, computed_sha256
            );
            self.registry.record_audit("REJECT", name, &computed_sha256, &err_msg);
            return Err(anyhow!(err_msg));
        }

        // 4. Stage and optionally activate
        self.stage_bytes(
            name,
            body_bytes,
            mount_path,
            Some(artifact_url.to_string()),
            &computed_sha256,
            timeout_ms,
            max_memory_mb,
        )
    }

    /// Stages an uploaded WASM byte buffer directly (for local dev / SpectraHub UI).
    pub fn stage_uploaded_artifact(
        &self,
        name: &str,
        bytes: Vec<u8>,
        mount_path: &str,
        timeout_ms: Option<u64>,
        max_memory_mb: Option<usize>,
    ) -> Result<FluxcellRecord> {
        if !self.guard.is_dev_upload_allowed() {
            let err_msg = "Direct dev uploads are locked down or disabled in configuration";
            self.registry.record_audit("REJECT", name, "upload", err_msg);
            return Err(anyhow!(err_msg));
        }

        if bytes.len() > self.config.max_wasm_size_bytes {
            let err_msg = format!(
                "Uploaded artifact size {} bytes exceeds max limit {} bytes",
                bytes.len(),
                self.config.max_wasm_size_bytes
            );
            self.registry.record_audit("REJECT", name, "upload", &err_msg);
            return Err(anyhow!(err_msg));
        }

        let mut hasher = Sha256::new();
        hasher.update(&bytes);
        let computed_sha256 = format!("{:x}", hasher.finalize());

        self.stage_bytes(
            name,
            bytes,
            mount_path,
            None,
            &computed_sha256,
            timeout_ms,
            max_memory_mb,
        )
    }

    fn stage_bytes(
        &self,
        name: &str,
        bytes: Vec<u8>,
        mount_path: &str,
        artifact_url: Option<String>,
        sha256: &str,
        timeout_ms: Option<u64>,
        max_memory_mb: Option<usize>,
    ) -> Result<FluxcellRecord> {
        // 1. Basic WASM Header Check
        if !bytes.starts_with(b"\0asm") {
            let err_msg = "Invalid binary: payload does not start with WASM magic header";
            self.registry.record_audit("REJECT", name, sha256, err_msg);
            return Err(anyhow!(err_msg));
        }

        // 2. Reserved Mount Path Check
        if crate::http::FluxRouter::is_reserved_mount_path(mount_path) {
            let err_msg = format!(
                "Mount path '{}' is reserved by system infrastructure",
                mount_path
            );
            self.registry.record_audit("REJECT", name, sha256, &err_msg);
            return Err(anyhow!(err_msg));
        }

        // 3. Pre-compile with Wasmtime to validate bytecode and extract metadata
        let initial_cfg = crate::wasm::FluxcellWasmConfig::default();
        let module = wasmtime::Module::new(self.wasm_host.engine(), &bytes)
            .map_err(|e| anyhow!("WASM compilation failed: {:#}", e))?;

        // Query guest exports with full linker host bindings
        let meta = self.wasm_host.inspect_guest_metadata(&module, &initial_cfg)?;

        // 3.5. Explicit Execution Configuration Resolution (Fail-Fast)
        if timeout_ms.is_none() && meta.profile.is_none() && meta.timeout_ms.is_none() {
            let err_msg = format!(
                "Fluxcell '{}' rejected: execution profile must be explicitly configured (e.g. profile = 'standard', 'extended', 'batch') or explicit timeout_ms provided",
                name
            );
            self.registry.record_audit("REJECT", name, sha256, &err_msg);
            return Err(anyhow!(err_msg));
        }

        let profile_name = meta.profile.as_deref().unwrap_or("standard");
        let (prof_timeout, prof_instances, prof_offload, prof_mem) = match profile_name {
            "extended" => (120_000, 4, crate::config::OffloadStrategy::BlockingPool, 32),
            "batch" => (300_000, 2, crate::config::OffloadStrategy::DedicatedWorker, 64),
            "standard" => (10_000, 16, crate::config::OffloadStrategy::BlockingPool, 16),
            other => {
                let err_msg = format!("Fluxcell '{}' specifies unknown profile '{}'", name, other);
                self.registry.record_audit("REJECT", name, sha256, &err_msg);
                return Err(anyhow!(err_msg));
            }
        };

        let timeout = timeout_ms.or(meta.timeout_ms).unwrap_or(prof_timeout);
        if timeout < crate::config::MIN_TIMEOUT_MS || timeout > crate::config::MAX_TIMEOUT_MS {
            let err_msg = format!(
                "Fluxcell '{}' timeout_ms ({}) out of bounds: must be between {}ms and {}ms",
                name, timeout, crate::config::MIN_TIMEOUT_MS, crate::config::MAX_TIMEOUT_MS
            );
            self.registry.record_audit("REJECT", name, sha256, &err_msg);
            return Err(anyhow!(err_msg));
        }

        let max_instances = prof_instances;
        let offload = prof_offload;
        let final_mem_mb = max_memory_mb.or(meta.max_memory_mb).unwrap_or(prof_mem);
        let max_memory_bytes = final_mem_mb * 1024 * 1024;

        let wasm_cfg = crate::wasm::FluxcellWasmConfig {
            profile: profile_name.to_string(),
            timeout_ms: timeout,
            max_memory_bytes,
            max_instances,
            offload,
            circuit_breaker: crate::wasm::CircuitBreakerConfig::default(),
        };

        // 4. Check for route collisions in active router (lock-free snapshot)
        {
            let router_snapshot = self.router.load();
            let clean_mount = crate::http::clean_path_prefix(mount_path);
            for r in &meta.routes {
                let clean_rel = crate::http::clean_path_suffix(&r.relative_path);
                let full_path = if clean_mount.is_empty() && clean_rel.is_empty() {
                    "/".to_string()
                } else {
                    format!("{}{}", clean_mount, clean_rel)
                };
                let method = r.method.to_uppercase();

                // If already registered by another cell, fail-fast
                if let Ok(m) = router_snapshot.lookup(&method, &full_path) {
                    if m.fluxcell_name != name {
                        let err_msg = format!(
                            "Route collision: path '{} {}' is already claimed by active fluxcell '{}'",
                            method, full_path, m.fluxcell_name
                        );
                        self.registry.record_audit("REJECT", name, sha256, &err_msg);
                        return Err(anyhow!(err_msg));
                    }
                }
            }
        }

        // 5. Save .wasm file to persistent storage directory (validate name to prevent path traversal)
        validate_fluxcell_name(name).map_err(|e| {
            self.registry.record_audit("REJECT", name, sha256, &e.to_string());
            e
        })?;
        let short_sha = &sha256[..8.min(sha256.len())];
        let filename = format!("{}-{}.wasm", name, short_sha);
        let target_path = self.registry.storage_dir().join(&filename);
        std::fs::write(&target_path, &bytes)
            .with_context(|| format!("Failed to write WASM file '{:?}'", target_path))?;

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let mut record = FluxcellRecord {
            name: name.to_string(),
            version: meta.version.unwrap_or_else(|| "0.1.0".to_string()),
            git_hash: meta.git_hash,
            build_time: meta.build_time,
            sha256: sha256.to_string(),
            artifact_url,
            mount_path: mount_path.to_string(),
            status: FluxcellStatus::Staged,
            routes: meta.routes.clone(),
            subscriptions: meta.subscriptions.clone(),
            profile: profile_name.to_string(),
            timeout_ms: timeout,
            max_memory_bytes,
            max_instances,
            offload,
            installed_at: now,
            activated_at: None,
            wasm_file: filename,
        };

        // 6. Two-phase activation decision
        if self.config.auto_activate {
            self.hot_activate_cell(&record, &bytes, wasm_cfg)?;
            record.status = FluxcellStatus::Active;
            record.activated_at = Some(now);
            self.registry.record_audit("STAGE_AND_ACTIVATE", name, sha256, "Auto-activated to production");
        } else {
            self.registry.record_audit("STAGE", name, sha256, "Staged for administrative activation");
        }

        self.registry.upsert_record(record.clone())?;
        Ok(record)
    }

    /// Activates a previously staged fluxcell into live production traffic.
    pub fn activate(&self, name: &str, expected_sha256: &str) -> Result<FluxcellRecord> {
        let mut record = self
            .registry
            .get_record(name)
            .ok_or_else(|| anyhow!("Fluxcell '{}' not found in registry", name))?;

        if !record.sha256.eq_ignore_ascii_case(expected_sha256) {
            return Err(anyhow!(
                "SHA-256 mismatch for activation: expected '{}', staged record has '{}'",
                expected_sha256,
                record.sha256
            ));
        }

        let wasm_path = self.registry.storage_dir().join(&record.wasm_file);
        let bytes = std::fs::read(&wasm_path)
            .with_context(|| format!("Failed to read WASM artifact '{:?}'", wasm_path))?;

        let wasm_cfg = crate::wasm::FluxcellWasmConfig {
            profile: record.profile.clone(),
            timeout_ms: record.timeout_ms,
            max_memory_bytes: record.max_memory_bytes,
            max_instances: record.max_instances,
            offload: record.offload,
            circuit_breaker: crate::wasm::CircuitBreakerConfig::default(),
        };

        self.hot_activate_cell(&record, &bytes, wasm_cfg)?;

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        record.status = FluxcellStatus::Active;
        record.activated_at = Some(now);
        self.registry.upsert_record(record.clone())?;
        self.registry.record_audit("ACTIVATE", name, &record.sha256, "Activated by operator");

        log::info!("FluxcellDeployer: Activated '{}' onto mount '{}'", name, record.mount_path);
        Ok(record)
    }

    fn hot_activate_cell(
        &self,
        record: &FluxcellRecord,
        bytes: &[u8],
        wasm_cfg: crate::wasm::FluxcellWasmConfig,
    ) -> Result<()> {
        // Register in WasmHost
        self.wasm_host.register_wasm_bytes(&record.name, bytes, wasm_cfg)?;

        // Atomically update FluxRouter via copy-on-write ArcSwap
        let _write_guard = self.router_write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut next_router = (**self.router.load()).clone();
        // Remove existing routes if updating an existing cell
        next_router.unregister_fluxcell_routes(&record.name);
        next_router.register_fluxcell_routes(&record.name, &record.mount_path, &record.routes)?;
        self.router.store(Arc::new(next_router));
        Ok(())
    }

    /// Unmounts and removes a fluxcell completely.
    pub fn remove(&self, name: &str) -> Result<()> {
        // 1. Unmount routes atomically
        {
            let _write_guard = self.router_write_lock.lock().unwrap_or_else(|e| e.into_inner());
            let mut next_router = (**self.router.load()).clone();
            next_router.unregister_fluxcell_routes(name);
            self.router.store(Arc::new(next_router));
        }
        // 2. Unload from WASM host
        self.wasm_host.unregister_fluxcell(name);
        // 3. Remove record and file from disk
        if let Some(record) = self.registry.remove_record(name)? {
            let wasm_path = self.registry.storage_dir().join(&record.wasm_file);
            let _ = std::fs::remove_file(wasm_path);
            self.registry.record_audit("REMOVE", name, &record.sha256, "Removed and unmounted");
        }
        log::info!("FluxcellDeployer: Removed fluxcell '{}'", name);
        Ok(())
    }
}

pub use crate::wasm::GuestMetadata;
