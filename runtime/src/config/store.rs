use anyhow::{Context, Result};
use async_trait::async_trait;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

/// Redacts embedded credentials from URLs (e.g. `redis://:pass@host`, `postgres://user:pass@host`)
/// so store descriptors are always safe for logs and Admin API responses.
pub fn sanitize_store_url(raw: &str) -> String {
    if let Some(at_idx) = raw.find('@') {
        if let Some(proto_idx) = raw.find("://") {
            let prefix = &raw[..proto_idx + 3];
            let rest = &raw[at_idx..];
            return format!("{}[REDACTED]{}", prefix, rest);
        }
    }
    raw.to_string()
}

/// Pluggable persistent configuration store for SpectraFlux.
/// Supports local volume overlays (`/data/spectra-flux.toml`), shared Redis/PostgreSQL
/// stores for horizontally scaled / sharded deployments, and in-memory fallback.
#[async_trait]
pub trait PersistentConfigStore: Send + Sync + fmt::Debug {
    /// Load the persisted raw TOML configuration, or `Ok(None)` if not yet stored.
    async fn load_config(&self) -> Result<Option<String>>;

    /// Persist the raw TOML configuration.
    async fn save_config(&self, content: &str) -> Result<()>;

    /// Clear / delete the persisted configuration (used by Reset to Seed).
    async fn clear_config(&self) -> Result<()>;

    /// Short backend identifier (`"file"`, `"redis"`, `"postgres"`, `"memory"`).
    fn backend_name(&self) -> &'static str;

    /// Human-readable sanitized descriptor for UI badges and diagnostics.
    fn descriptor(&self) -> String;

    /// Whether writes survive process restarts (`false` for `MemoryConfigStore`).
    fn is_persistent(&self) -> bool {
        true
    }

    /// Optional filesystem path when backed by `FileConfigStore`.
    fn file_path(&self) -> Option<&Path> {
        None
    }
}

// ---------------------------------------------------------------------------
// 1. MemoryConfigStore (Ephemeral Fallback / Tests)
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub struct MemoryConfigStore {
    content: RwLock<Option<String>>,
}

impl MemoryConfigStore {
    pub fn new(initial: Option<String>) -> Self {
        Self {
            content: RwLock::new(initial),
        }
    }
}

#[async_trait]
impl PersistentConfigStore for MemoryConfigStore {
    async fn load_config(&self) -> Result<Option<String>> {
        let guard = self.content.read().unwrap_or_else(|e| e.into_inner());
        Ok(guard.clone())
    }

    async fn save_config(&self, content: &str) -> Result<()> {
        let mut guard = self.content.write().unwrap_or_else(|e| e.into_inner());
        *guard = Some(content.to_string());
        Ok(())
    }

    async fn clear_config(&self) -> Result<()> {
        let mut guard = self.content.write().unwrap_or_else(|e| e.into_inner());
        *guard = None;
        Ok(())
    }

    fn backend_name(&self) -> &'static str {
        "memory"
    }

    fn descriptor(&self) -> String {
        "memory://ephemeral".to_string()
    }

    fn is_persistent(&self) -> bool {
        false
    }
}

// ---------------------------------------------------------------------------
// 2. FileConfigStore (Local Dev / Docker `/data` Volume Overlay)
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub struct FileConfigStore {
    path: PathBuf,
}

impl FileConfigStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }
}

/// Write a file atomically via sibling temp-file + rename when supported, falling back
/// to direct `std::fs::write` for single-file Docker bind mounts where rename fails.
pub fn write_file_atomically(path: &Path, content: &str) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            std::fs::create_dir_all(parent)?;
        }
        let dir = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("spectra-flux.toml");
        let tmp_path = dir.join(format!(
            ".{}.tmp.{}.{}",
            file_name,
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        if std::fs::write(&tmp_path, content).is_ok() {
            if std::fs::rename(&tmp_path, path).is_ok() {
                return Ok(());
            }
            let _ = std::fs::remove_file(&tmp_path);
        }
    }
    std::fs::write(path, content)
}

#[async_trait]
impl PersistentConfigStore for FileConfigStore {
    async fn load_config(&self) -> Result<Option<String>> {
        if !self.path.exists() {
            return Ok(None);
        }
        let path = self.path.clone();
        let content = tokio::task::spawn_blocking(move || std::fs::read_to_string(&path))
            .await
            .context("Config file read task failed")?
            .with_context(|| format!("Failed to read config file '{}'", self.path.display()))?;
        Ok(Some(content))
    }

    async fn save_config(&self, content: &str) -> Result<()> {
        let path = self.path.clone();
        let payload = content.to_string();
        tokio::task::spawn_blocking(move || write_file_atomically(&path, &payload))
            .await
            .context("Config file write task failed")?
            .with_context(|| format!("Failed to persist configuration to '{}'", self.path.display()))?;
        Ok(())
    }

    async fn clear_config(&self) -> Result<()> {
        if !self.path.exists() {
            return Ok(());
        }
        let path = self.path.clone();
        tokio::task::spawn_blocking(move || match std::fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        })
        .await
        .context("Config file remove task failed")?
        .with_context(|| format!("Failed to remove override config '{}'", self.path.display()))?;
        Ok(())
    }

    fn backend_name(&self) -> &'static str {
        "file"
    }

    fn descriptor(&self) -> String {
        format!("file://{}", self.path.display())
    }

    fn file_path(&self) -> Option<&Path> {
        Some(&self.path)
    }
}

// ---------------------------------------------------------------------------
// 3. RedisConfigStore (Shared Multi-Shard Config via Redis / Valkey)
// ---------------------------------------------------------------------------

pub struct RedisConfigStore {
    client: redis::Client,
    key: String,
    sanitized_url: String,
}

impl fmt::Debug for RedisConfigStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedisConfigStore")
            .field("url", &self.sanitized_url)
            .field("key", &self.key)
            .finish()
    }
}

impl RedisConfigStore {
    pub fn new(redis_url: &str, key: &str) -> Result<Self> {
        let sanitized = sanitize_store_url(redis_url);
        let client = redis::Client::open(redis_url)
            .with_context(|| format!("Failed to initialize Redis config store '{}'", sanitized))?;
        Ok(Self {
            client,
            key: key.to_string(),
            sanitized_url: sanitized,
        })
    }
}

#[async_trait]
impl PersistentConfigStore for RedisConfigStore {
    async fn load_config(&self) -> Result<Option<String>> {
        use redis::AsyncCommands;
        let mut conn = self
            .client
            .get_multiplexed_async_connection()
            .await
            .with_context(|| format!("Failed to connect to Redis config store '{}'", self.sanitized_url))?;
        let val: Option<String> = conn
            .get(&self.key)
            .await
            .with_context(|| format!("Failed to GET config key '{}' from Redis", self.key))?;
        Ok(val)
    }

    async fn save_config(&self, content: &str) -> Result<()> {
        use redis::AsyncCommands;
        let mut conn = self
            .client
            .get_multiplexed_async_connection()
            .await
            .with_context(|| format!("Failed to connect to Redis config store '{}'", self.sanitized_url))?;
        let _: () = conn
            .set(&self.key, content)
            .await
            .with_context(|| format!("Failed to SET config key '{}' in Redis", self.key))?;
        Ok(())
    }

    async fn clear_config(&self) -> Result<()> {
        use redis::AsyncCommands;
        let mut conn = self
            .client
            .get_multiplexed_async_connection()
            .await
            .with_context(|| format!("Failed to connect to Redis config store '{}'", self.sanitized_url))?;
        let _: () = conn
            .del(&self.key)
            .await
            .with_context(|| format!("Failed to DEL config key '{}' from Redis", self.key))?;
        Ok(())
    }

    fn backend_name(&self) -> &'static str {
        "redis"
    }

    fn descriptor(&self) -> String {
        format!("{} (key: {})", self.sanitized_url, self.key)
    }
}

// ---------------------------------------------------------------------------
// 4. PostgresConfigStore (Shared Multi-Shard Config via PostgreSQL)
// ---------------------------------------------------------------------------

#[cfg(feature = "postgres")]
pub struct PostgresConfigStore {
    url: String,
    row_id: String,
    sanitized_url: String,
}

#[cfg(feature = "postgres")]
impl fmt::Debug for PostgresConfigStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PostgresConfigStore")
            .field("url", &self.sanitized_url)
            .field("row_id", &self.row_id)
            .finish()
    }
}

#[cfg(feature = "postgres")]
impl PostgresConfigStore {
    pub fn new(pg_url: &str, row_id: &str) -> Self {
        Self {
            url: pg_url.to_string(),
            row_id: row_id.to_string(),
            sanitized_url: sanitize_store_url(pg_url),
        }
    }

    async fn connect(&self) -> Result<tokio_postgres::Client> {
        let (client, connection) = tokio_postgres::connect(&self.url, tokio_postgres::NoTls)
            .await
            .with_context(|| {
                format!(
                    "Failed to connect to PostgreSQL config store '{}'",
                    self.sanitized_url
                )
            })?;
        tokio::spawn(async move {
            if let Err(e) = connection.await {
                log::warn!("PostgreSQL config store connection closed: {}", e);
            }
        });
        client
            .batch_execute(
                "CREATE TABLE IF NOT EXISTS spectra_flux_config (
                    id TEXT PRIMARY KEY,
                    content TEXT NOT NULL,
                    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                );",
            )
            .await
            .context("Failed to ensure spectra_flux_config table")?;
        Ok(client)
    }
}

#[cfg(feature = "postgres")]
#[async_trait]
impl PersistentConfigStore for PostgresConfigStore {
    async fn load_config(&self) -> Result<Option<String>> {
        let client = self.connect().await?;
        let row = client
            .query_opt(
                "SELECT content FROM spectra_flux_config WHERE id = $1",
                &[&self.row_id],
            )
            .await
            .context("Failed to query spectra_flux_config")?;
        Ok(row.map(|r| r.get::<_, String>(0)))
    }

    async fn save_config(&self, content: &str) -> Result<()> {
        let client = self.connect().await?;
        client
            .execute(
                "INSERT INTO spectra_flux_config (id, content, updated_at)
                 VALUES ($1, $2, NOW())
                 ON CONFLICT (id) DO UPDATE SET content = EXCLUDED.content, updated_at = NOW()",
                &[&self.row_id, &content],
            )
            .await
            .context("Failed to upsert spectra_flux_config")?;
        Ok(())
    }

    async fn clear_config(&self) -> Result<()> {
        let client = self.connect().await?;
        client
            .execute(
                "DELETE FROM spectra_flux_config WHERE id = $1",
                &[&self.row_id],
            )
            .await
            .context("Failed to delete spectra_flux_config row")?;
        Ok(())
    }

    fn backend_name(&self) -> &'static str {
        "postgres"
    }

    fn descriptor(&self) -> String {
        format!("{} (row: {})", self.sanitized_url, self.row_id)
    }
}

// ---------------------------------------------------------------------------
// Store Probing & Resolution
// ---------------------------------------------------------------------------

/// Checks whether a file path can actually be written to (handles `:ro` bind mounts,
/// Kubernetes ConfigMaps, and read-only container filesystems).
pub fn is_file_path_writable(path: &Path) -> bool {
    if path.exists() {
        return std::fs::OpenOptions::new().append(true).open(path).is_ok();
    }
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    is_dir_writable(parent)
}

/// Checks whether a directory exists and accepts new files.
pub fn is_dir_writable(dir: &Path) -> bool {
    if !dir.exists() || !dir.is_dir() {
        return false;
    }
    let probe = dir.join(format!(
        ".spectra-flux-write-probe.{}.{}",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    if std::fs::write(&probe, b"").is_ok() {
        let _ = std::fs::remove_file(&probe);
        true
    } else {
        false
    }
}

/// Instantiates a `PersistentConfigStore` from a store URL (`file://...`, `redis://...`,
/// `postgres://...`, `memory://`, or a bare filesystem path).
pub fn create_store_from_url(raw_url: &str, key_override: Option<&str>) -> Result<Arc<dyn PersistentConfigStore>> {
    let trimmed = raw_url.trim();
    if trimmed.eq_ignore_ascii_case("memory") || trimmed.starts_with("memory://") {
        return Ok(Arc::new(MemoryConfigStore::new(None)));
    }
    if trimmed.starts_with("redis://") || trimmed.starts_with("rediss://") || trimmed.starts_with("valkey://") {
        let redis_url = if let Some(rest) = trimmed.strip_prefix("valkey://") {
            format!("redis://{}", rest)
        } else {
            trimmed.to_string()
        };
        let key = key_override.unwrap_or("spectraflux:config:toml");
        return Ok(Arc::new(RedisConfigStore::new(&redis_url, key)?));
    }
    if trimmed.starts_with("postgres://") || trimmed.starts_with("postgresql://") {
        #[cfg(feature = "postgres")]
        {
            let row_id = key_override.unwrap_or("default");
            return Ok(Arc::new(PostgresConfigStore::new(trimmed, row_id)));
        }
        #[cfg(not(feature = "postgres"))]
        {
            anyhow::bail!("FLUX_CONFIG_STORE uses PostgreSQL, but this SpectraFlux binary was compiled without the 'postgres' feature");
        }
    }
    let file_path = trimmed.strip_prefix("file://").unwrap_or(trimmed);
    Ok(Arc::new(FileConfigStore::new(PathBuf::from(file_path))))
}

#[derive(Clone, Debug)]
pub struct ResolvedConfigStores {
    /// Tier 3 optional shared config store (configured via `FLUX_CONFIG_STORE`).
    pub shared_store: Option<Arc<dyn PersistentConfigStore>>,
    /// Tier 4 local mutable config store (defaults to `/data/spectra-flux.toml` when seed is read-only).
    pub local_store: Arc<dyn PersistentConfigStore>,
    /// True when `local_store` writes to a separate override file rather than mutating `seed_path` in-place.
    pub local_override_is_separate: bool,
}

/// Resolves Tier 3 (optional shared store) and Tier 4 (local writable override store)
/// from environment variables and filesystem writability probes.
pub fn resolve_config_stores(seed_path: &str) -> ResolvedConfigStores {
    let key_override = std::env::var("FLUX_CONFIG_STORE_KEY")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let shared_store = std::env::var("FLUX_CONFIG_STORE")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .and_then(|url| match create_store_from_url(&url, key_override.as_deref()) {
            Ok(store) => Some(store),
            Err(e) => {
                log::warn!("Invalid FLUX_CONFIG_STORE '{}': {}", sanitize_store_url(&url), e);
                None
            }
        });

    // Tier 4 explicit override path
    if let Ok(override_path) = std::env::var("FLUX_CONFIG_OVERRIDE") {
        let trimmed = override_path.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            let separate = p != Path::new(seed_path);
            return ResolvedConfigStores {
                shared_store,
                local_store: Arc::new(FileConfigStore::new(p)),
                local_override_is_separate: separate,
            };
        }
    }

    // If a shared store is configured and /data is writable, keep /data/spectra-flux.toml
    // as the local Tier 4 override so per-node hot-reloads always win locally.
    if shared_store.is_some() {
        if is_dir_writable(Path::new("/data")) {
            return ResolvedConfigStores {
                shared_store,
                local_store: Arc::new(FileConfigStore::new("/data/spectra-flux.toml")),
                local_override_is_separate: true,
            };
        }
        if is_dir_writable(Path::new("./data")) {
            return ResolvedConfigStores {
                shared_store,
                local_store: Arc::new(FileConfigStore::new("./data/spectra-flux.toml")),
                local_override_is_separate: true,
            };
        }
    }

    // Local dev: if seed_path itself is writable and not the in-memory sentinel, write in-place.
    if !seed_path.is_empty()
        && seed_path != "built-in default (in-memory)"
        && seed_path != "environment overrides"
        && is_file_path_writable(Path::new(seed_path))
    {
        return ResolvedConfigStores {
            shared_store,
            local_store: Arc::new(FileConfigStore::new(seed_path)),
            local_override_is_separate: false,
        };
    }

    // Container with read-only /etc/spectraflux/spectra-flux.toml: reuse /data volume!
    if is_dir_writable(Path::new("/data")) {
        return ResolvedConfigStores {
            shared_store,
            local_store: Arc::new(FileConfigStore::new("/data/spectra-flux.toml")),
            local_override_is_separate: true,
        };
    }

    // Local dev fallback when ./data exists or can be created
    let local_data = Path::new("./data");
    if is_dir_writable(local_data) || std::fs::create_dir_all(local_data).is_ok() && is_dir_writable(local_data) {
        return ResolvedConfigStores {
            shared_store,
            local_store: Arc::new(FileConfigStore::new("./data/spectra-flux.toml")),
            local_override_is_separate: true,
        };
    }

    // Final fallback: in-memory ephemeral store (never fails hot-reload)
    ResolvedConfigStores {
        shared_store,
        local_store: Arc::new(MemoryConfigStore::new(None)),
        local_override_is_separate: true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sanitize_store_url_redacts_credentials() {
        assert_eq!(
            sanitize_store_url("redis://:supersecret@redis.internal:6379/0"),
            "redis://[REDACTED]@redis.internal:6379/0"
        );
        assert_eq!(
            sanitize_store_url("postgres://admin:pw123@db.internal:5432/flux"),
            "postgres://[REDACTED]@db.internal:5432/flux"
        );
        assert_eq!(
            sanitize_store_url("file:///data/spectra-flux.toml"),
            "file:///data/spectra-flux.toml"
        );
    }

    #[tokio::test]
    async fn test_file_config_store_lifecycle() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "spectraflux_store_test_{}",
            uuid::Uuid::new_v4().simple()
        ));
        let target = tmp_dir.join("spectra-flux.toml");
        let store = FileConfigStore::new(&target);

        assert_eq!(store.backend_name(), "file");
        assert!(store.is_persistent());
        assert!(store.load_config().await.unwrap().is_none());

        store.save_config("port = 8089\n").await.unwrap();
        assert_eq!(
            store.load_config().await.unwrap().as_deref(),
            Some("port = 8089\n")
        );

        store.clear_config().await.unwrap();
        assert!(store.load_config().await.unwrap().is_none());
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
