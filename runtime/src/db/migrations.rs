use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::Arc;

/// A statically embedded database migration compatible with dbmate.
#[derive(Debug, Clone)]
pub struct Migration {
    pub version: &'static str,
    pub name: &'static str,
    pub raw_sql: &'static str,
}

/// Owned, serializable migration specification used by both core chassis and fluxcell-owned migrations.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MigrationSpec {
    pub version: String,
    pub name: String,
    pub raw_sql: String,
}

impl MigrationSpec {
    pub fn new(version: impl Into<String>, name: impl Into<String>, raw_sql: impl Into<String>) -> Self {
        Self {
            version: version.into(),
            name: name.into(),
            raw_sql: raw_sql.into(),
        }
    }

    pub fn up_sql(&self) -> &str {
        extract_directive_sql(&self.raw_sql, "-- migrate:up", "-- migrate:down")
    }

    pub fn down_sql(&self) -> &str {
        extract_directive_sql(&self.raw_sql, "-- migrate:down", "-- migrate:up")
    }

    /// Formats the version key stored in `schema_migrations` (`<namespace>:<version>` or bare `<version>`).
    pub fn tracked_version(&self, namespace: Option<&str>) -> String {
        match namespace.map(str::trim).filter(|s| !s.is_empty()) {
            Some(ns) => format!("{}:{}", ns, self.version),
            None => self.version.clone(),
        }
    }
}

impl Migration {
    pub const fn new(version: &'static str, name: &'static str, raw_sql: &'static str) -> Self {
        Self {
            version,
            name,
            raw_sql,
        }
    }

    pub fn to_spec(&self) -> MigrationSpec {
        MigrationSpec {
            version: self.version.to_string(),
            name: self.name.to_string(),
            raw_sql: self.raw_sql.to_string(),
        }
    }

    /// Extracts the SQL statements designated for the `up` migration.
    pub fn up_sql(&self) -> &str {
        extract_directive_sql(self.raw_sql, "-- migrate:up", "-- migrate:down")
    }

    /// Extracts the SQL statements designated for the `down` migration.
    pub fn down_sql(&self) -> &str {
        extract_directive_sql(self.raw_sql, "-- migrate:down", "-- migrate:up")
    }
}

fn extract_directive_sql<'a>(raw: &'a str, target: &str, opposite: &str) -> &'a str {
    if let Some(target_idx) = raw.find(target) {
        let content_start = target_idx + target.len();
        let rest = &raw[content_start..];
        if let Some(opposite_idx) = rest.find(opposite) {
            rest[..opposite_idx].trim()
        } else {
            rest.trim()
        }
    } else {
        raw.trim()
    }
}

/// The registry of embedded core chassis migrations for SpectraFlux.
/// Fluxcell-specific tables (e.g., `auth_users`, `auth_signing_keys`) live inside
/// their respective fluxcells and are applied only when that fluxcell is enabled.
pub const EMBEDDED_MIGRATIONS: &[Migration] = &[
    Migration::new(
        "20260919000001",
        "create_auth_user_roles",
        include_str!("../../../db/migrations/20260919000001_create_auth_user_roles.sql"),
    ),
];

/// Idempotently applies core chassis embedded migrations against PostgreSQL.
#[cfg(feature = "postgres")]
pub async fn run_embedded_migrations(pool: &Arc<deadpool_postgres::Pool>) -> Result<usize> {
    let specs: Vec<MigrationSpec> = EMBEDDED_MIGRATIONS.iter().map(Migration::to_spec).collect();
    apply_migrations(pool, None, &specs).await
}

/// Idempotently applies a batch of `dbmate`-formatted migrations for either the core chassis
/// (`namespace = None`) or a specific fluxcell (`namespace = Some("authn")`).
///
/// Uses a transaction-scoped PostgreSQL advisory lock so concurrent replicas never race on DDL,
/// and namespaces fluxcell migration versions as `<fluxcell>:<version>` in `schema_migrations`.
#[cfg(feature = "postgres")]
pub async fn apply_migrations(
    pool: &Arc<deadpool_postgres::Pool>,
    namespace: Option<&str>,
    migrations: &[MigrationSpec],
) -> Result<usize> {
    if migrations.is_empty() {
        return Ok(0);
    }

    let mut client = pool
        .get()
        .await
        .context("Failed to acquire PostgreSQL connection from pool for migrations")?;

    // 1. Ensure dbmate standard schema_migrations table exists
    client
        .batch_execute(
            r#"
            CREATE TABLE IF NOT EXISTS schema_migrations (
                version VARCHAR(255) PRIMARY KEY
            );
            "#,
        )
        .await
        .context("Failed to ensure schema_migrations table exists")?;

    // 2. Query already applied migrations
    let rows = client
        .query("SELECT version FROM schema_migrations", &[])
        .await
        .context("Failed to query schema_migrations table")?;

    let applied: HashSet<String> = rows.into_iter().map(|r| r.get::<_, String>(0)).collect();

    // 3. Sort migrations chronologically by version
    let mut sorted = migrations.to_vec();
    sorted.sort_by(|a, b| a.version.cmp(&b.version));

    let mut applied_count = 0;
    const MIGRATION_ADVISORY_LOCK_KEY: i64 = 739_182_739_182;

    for m in sorted {
        let tracked = m.tracked_version(namespace);
        // Also skip if bare version was previously applied before namespacing
        if applied.contains(&tracked) || applied.contains(&m.version) {
            continue;
        }

        let up_sql = m.up_sql();
        if up_sql.is_empty() {
            continue;
        }

        log::info!(
            "Running database migration: {} ({}) ...",
            tracked,
            m.name
        );

        let tx = client
            .transaction()
            .await
            .with_context(|| format!("Failed to start transaction for migration {}", tracked))?;

        tx.execute("SELECT pg_advisory_xact_lock($1)", &[&MIGRATION_ADVISORY_LOCK_KEY])
            .await
            .with_context(|| format!("Failed to acquire advisory lock for migration {}", tracked))?;

        // Re-check inside lock in case another replica just applied it
        let already = tx
            .query_opt(
                "SELECT 1 FROM schema_migrations WHERE version = $1 OR version = $2",
                &[&tracked, &m.version],
            )
            .await?
            .is_some();
        if already {
            tx.commit().await?;
            continue;
        }

        tx.batch_execute(up_sql)
            .await
            .with_context(|| format!("Failed to execute DDL for migration {}", tracked))?;

        tx.execute(
            "INSERT INTO schema_migrations (version) VALUES ($1) ON CONFLICT (version) DO NOTHING",
            &[&tracked],
        )
        .await
        .with_context(|| format!("Failed to record version {} in schema_migrations", tracked))?;

        tx.commit()
            .await
            .with_context(|| format!("Failed to commit transaction for migration {}", tracked))?;

        log::info!(
            "Successfully applied database migration: {} ({})",
            tracked,
            m.name
        );
        applied_count += 1;
    }

    if applied_count == 0 {
        log::info!(
            "Database schema for '{}' is up-to-date (no pending migrations)",
            namespace.unwrap_or("core")
        );
    } else {
        log::info!(
            "Applied {} pending database migration(s) for '{}'",
            applied_count,
            namespace.unwrap_or("core")
        );
    }

    Ok(applied_count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_directive_sql() {
        let raw = r#"
        -- migrate:up
        CREATE TABLE test_table (id INT);
        CREATE INDEX idx_test ON test_table(id);

        -- migrate:down
        DROP TABLE test_table;
        "#;

        let migration = Migration::new("20260101000001", "test_mig", raw);
        let up = migration.up_sql();
        assert!(up.contains("CREATE TABLE test_table"));
        assert!(up.contains("CREATE INDEX idx_test"));
        assert!(!up.contains("DROP TABLE"));

        let down = migration.down_sql();
        assert!(down.contains("DROP TABLE test_table"));
        assert!(!down.contains("CREATE TABLE test_table"));
    }

    #[test]
    fn test_embedded_migrations_validity() {
        assert!(!EMBEDDED_MIGRATIONS.is_empty());
        for m in EMBEDDED_MIGRATIONS {
            assert!(!m.version.is_empty());
            assert!(!m.name.is_empty());
            let up = m.up_sql();
            assert!(!up.is_empty(), "Migration {} up_sql must not be empty", m.version);
            assert!(
                up.contains("CREATE TABLE") || up.contains("ALTER TABLE"),
                "Migration {} up_sql should contain CREATE TABLE or ALTER TABLE",
                m.version
            );
        }
    }
}
