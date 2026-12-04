use std::path::Path;
use std::str::FromStr;
use std::time::Duration;

use anyhow::Context;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};
use sqlx::SqlitePool;

/// Open the database. A file database gets WAL and a bounded pool; an in-memory
/// database is pinned to one connection so every query sees the same schema.
pub async fn connect(url: &str, max_connections: u32) -> anyhow::Result<SqlitePool> {
    let memory = url.contains(":memory:");
    if !memory {
        create_parent_directory(url)?;
    }

    let mut options = SqliteConnectOptions::from_str(url)
        .with_context(|| format!("invalid AIRPORT_DATABASE_URL `{url}`"))?
        .create_if_missing(true)
        .foreign_keys(true)
        .busy_timeout(Duration::from_secs(5))
        .journal_mode(if memory {
            SqliteJournalMode::Memory
        } else {
            SqliteJournalMode::Wal
        });

    options = options.synchronous(sqlx::sqlite::SqliteSynchronous::Normal);

    let pool = SqlitePoolOptions::new()
        .max_connections(if memory { 1 } else { max_connections })
        .acquire_timeout(Duration::from_secs(10))
        .connect_with(options)
        .await
        .context("could not open the Airport database")?;

    Ok(pool)
}

pub async fn checkpoint(pool: &SqlitePool) -> anyhow::Result<()> {
    // Fold the write-ahead log back into the main file so a restart does not
    // begin with a large `-wal` to recover. TRUNCATE also resets the log, and
    // the pragma is a no-op for an in-memory database.
    sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")
        .execute(pool)
        .await
        .context("could not checkpoint the Airport WAL")?;
    Ok(())
}

fn create_parent_directory(url: &str) -> anyhow::Result<()> {
    let path = url
        .strip_prefix("sqlite://")
        .or_else(|| url.strip_prefix("sqlite:"))
        .unwrap_or(url);
    let path = path.split('?').next().unwrap_or(path);
    if path.is_empty() || path == ":memory:" {
        return Ok(());
    }
    if let Some(parent) = Path::new(path).parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("could not create {}", parent.display()))?;
        }
    }
    Ok(())
}

/// Current schema revision, recorded in SQLite's `user_version`.
const SCHEMA_VERSION: i64 = 1;

/// Schema for a fresh install. Statements are idempotent so startup can run this
/// every time. The version marker refuses to let an older binary open a database
/// written by a newer one, which would otherwise corrupt data in confusing ways.
pub async fn migrate(pool: &SqlitePool) -> anyhow::Result<()> {
    let version: i64 = sqlx::query_scalar("PRAGMA user_version")
        .fetch_one(pool)
        .await
        .context("could not read the Airport schema version")?;
    if version > SCHEMA_VERSION {
        anyhow::bail!(
            "database schema version {version} is newer than this build supports \
             ({SCHEMA_VERSION}); upgrade Airport before starting it"
        );
    }
    sqlx::raw_sql(SCHEMA)
        .execute(pool)
        .await
        .context("could not apply the Airport schema")?;
    if version < SCHEMA_VERSION {
        sqlx::query(&format!("PRAGMA user_version = {SCHEMA_VERSION}"))
            .execute(pool)
            .await
            .context("could not record the Airport schema version")?;
    }
    Ok(())
}

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS users (
    id            TEXT PRIMARY KEY,
    email         TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    display_name  TEXT,
    created_at    INTEGER NOT NULL,
    disabled      INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS refresh_tokens (
    id          TEXT PRIMARY KEY,
    user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash  TEXT NOT NULL UNIQUE,
    expires_at  INTEGER NOT NULL,
    created_at  INTEGER NOT NULL,
    revoked_at  INTEGER,
    replaced_by TEXT
);
CREATE INDEX IF NOT EXISTS refresh_tokens_user ON refresh_tokens(user_id);
CREATE INDEX IF NOT EXISTS refresh_tokens_expiry ON refresh_tokens(expires_at);

CREATE TABLE IF NOT EXISTS devices (
    id                TEXT PRIMARY KEY,
    user_id           TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name              TEXT NOT NULL,
    platform          TEXT,
    public_key        TEXT,
    credential_hash   TEXT NOT NULL,
    credential_prefix TEXT NOT NULL,
    created_at        INTEGER NOT NULL,
    last_seen_at      INTEGER,
    revoked_at        INTEGER
);
CREATE INDEX IF NOT EXISTS devices_user ON devices(user_id);
-- Not unique on purpose: adding a UNIQUE index here would fail on databases
-- that already hold two devices with the same 64-bit prefix. The credential
-- lookup matches on the full hash as well, so a prefix collision cannot
-- authenticate the wrong row.
CREATE INDEX IF NOT EXISTS devices_credential ON devices(credential_prefix);

CREATE TABLE IF NOT EXISTS pairing_codes (
    code_hash   TEXT PRIMARY KEY,
    user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_name TEXT NOT NULL,
    expires_at  INTEGER NOT NULL,
    consumed_at INTEGER,
    created_at  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS pairing_codes_user ON pairing_codes(user_id);
CREATE INDEX IF NOT EXISTS pairing_codes_expiry ON pairing_codes(expires_at);

CREATE TABLE IF NOT EXISTS tickets (
    id          TEXT PRIMARY KEY,
    ticket_hash TEXT NOT NULL UNIQUE,
    user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_id   TEXT,
    kind        TEXT NOT NULL,
    expires_at  INTEGER NOT NULL,
    consumed_at INTEGER,
    created_at  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS tickets_expiry ON tickets(expires_at);

CREATE TABLE IF NOT EXISTS grants (
    id             TEXT PRIMARY KEY,
    device_id      TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    owner_user_id  TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    grantee_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    label          TEXT,
    allowed_events TEXT NOT NULL,
    created_at     INTEGER NOT NULL,
    revoked_at     INTEGER
);
CREATE INDEX IF NOT EXISTS grants_device ON grants(device_id);
CREATE INDEX IF NOT EXISTS grants_grantee ON grants(grantee_user_id);
CREATE INDEX IF NOT EXISTS grants_owner ON grants(owner_user_id, created_at);
CREATE UNIQUE INDEX IF NOT EXISTS grants_active
    ON grants(device_id, grantee_user_id) WHERE revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS device_counters (
    device_id TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    last_seq  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS messages (
    id                   TEXT PRIMARY KEY,
    target_device_id     TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    seq                  INTEGER NOT NULL,
    sender_key           TEXT NOT NULL,
    sender_user_id       TEXT NOT NULL,
    sender_device_id     TEXT,
    sender_connection_id TEXT,
    sender_public_key    TEXT,
    msg_id               TEXT NOT NULL,
    event                TEXT NOT NULL,
    content_type         TEXT NOT NULL,
    payload              TEXT NOT NULL,
    enc                  TEXT,
    reply_to             TEXT,
    created_at           INTEGER NOT NULL,
    expires_at           INTEGER,
    delivered_at         INTEGER,
    acked_at             INTEGER,
    UNIQUE(target_device_id, seq),
    UNIQUE(sender_key, msg_id)
);
CREATE INDEX IF NOT EXISTS messages_pending
    ON messages(target_device_id, seq) WHERE acked_at IS NULL;
CREATE INDEX IF NOT EXISTS messages_retention ON messages(created_at);
"#;

#[cfg(test)]
mod tests {
    use super::*;

    async fn memory_pool() -> SqlitePool {
        connect("sqlite::memory:", 1).await.expect("database")
    }

    /// The plan for `store::grants_owned_by`. A missing
    /// `grants(owner_user_id, created_at)` index shows up as a `TEMP B-TREE`.
    const GRANTS_OWNED_BY: &str =
        "SELECT * FROM grants WHERE owner_user_id = ? AND revoked_at IS NULL ORDER BY created_at";

    async fn query_plan(pool: &SqlitePool, sql: &str) -> String {
        let rows: Vec<(i64, i64, i64, String)> =
            sqlx::query_as(&format!("EXPLAIN QUERY PLAN {sql}"))
                .fetch_all(pool)
                .await
                .expect("query plan");
        rows.into_iter()
            .map(|(_, _, _, detail)| detail)
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[tokio::test]
    async fn grants_owned_by_uses_an_index_instead_of_a_temp_btree() {
        let pool = memory_pool().await;
        migrate(&pool).await.expect("schema");

        let plan = query_plan(&pool, GRANTS_OWNED_BY).await;
        assert!(
            !plan.contains("TEMP B-TREE"),
            "grants_owned_by still sorts in a temporary b-tree:\n{plan}"
        );
        assert!(
            plan.contains("grants_owner"),
            "grants_owned_by does not use the grants_owner index:\n{plan}"
        );
    }

    #[tokio::test]
    async fn expiry_lookups_use_their_indexes() {
        let pool = memory_pool().await;
        migrate(&pool).await.expect("schema");

        let refresh = query_plan(&pool, "SELECT id FROM refresh_tokens WHERE expires_at < 1").await;
        assert!(
            refresh.contains("refresh_tokens_expiry"),
            "refresh token expiry sweep is unindexed:\n{refresh}"
        );

        let pairing = query_plan(
            &pool,
            "SELECT code_hash FROM pairing_codes WHERE expires_at < 1",
        )
        .await;
        assert!(
            pairing.contains("pairing_codes_expiry"),
            "pairing code expiry sweep is unindexed:\n{pairing}"
        );
    }

    #[tokio::test]
    async fn migrate_is_idempotent() {
        let pool = memory_pool().await;
        migrate(&pool).await.expect("first migrate");
        migrate(&pool).await.expect("second migrate");

        let version: i64 = sqlx::query_scalar("PRAGMA user_version")
            .fetch_one(&pool)
            .await
            .expect("schema version");
        assert_eq!(version, SCHEMA_VERSION);

        let indexes: Vec<String> = sqlx::query_scalar(
            "SELECT name FROM sqlite_master WHERE type = 'index' AND name IN
             ('grants_owner', 'refresh_tokens_expiry', 'pairing_codes_expiry')",
        )
        .fetch_all(&pool)
        .await
        .expect("indexes");
        assert_eq!(indexes.len(), 3, "missing indexes: {indexes:?}");
    }

    /// Shutdown checkpoints the WAL so the next start does not recover a large
    /// log. A file database is required: an in-memory one has no WAL at all.
    #[tokio::test]
    async fn checkpoint_folds_the_wal_back_into_the_database() {
        let dir = std::env::temp_dir().join(format!(
            "airport-checkpoint-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("airport.db");
        let url = format!("sqlite://{}", path.display());

        let pool = connect(&url, 1).await.expect("database");
        migrate(&pool).await.expect("schema");
        sqlx::query("INSERT INTO users (id, email, password_hash, created_at) VALUES ('u1', 'a@b.c', 'x', 1)")
            .execute(&pool)
            .await
            .expect("write");
        assert!(
            path.with_extension("db-wal").exists(),
            "the write must have reached the write-ahead log"
        );

        checkpoint(&pool).await.expect("checkpoint");

        // TRUNCATE leaves an empty log, so the write is only in the main file.
        let wal = std::fs::metadata(path.with_extension("db-wal"))
            .map(|meta| meta.len())
            .unwrap_or(0);
        assert_eq!(wal, 0, "the WAL still holds {wal} bytes");

        pool.close().await;
        std::fs::remove_dir_all(&dir).ok();
    }
}
