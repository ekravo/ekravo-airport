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

    // FULL, not NORMAL. In WAL mode NORMAL only fsyncs at checkpoints, so a
    // commit that the server has already acknowledged (an accepted mailbox
    // write, an ack that retires a message) can still be lost when the machine
    // loses power before the next checkpoint. A relay must not ack mail it can
    // forget, so every commit pays for an fsync of the WAL. The trade-off is
    // throughput: writes are now bounded by fsync latency (roughly a few
    // hundred to a few thousand commits/second on a local SSD) instead of by
    // page-cache speed. The write volume here is per-message, not bulk, so the
    // durability is worth more than the lost batching.
    options = options.synchronous(sqlx::sqlite::SqliteSynchronous::Full);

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
pub const SCHEMA_VERSION: i64 = 6;

/// Bring the database up to `SCHEMA_VERSION`.
///
/// `CREATE TABLE IF NOT EXISTS` does not change a table that already exists, so
/// applying the baseline schema to an older database silently skips every new
/// column and constraint while still recording the new version. Instead, the
/// version actually stored in `user_version` selects which migration steps run.
/// A fresh database runs the baseline and then every step, which keeps a fresh
/// install byte-identical to an upgraded one.
///
/// Everything runs inside one `BEGIN IMMEDIATE` transaction, including the
/// `user_version` write, so a failure part-way through leaves neither a
/// half-migrated schema nor a bumped version. A database written by a newer
/// build is refused rather than silently misread.
pub async fn migrate(pool: &SqlitePool) -> anyhow::Result<()> {
    let mut tx = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .context("could not start the Airport schema transaction")?;

    let stored: i64 = sqlx::query_scalar("PRAGMA user_version")
        .fetch_one(&mut *tx)
        .await
        .context("could not read the Airport schema version")?;
    if stored > SCHEMA_VERSION {
        tx.rollback().await.ok();
        anyhow::bail!(
            "database schema version {stored} is newer than this build supports \
             ({SCHEMA_VERSION}); upgrade Airport before starting it"
        );
    }

    let version = if stored == 0 && baseline_tables_exist(&mut tx).await? {
        // A database created before the version marker existed holds the
        // baseline tables but reports version 0. Treat it as version 1 instead
        // of as a fresh install, which would skip the migration steps.
        1
    } else {
        stored
    };

    if version == SCHEMA_VERSION {
        tx.rollback().await.ok();
        return Ok(());
    }

    sqlx::raw_sql(BASELINE)
        .execute(&mut *tx)
        .await
        .context("could not apply the Airport baseline schema")?;

    for (target, step) in MIGRATIONS {
        if *target > version {
            sqlx::raw_sql(step)
                .execute(&mut *tx)
                .await
                .with_context(|| {
                    format!("could not migrate the Airport schema to version {target}")
                })?;
        }
    }

    sqlx::query(&format!("PRAGMA user_version = {SCHEMA_VERSION}"))
        .execute(&mut *tx)
        .await
        .context("could not record the Airport schema version")?;
    tx.commit()
        .await
        .context("could not commit the Airport schema transaction")?;
    Ok(())
}

/// Whether the baseline schema is already present. Used only to recognise a
/// database that predates the `user_version` marker.
async fn baseline_tables_exist(tx: &mut sqlx::SqliteConnection) -> anyhow::Result<bool> {
    let tables: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'users'",
    )
    .fetch_one(&mut *tx)
    .await
    .context("could not inspect the Airport schema")?;
    Ok(tables > 0)
}

/// Ordered schema steps. Each entry takes a database at `target - 1` to
/// `target`; the loop skips steps the database has already run.
const MIGRATIONS: &[(i64, &str)] = &[
    (2, MIGRATION_V2),
    (3, MIGRATION_V3),
    (4, MIGRATION_V4),
    (5, MIGRATION_V5),
    (6, MIGRATION_V6),
];

/// Schema version 1: the original table set. Statements are idempotent, so this
/// runs on every migration and adds anything a v1 database is missing.
const BASELINE: &str = r#"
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

/// Schema version 2.
///
/// The mailbox idempotency key becomes `(target_device_id, sender_key, msg_id)`:
/// scoping it to the sender alone made a reused `msgId` answer `duplicate` for a
/// recipient that never received anything, with the first device's `seq` and
/// `deliveryId` in the receipt. SQLite cannot drop or add a table constraint, so
/// `messages` is rebuilt with the same columns and its rows copied verbatim;
/// nothing else in the schema references `messages`, so the drop is safe. The
/// old `UNIQUE(sender_key, msg_id)` autoindex disappears with the old table.
///
/// `users.token_epoch` lets `logout` invalidate every access token already
/// issued to the account: the claim is compared against this column on every
/// authenticated request.
const MIGRATION_V2: &str = r#"
CREATE TABLE messages_v2 (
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
    UNIQUE(target_device_id, seq)
);

INSERT INTO messages_v2 (
    id, target_device_id, seq, sender_key, sender_user_id, sender_device_id,
    sender_connection_id, sender_public_key, msg_id, event, content_type, payload,
    enc, reply_to, created_at, expires_at, delivered_at, acked_at
)
SELECT
    id, target_device_id, seq, sender_key, sender_user_id, sender_device_id,
    sender_connection_id, sender_public_key, msg_id, event, content_type, payload,
    enc, reply_to, created_at, expires_at, delivered_at, acked_at
FROM messages;

DROP TABLE messages;
ALTER TABLE messages_v2 RENAME TO messages;

CREATE INDEX IF NOT EXISTS messages_pending
    ON messages(target_device_id, seq) WHERE acked_at IS NULL;
CREATE INDEX IF NOT EXISTS messages_retention ON messages(created_at);
CREATE UNIQUE INDEX IF NOT EXISTS messages_idempotency
    ON messages(target_device_id, sender_key, msg_id);

ALTER TABLE users ADD COLUMN token_epoch INTEGER NOT NULL DEFAULT 0;
"#;

/// Schema version 3.
///
/// `dead_letter` preserves mailbox rows that the retention sweep has to drop
/// while they are still unacknowledged, so a message that a device never read
/// is auditable instead of silently destroyed. The table carries the original
/// `messages` row verbatim plus `dropped_at` (when the sweep removed it) and
/// `reason` (why).
///
/// Deliberately no foreign key to `devices`: the mailbox row it copies is
/// removed by `ON DELETE CASCADE` when a device is deleted, and a dead letter
/// that cascaded away with it would defeat the purpose of keeping the copy.
/// `id` is the original message id, so a retried batch replaces rather than
/// duplicates.
const MIGRATION_V3: &str = r#"
CREATE TABLE IF NOT EXISTS dead_letter (
    id                   TEXT PRIMARY KEY,
    target_device_id     TEXT NOT NULL,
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
    dropped_at           INTEGER NOT NULL,
    reason               TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS dead_letter_dropped_at ON dead_letter(dropped_at);
CREATE INDEX IF NOT EXISTS dead_letter_device ON dead_letter(target_device_id, dropped_at);
"#;

/// Schema version 4.
///
/// `audit_events` records security-relevant device lifecycle changes that must
/// outlive the device itself. Key rotation is the first producer: it records who
/// rotated a key, when, and the fingerprints before and after, so a peer that
/// sees a changed fingerprint can trace it to an authorized action instead of a
/// suspected relay substitution.
///
/// Deliberately no foreign key, for the same reason as `dead_letter`: the trail
/// must survive the device and its account being deleted. `device_id` is the
/// stable identifier that grants and mailbox rows also use, so an audit row can
/// be joined back to them for as long as they exist.
const MIGRATION_V4: &str = r#"
CREATE TABLE IF NOT EXISTS audit_events (
    id              TEXT PRIMARY KEY,
    user_id         TEXT NOT NULL,
    device_id       TEXT,
    event           TEXT NOT NULL,
    actor_device_id TEXT,
    old_fingerprint TEXT,
    new_fingerprint TEXT,
    created_at      INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS audit_events_device ON audit_events(device_id, created_at);
CREATE INDEX IF NOT EXISTS audit_events_user ON audit_events(user_id, created_at);
"#;

/// Schema version 5.
///
/// Grants gain a lifetime and a workload binding.
///
/// `expires_at` is a Unix-second deadline. `NULL` keeps the pre-v5 behaviour:
/// the grant never expires. Existing rows are backfilled with `NULL`, so an
/// upgrade does not retroactively shorten a share an owner already handed out.
///
/// `workload` and `audience` name the workload a grant is bound to. Both are
/// nullable and independent: a non-`NULL` value is a constraint the requesting
/// connection must satisfy, while `NULL` means "no restriction", which is what
/// every pre-v5 row becomes. Keeping them separate lets an operator label the
/// workload (`workload`) and, if the client presents a different audience
/// identifier, still pin the authorization check (`audience`).
///
/// The partial index covers the expiry sweep; `NULL` rows are not indexed.
const MIGRATION_V5: &str = r#"
ALTER TABLE grants ADD COLUMN expires_at INTEGER;
ALTER TABLE grants ADD COLUMN workload TEXT;
ALTER TABLE grants ADD COLUMN audience TEXT;
CREATE INDEX IF NOT EXISTS grants_expiry
    ON grants(expires_at) WHERE expires_at IS NOT NULL;
"#;

/// Schema version 6: the per-owner authorization boundary (audit A-04).
///
/// Every account gains an owner identity: `owner_subject` (an opaque Ekravo
/// user or tenant id) and `owner_kind` (`user`, `tenant`, or `service`). A
/// device inherits its account's identity, and every grant and mailbox row is
/// bound to the owner subject of the device it belongs to.
///
/// Existing rows are backfilled as one shared `service` owner named
/// `legacy-service`, which is exactly today's deployment: one Website service
/// account owns every device, so the only boundary between two Ekravo users is
/// the Website's own map. Keeping every pre-v6 account in one scope means an
/// upgrade changes no behaviour: existing grants do not suddenly cross an owner
/// boundary, and the shared account keeps working without the admin capability.
/// New rows written by this build always name their owner explicitly; the
/// column defaults exist only so the backfill can run and are documented as a
/// migration artefact, never as an intended value for a new row.
///
/// `tickets.admin` records whether the admin capability was presented when the
/// ticket was minted. A WebSocket upgrade cannot carry the header, so without
/// this column a service caller's cross-owner scope would be lost between
/// `POST /tickets` and `GET /v1/connect`.
const MIGRATION_V6: &str = r#"
ALTER TABLE users ADD COLUMN owner_subject TEXT NOT NULL DEFAULT 'legacy-service';
ALTER TABLE users ADD COLUMN owner_kind TEXT NOT NULL DEFAULT 'service';
ALTER TABLE devices ADD COLUMN owner_subject TEXT NOT NULL DEFAULT 'legacy-service';
ALTER TABLE devices ADD COLUMN owner_kind TEXT NOT NULL DEFAULT 'service';
ALTER TABLE grants ADD COLUMN owner_subject TEXT NOT NULL DEFAULT 'legacy-service';
ALTER TABLE messages ADD COLUMN owner_subject TEXT NOT NULL DEFAULT 'legacy-service';
ALTER TABLE tickets ADD COLUMN admin INTEGER NOT NULL DEFAULT 0;

UPDATE devices SET
    owner_subject = COALESCE(
        (SELECT users.owner_subject FROM users WHERE users.id = devices.user_id),
        owner_subject),
    owner_kind = COALESCE(
        (SELECT users.owner_kind FROM users WHERE users.id = devices.user_id),
        owner_kind);

UPDATE grants SET owner_subject = COALESCE(
    (SELECT devices.owner_subject FROM devices WHERE devices.id = grants.device_id),
    owner_subject);

UPDATE messages SET owner_subject = COALESCE(
    (SELECT devices.owner_subject FROM devices WHERE devices.id = messages.target_device_id),
    owner_subject);

CREATE INDEX IF NOT EXISTS users_owner ON users(owner_subject);
CREATE INDEX IF NOT EXISTS devices_owner ON devices(owner_subject, created_at);
CREATE INDEX IF NOT EXISTS grants_owner_subject ON grants(owner_subject, created_at);
CREATE INDEX IF NOT EXISTS messages_owner ON messages(owner_subject, target_device_id);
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
    async fn connections_commit_with_full_synchronous() {
        // SQLite reports 2 for FULL and 1 for NORMAL. An acked mailbox write is
        // only durable across a power loss with FULL, so guard the setting.
        let pool = memory_pool().await;
        let level: i64 = sqlx::query_scalar("PRAGMA synchronous")
            .fetch_one(&pool)
            .await
            .expect("pragma synchronous");
        assert_eq!(level, 2, "the write path must use synchronous=FULL");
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
             ('grants_owner', 'refresh_tokens_expiry', 'pairing_codes_expiry',
              'messages_idempotency', 'grants_expiry')",
        )
        .fetch_all(&pool)
        .await
        .expect("indexes");
        assert_eq!(indexes.len(), 5, "missing indexes: {indexes:?}");
    }

    async fn version_of(pool: &SqlitePool) -> i64 {
        sqlx::query_scalar("PRAGMA user_version")
            .fetch_one(pool)
            .await
            .expect("schema version")
    }

    async fn columns_of(pool: &SqlitePool, table: &str) -> Vec<String> {
        let rows: Vec<(i64, String, String, i64, Option<String>, i64)> =
            sqlx::query_as(&format!("PRAGMA table_info({table})"))
                .fetch_all(pool)
                .await
                .expect("table info");
        rows.into_iter().map(|row| row.1).collect()
    }

    /// A database exactly as the version 1 binary left it: the baseline schema
    /// with the version marker set.
    async fn version_one_pool() -> SqlitePool {
        let pool = memory_pool().await;
        sqlx::raw_sql(BASELINE)
            .execute(&pool)
            .await
            .expect("baseline schema");
        sqlx::query("PRAGMA user_version = 1")
            .execute(&pool)
            .await
            .expect("version marker");
        pool
    }

    /// Seed one account and two devices, and one queued message for the first.
    async fn seed_version_one(pool: &SqlitePool) {
        sqlx::query(
            "INSERT INTO users (id, email, password_hash, created_at)
             VALUES ('usr_1', 'kept@example.com', 'hash', 1)",
        )
        .execute(pool)
        .await
        .expect("user");
        for device in ["dev_1", "dev_2"] {
            sqlx::query(
                "INSERT INTO devices
                 (id, user_id, name, credential_hash, credential_prefix, created_at)
                 VALUES (?, 'usr_1', ?, ?, ?, 1)",
            )
            .bind(device)
            .bind(device)
            .bind(format!("hash-{device}"))
            .bind(format!("prefix-{device}"))
            .execute(pool)
            .await
            .expect("device");
        }
        sqlx::query(
            "INSERT INTO messages
             (id, target_device_id, seq, sender_key, sender_user_id, msg_id,
              event, content_type, payload, created_at)
             VALUES ('msg_1', 'dev_1', 1, 'user:usr_1', 'usr_1', 'shared',
                     'chat.send', 'text', '{}', 1)",
        )
        .execute(pool)
        .await
        .expect("message");
    }

    /// The second half of the version 2 idempotency key: the same `msgId` from
    /// the same sender to a different device.
    async fn insert_second_recipient(pool: &SqlitePool) -> Result<(), sqlx::Error> {
        sqlx::query(
            "INSERT INTO messages
             (id, target_device_id, seq, sender_key, sender_user_id, msg_id,
              event, content_type, payload, created_at)
             VALUES ('msg_2', 'dev_2', 1, 'user:usr_1', 'usr_1', 'shared',
                     'chat.send', 'text', '{}', 1)",
        )
        .execute(pool)
        .await
        .map(|_| ())
    }

    #[tokio::test]
    async fn a_fresh_database_reaches_the_latest_version() {
        let pool = memory_pool().await;
        migrate(&pool).await.expect("schema");

        assert_eq!(version_of(&pool).await, SCHEMA_VERSION);
        assert!(
            columns_of(&pool, "users")
                .await
                .contains(&"token_epoch".to_string()),
            "a fresh database must have the token epoch column"
        );
        let indexes: Vec<String> =
            sqlx::query_scalar("SELECT name FROM sqlite_master WHERE type = 'index'")
                .fetch_all(&pool)
                .await
                .expect("indexes");
        assert!(indexes.contains(&"messages_idempotency".to_string()));
        assert!(
            columns_of(&pool, "audit_events")
                .await
                .contains(&"new_fingerprint".to_string()),
            "a fresh database must have the audit trail"
        );
        let grant_columns = columns_of(&pool, "grants").await;
        for expected in ["expires_at", "workload", "audience"] {
            assert!(
                grant_columns.contains(&expected.to_string()),
                "a fresh database must have grants.{expected}: {grant_columns:?}"
            );
        }
    }

    /// A database written by the version 4 binary: the baseline plus the v2-v4
    /// steps, with the version marker set. Used to prove the v5 upgrade runs in
    /// place instead of relying on `CREATE TABLE IF NOT EXISTS` to add columns.
    async fn version_four_pool() -> SqlitePool {
        let pool = memory_pool().await;
        sqlx::raw_sql(BASELINE)
            .execute(&pool)
            .await
            .expect("baseline schema");
        for step in [MIGRATION_V2, MIGRATION_V3, MIGRATION_V4] {
            sqlx::raw_sql(step)
                .execute(&pool)
                .await
                .expect("migration step");
        }
        sqlx::query("PRAGMA user_version = 4")
            .execute(&pool)
            .await
            .expect("version marker");
        pool
    }

    #[tokio::test]
    async fn a_version_four_database_upgrades_in_place_and_keeps_its_grants() {
        let pool = version_four_pool().await;
        sqlx::query(
            "INSERT INTO users (id, email, password_hash, created_at)
             VALUES ('usr_1', 'owner@example.com', 'hash', 1)",
        )
        .execute(&pool)
        .await
        .expect("owner");
        sqlx::query(
            "INSERT INTO users (id, email, password_hash, created_at)
             VALUES ('usr_2', 'guest@example.com', 'hash', 1)",
        )
        .execute(&pool)
        .await
        .expect("guest");
        sqlx::query(
            "INSERT INTO devices
             (id, user_id, name, credential_hash, credential_prefix, created_at)
             VALUES ('dev_1', 'usr_1', 'Shared', 'hash', 'prefix', 1)",
        )
        .execute(&pool)
        .await
        .expect("device");
        sqlx::query(
            "INSERT INTO grants
             (id, device_id, owner_user_id, grantee_user_id, label, allowed_events,
              created_at, revoked_at)
             VALUES ('grant_1', 'dev_1', 'usr_1', 'usr_2', 'legacy', '[\"*\"]', 1, NULL)",
        )
        .execute(&pool)
        .await
        .expect("grant");

        assert_eq!(version_of(&pool).await, 4);
        assert!(
            !columns_of(&pool, "grants")
                .await
                .contains(&"expires_at".to_string()),
            "a v4 database has no grant expiry column"
        );

        migrate(&pool).await.expect("upgrade");

        assert_eq!(version_of(&pool).await, SCHEMA_VERSION);
        let (id, label, expires_at, workload, audience): (
            String,
            String,
            Option<i64>,
            Option<String>,
            Option<String>,
        ) = sqlx::query_as(
            "SELECT id, label, expires_at, workload, audience FROM grants WHERE id = 'grant_1'",
        )
        .fetch_one(&pool)
        .await
        .expect("the existing grant must survive the upgrade");
        assert_eq!(id, "grant_1");
        assert_eq!(label, "legacy");
        assert_eq!(
            (expires_at, workload, audience),
            (None, None, None),
            "a pre-v5 grant must be backfilled as never-expiring and unbound"
        );

        let indexes: Vec<String> = sqlx::query_scalar(
            "SELECT name FROM sqlite_master WHERE type = 'index' AND name = 'grants_expiry'",
        )
        .fetch_all(&pool)
        .await
        .expect("indexes");
        assert_eq!(indexes, vec!["grants_expiry".to_string()]);
    }

    /// A database written by the version 5 binary: the baseline plus v2-v5.
    async fn version_five_pool() -> SqlitePool {
        let pool = memory_pool().await;
        sqlx::raw_sql(BASELINE)
            .execute(&pool)
            .await
            .expect("baseline schema");
        for step in [MIGRATION_V2, MIGRATION_V3, MIGRATION_V4, MIGRATION_V5] {
            sqlx::raw_sql(step)
                .execute(&pool)
                .await
                .expect("migration step");
        }
        sqlx::query("PRAGMA user_version = 5")
            .execute(&pool)
            .await
            .expect("version marker");
        pool
    }

    /// A v5 instance is today's deployment: one shared Website service account
    /// owns every device. The owner migration must backfill every row as that
    /// one `service` scope, so an upgrade changes no authorization decision, and
    /// must leave every pre-existing device, grant, and mailbox row reachable.
    #[tokio::test]
    async fn a_version_five_database_backfills_every_row_as_the_legacy_service_owner() {
        let pool = version_five_pool().await;
        sqlx::query(
            "INSERT INTO users (id, email, password_hash, created_at)
             VALUES ('usr_owner', 'owner@example.com', 'hash', 1)",
        )
        .execute(&pool)
        .await
        .expect("owner");
        sqlx::query(
            "INSERT INTO users (id, email, password_hash, created_at)
             VALUES ('usr_guest', 'guest@example.com', 'hash', 1)",
        )
        .execute(&pool)
        .await
        .expect("guest");
        sqlx::query(
            "INSERT INTO devices
             (id, user_id, name, credential_hash, credential_prefix, created_at)
             VALUES ('dev_legacy', 'usr_owner', 'Legacy', 'hash', 'prefix', 1)",
        )
        .execute(&pool)
        .await
        .expect("device");
        sqlx::query(
            "INSERT INTO grants
             (id, device_id, owner_user_id, grantee_user_id, label, allowed_events,
              created_at, revoked_at)
             VALUES ('grant_legacy', 'dev_legacy', 'usr_owner', 'usr_guest', 'legacy',
                     '[\"*\"]', 1, NULL)",
        )
        .execute(&pool)
        .await
        .expect("grant");
        sqlx::query(
            "INSERT INTO messages
             (id, target_device_id, seq, sender_key, sender_user_id, msg_id,
              event, content_type, payload, created_at)
             VALUES ('msg_legacy', 'dev_legacy', 1, 'user:usr_guest', 'usr_guest',
                     'shared', 'chat.send', 'text', '{}', 1)",
        )
        .execute(&pool)
        .await
        .expect("message");

        assert_eq!(version_of(&pool).await, 5);
        assert!(
            !columns_of(&pool, "users")
                .await
                .contains(&"owner_subject".to_string()),
            "a v5 database has no owner identity"
        );

        migrate(&pool).await.expect("upgrade");

        assert_eq!(version_of(&pool).await, SCHEMA_VERSION);
        assert_eq!(SCHEMA_VERSION, 6, "the owner migration is schema version 6");

        // Every account is one shared service owner, so existing grants keep
        // working and the shared account keeps its cross-device reach without
        // presenting the admin capability.
        let users: Vec<(String, String, String)> =
            sqlx::query_as("SELECT id, owner_subject, owner_kind FROM users ORDER BY id")
                .fetch_all(&pool)
                .await
                .expect("users");
        assert_eq!(users.len(), 2);
        for (id, subject, kind) in &users {
            assert_eq!(subject, "legacy-service", "user {id} owner subject");
            assert_eq!(kind, "service", "user {id} owner kind");
        }

        let (device_subject, device_kind): (String, String) =
            sqlx::query_as("SELECT owner_subject, owner_kind FROM devices WHERE id = 'dev_legacy'")
                .fetch_one(&pool)
                .await
                .expect("the device must survive the upgrade");
        assert_eq!(
            (device_subject.as_str(), device_kind.as_str()),
            ("legacy-service", "service")
        );

        let grant_subject: String =
            sqlx::query_scalar("SELECT owner_subject FROM grants WHERE id = 'grant_legacy'")
                .fetch_one(&pool)
                .await
                .expect("the grant must survive the upgrade");
        assert_eq!(grant_subject, "legacy-service");

        let (message_subject, seq): (String, i64) =
            sqlx::query_as("SELECT owner_subject, seq FROM messages WHERE id = 'msg_legacy'")
                .fetch_one(&pool)
                .await
                .expect("the queued message must survive the upgrade");
        assert_eq!(message_subject, "legacy-service");
        assert_eq!(seq, 1);

        let indexes: Vec<String> = sqlx::query_scalar(
            "SELECT name FROM sqlite_master WHERE type = 'index' AND name IN
             ('users_owner', 'devices_owner', 'grants_owner_subject', 'messages_owner')",
        )
        .fetch_all(&pool)
        .await
        .expect("indexes");
        assert_eq!(indexes.len(), 4, "missing owner indexes: {indexes:?}");

        // A ticket minted by the old binary has no admin capability.
        let admin: i64 = sqlx::query_scalar(
            "SELECT admin FROM tickets WHERE id = (SELECT id FROM tickets LIMIT 1)",
        )
        .fetch_optional(&pool)
        .await
        .expect("tickets")
        .unwrap_or(0);
        assert_eq!(admin, 0);
    }

    #[tokio::test]
    async fn a_version_one_database_upgrades_in_place_and_keeps_its_rows() {
        let pool = version_one_pool().await;
        seed_version_one(&pool).await;

        // Version 1 refuses the second recipient: the key ignored it.
        assert!(
            insert_second_recipient(&pool).await.is_err(),
            "the v1 schema must reject a reused msgId for another device"
        );
        assert!(!columns_of(&pool, "users")
            .await
            .contains(&"token_epoch".to_string()));
        assert!(
            columns_of(&pool, "dead_letter").await.is_empty(),
            "a version 1 database has no dead-letter table"
        );

        migrate(&pool).await.expect("upgrade");

        assert_eq!(version_of(&pool).await, SCHEMA_VERSION);
        let (id, device, seq, msg_id): (String, String, i64, String) = sqlx::query_as(
            "SELECT id, target_device_id, seq, msg_id FROM messages WHERE id = 'msg_1'",
        )
        .fetch_one(&pool)
        .await
        .expect("the queued message must survive the upgrade");
        assert_eq!(
            (id.as_str(), device.as_str(), seq, msg_id.as_str()),
            ("msg_1", "dev_1", 1, "shared")
        );

        let epoch: i64 = sqlx::query_scalar("SELECT token_epoch FROM users WHERE id = 'usr_1'")
            .fetch_one(&pool)
            .await
            .expect("the existing account gets the default epoch");
        assert_eq!(epoch, 0);

        assert!(
            columns_of(&pool, "dead_letter")
                .await
                .contains(&"dropped_at".to_string()),
            "the upgrade must create the dead-letter table"
        );
        assert!(
            columns_of(&pool, "audit_events")
                .await
                .contains(&"old_fingerprint".to_string()),
            "the upgrade must create the audit trail"
        );

        insert_second_recipient(&pool)
            .await
            .expect("the same msgId must queue for a second device after the upgrade");

        // The rebuilt table still enforces one sequence per device.
        assert!(
            sqlx::query(
                "INSERT INTO messages
                 (id, target_device_id, seq, sender_key, sender_user_id, msg_id,
                  event, content_type, payload, created_at)
                 VALUES ('msg_3', 'dev_1', 1, 'user:usr_1', 'usr_1', 'other',
                         'chat.send', 'text', '{}', 1)",
            )
            .execute(&pool)
            .await
            .is_err(),
            "duplicate sequence numbers must still be rejected"
        );
    }

    /// The dead-letter table must carry the whole original row plus provenance,
    /// or the preserved copy cannot answer "what was lost and why".
    #[tokio::test]
    async fn the_dead_letter_table_keeps_the_original_row_and_its_provenance() {
        let pool = memory_pool().await;
        migrate(&pool).await.expect("schema");

        let columns = columns_of(&pool, "dead_letter").await;
        for expected in [
            "id",
            "target_device_id",
            "seq",
            "sender_key",
            "sender_user_id",
            "msg_id",
            "event",
            "content_type",
            "payload",
            "created_at",
            "acked_at",
            "dropped_at",
            "reason",
        ] {
            assert!(
                columns.contains(&expected.to_string()),
                "dead_letter is missing `{expected}`: {columns:?}"
            );
        }

        let indexes: Vec<String> = sqlx::query_scalar(
            "SELECT name FROM sqlite_master WHERE type = 'index' AND name IN
             ('dead_letter_dropped_at', 'dead_letter_device')",
        )
        .fetch_all(&pool)
        .await
        .expect("indexes");
        assert_eq!(indexes.len(), 2, "missing indexes: {indexes:?}");

        // No foreign key: a deleted device must not take its dead letters with
        // it, otherwise the preserved copy cascades away again.
        let references: Vec<(i64, i64, String, String, String, String)> =
            sqlx::query_as("PRAGMA foreign_key_list(dead_letter)")
                .fetch_all(&pool)
                .await
                .expect("foreign keys");
        assert!(
            references.is_empty(),
            "dead_letter must not reference devices: {references:?}"
        );
    }

    #[tokio::test]
    async fn a_newer_database_is_refused() {
        let pool = memory_pool().await;
        migrate(&pool).await.expect("schema");
        sqlx::query(&format!("PRAGMA user_version = {}", SCHEMA_VERSION + 1))
            .execute(&pool)
            .await
            .expect("newer marker");

        let error = migrate(&pool)
            .await
            .expect_err("a newer database must be refused");
        assert!(
            error.to_string().contains("newer"),
            "unexpected error: {error}"
        );
        assert_eq!(version_of(&pool).await, SCHEMA_VERSION + 1);
    }

    /// A step that fails half-way must roll the whole migration back, including
    /// the version marker, so the database is still a usable version 1 and the
    /// next start retries instead of running against a half-migrated schema.
    #[tokio::test]
    async fn a_failed_migration_leaves_no_partial_state() {
        let pool = version_one_pool().await;
        seed_version_one(&pool).await;
        // The version 2 step rebuilds `messages` through this staging table, so
        // an existing one makes the step fail after the baseline has run.
        sqlx::query("CREATE TABLE messages_v2 (id TEXT)")
            .execute(&pool)
            .await
            .expect("conflicting table");

        migrate(&pool).await.expect_err("the migration must fail");

        assert_eq!(version_of(&pool).await, 1, "the version must not be bumped");
        assert!(
            !columns_of(&pool, "users")
                .await
                .contains(&"token_epoch".to_string()),
            "a failed migration must not add columns"
        );
        let messages: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM messages")
            .fetch_one(&pool)
            .await
            .expect("messages");
        assert_eq!(messages, 1, "the mailbox must be untouched");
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
