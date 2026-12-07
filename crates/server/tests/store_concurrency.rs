//! Regression coverage for the mailbox write path under a file-backed WAL.
//!
//! The in-memory integration suite pins SQLite to one connection, which hides
//! the read-then-write race that a deferred transaction has in WAL mode. This
//! test uses several connections and contends mailbox inserts with device acks;
//! before `BEGIN IMMEDIATE`, SQLite could return `SQLITE_BUSY_SNAPSHOT` and the
//! relay would drop the message.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use airport_server::db;
use airport_server::owner::OwnerIdentity;
use airport_server::store::{
    self, CreateDeviceOutcome, CreateUserOutcome, DeviceRow, InsertOutcome, NewMessage,
    RetentionCounters, RotateKeyOutcome, StoreError,
};
use base64::Engine;

struct TempDatabase {
    directory: PathBuf,
    url: String,
}

impl TempDatabase {
    fn new() -> Self {
        // A clock-derived suffix is not unique: two tests that start in the same
        // tick pick the same directory, share one SQLite file, and see each
        // other's rows. A process-local counter cannot collide.
        static NEXT_DATABASE: AtomicU64 = AtomicU64::new(0);
        let unique = NEXT_DATABASE.fetch_add(1, Ordering::Relaxed);
        let directory =
            std::env::temp_dir().join(format!("airport-store-{}-{unique}", std::process::id()));
        fs::create_dir_all(&directory).expect("temp directory");
        let path = directory.join("airport.db");
        let url = format!("sqlite://{}", path.to_string_lossy().replace('\\', "/"));
        Self { directory, url }
    }
}

impl Drop for TempDatabase {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}

#[tokio::test]
async fn closed_registration_admits_exactly_one_account_under_race() {
    let pool = db::connect("sqlite::memory:", 1).await.expect("database");
    db::migrate(&pool).await.expect("schema");

    let barrier = Arc::new(tokio::sync::Barrier::new(9));
    let mut tasks = Vec::new();
    for index in 0..8 {
        let pool = pool.clone();
        let barrier = Arc::clone(&barrier);
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            store::create_user_guarded(
                &pool,
                &format!("usr_race_{index}"),
                &format!("race-{index}@example.com"),
                "hash",
                None,
                &OwnerIdentity::user(format!("usr_race_{index}")),
                false,
            )
            .await
            .expect("guarded create")
        }));
    }
    barrier.wait().await;

    let mut created = 0;
    let mut closed = 0;
    for task in tasks {
        match task.await.expect("registration task") {
            CreateUserOutcome::Created => created += 1,
            CreateUserOutcome::RegistrationClosed => closed += 1,
        }
    }
    assert_eq!(created, 1, "only the first account may be created");
    assert_eq!(closed, 7, "every later concurrent registration is refused");

    let users: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
        .fetch_one(&pool)
        .await
        .expect("user count");
    assert_eq!(users, 1);
}

#[tokio::test]
async fn device_pairing_cap_holds_under_concurrent_exchanges() {
    let pool = db::connect("sqlite::memory:", 1).await.expect("database");
    db::migrate(&pool).await.expect("schema");
    store::create_user(
        &pool,
        "usr_cap",
        "cap@example.com",
        "hash",
        None,
        &OwnerIdentity::user("usr_cap"),
    )
    .await
    .expect("user");

    let barrier = Arc::new(tokio::sync::Barrier::new(9));
    let mut tasks = Vec::new();
    for index in 0..8 {
        let pool = pool.clone();
        let barrier = Arc::clone(&barrier);
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            let id = format!("dev_race_{index}");
            store::create_device_guarded(
                &pool,
                &DeviceRow {
                    id: id.clone(),
                    user_id: "usr_cap".to_string(),
                    owner_subject: "usr_cap".to_string(),
                    owner_kind: "user".to_string(),
                    name: format!("Device {index}"),
                    platform: None,
                    public_key: None,
                    credential_hash: format!("hash-{index}"),
                    credential_prefix: format!("prefix-{index}"),
                    created_at: 1,
                    last_seen_at: None,
                    revoked_at: None,
                },
                1,
            )
            .await
            .expect("guarded device create")
        }));
    }
    barrier.wait().await;

    let mut created = 0;
    let mut refused = 0;
    for task in tasks {
        match task.await.expect("device task") {
            CreateDeviceOutcome::Created => created += 1,
            CreateDeviceOutcome::LimitReached => refused += 1,
        }
    }
    assert_eq!(created, 1, "the active-device cap must not be exceeded");
    assert_eq!(refused, 7);

    let devices: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM devices WHERE user_id = ? AND revoked_at IS NULL")
            .bind("usr_cap")
            .fetch_one(&pool)
            .await
            .expect("device count");
    assert_eq!(devices, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_inserts_and_acks_do_not_lose_messages_to_busy_snapshot() {
    let database = TempDatabase::new();
    let pool = db::connect(&database.url, 8).await.expect("database");
    db::migrate(&pool).await.expect("schema");

    store::create_user(
        &pool,
        "usr_concurrency",
        "c@example.com",
        "hash",
        None,
        &OwnerIdentity::user("usr_concurrency"),
    )
    .await
    .expect("user");
    store::create_device(
        &pool,
        &DeviceRow {
            id: "dev_concurrency".to_string(),
            user_id: "usr_concurrency".to_string(),
            owner_subject: "usr_concurrency".to_string(),
            owner_kind: "user".to_string(),
            name: "Concurrent device".to_string(),
            platform: Some("test".to_string()),
            public_key: None,
            credential_hash: "hash".to_string(),
            credential_prefix: "prefix".to_string(),
            created_at: 1,
            last_seen_at: None,
            revoked_at: None,
        },
    )
    .await
    .expect("device");

    let (done_tx, done_rx) = tokio::sync::watch::channel(false);
    let barrier = Arc::new(tokio::sync::Barrier::new(5));
    let mut tasks = Vec::new();

    let ack_pool = pool.clone();
    let ack_barrier = Arc::clone(&barrier);
    let ack_task = tokio::spawn(async move {
        ack_barrier.wait().await;
        loop {
            if *done_rx.borrow() {
                break;
            }
            let pending = store::pending_messages(&ack_pool, "dev_concurrency", 1)
                .await
                .expect("pending messages");
            if let Some(row) = pending.into_iter().next() {
                store::ack_message_by_seq(&ack_pool, "dev_concurrency", row.seq)
                    .await
                    .expect("ack");
            }
            tokio::task::yield_now().await;
        }
    });

    for worker in 0..4 {
        let pool = pool.clone();
        let barrier = Arc::clone(&barrier);
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            for index in 0..50 {
                let id = format!("msg-row-{worker}-{index}");
                let msg_id = format!("msg-{worker}-{index}");
                let outcome = store::insert_message(
                    &pool,
                    NewMessage {
                        id: &id,
                        target_device_id: "dev_concurrency",
                        sender_key: "user:usr_concurrency",
                        sender_user_id: "usr_concurrency",
                        sender_device_id: None,
                        sender_connection_id: None,
                        sender_public_key: None,
                        msg_id: &msg_id,
                        event: "chat.send",
                        content_type: "text",
                        payload: "payload",
                        enc: None,
                        reply_to: None,
                        expires_at: None,
                        queue_limit: 10_000,
                    },
                )
                .await
                .unwrap_or_else(|error| {
                    panic!("insert {msg_id} failed: {error}");
                });
                assert!(
                    matches!(outcome, InsertOutcome::Inserted(_)),
                    "{msg_id} was unexpectedly treated as a duplicate"
                );
            }
        }));
    }

    for task in tasks {
        task.await.expect("insert worker");
    }
    done_tx.send(true).expect("stop ack worker");
    ack_task.await.expect("ack worker");

    let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM messages")
        .fetch_one(&pool)
        .await
        .expect("message count");
    assert_eq!(total, 200, "every concurrent insert is stored exactly once");

    let sequences: Vec<i64> = sqlx::query_scalar("SELECT seq FROM messages ORDER BY seq")
        .fetch_all(&pool)
        .await
        .expect("sequences");
    assert_eq!(sequences.len(), 200);
    assert_eq!(
        sequences,
        (1..=200).collect::<Vec<_>>(),
        "per-device sequence allocation has no gaps or duplicates"
    );

    // Close the pool before the temp-directory guard runs. On Windows an open
    // SQLite handle prevents the test from removing its own database.
    pool.close().await;
}

/// Create one user and one device so mailbox tests can target a real row.
async fn seed_device(pool: &sqlx::SqlitePool, user_id: &str, device_id: &str) {
    store::create_user(
        pool,
        user_id,
        &format!("{user_id}@example.com"),
        "hash",
        None,
        &OwnerIdentity::user(user_id),
    )
    .await
    .expect("user");
    store::create_device(
        pool,
        &DeviceRow {
            id: device_id.to_string(),
            user_id: user_id.to_string(),
            owner_subject: user_id.to_string(),
            owner_kind: "user".to_string(),
            name: "Mailbox device".to_string(),
            platform: Some("test".to_string()),
            public_key: None,
            credential_hash: "hash".to_string(),
            credential_prefix: "prefix".to_string(),
            created_at: 1,
            last_seen_at: None,
            revoked_at: None,
        },
    )
    .await
    .expect("device");
}

#[tokio::test]
async fn expired_messages_still_count_toward_the_mailbox_cap() {
    let database = TempDatabase::new();
    let pool = db::connect(&database.url, 4).await.expect("database");
    db::migrate(&pool).await.expect("schema");
    seed_device(&pool, "usr_ttl", "dev_ttl").await;

    // A sender chooses `ttlMs`. With `ttlMs: 0` every row is born expired, so an
    // expiry-aware depth would never reach the cap and the mailbox would grow
    // until the retention sweep.
    let queue_limit = 3;
    let expired_at = 1;
    for index in 0..queue_limit {
        let id = format!("ttl-row-{index}");
        let msg_id = format!("ttl-msg-{index}");
        let outcome = store::insert_message(
            &pool,
            NewMessage {
                id: &id,
                target_device_id: "dev_ttl",
                sender_key: "user:usr_ttl",
                sender_user_id: "usr_ttl",
                sender_device_id: None,
                sender_connection_id: None,
                sender_public_key: None,
                msg_id: &msg_id,
                event: "chat.send",
                content_type: "text",
                payload: "payload",
                enc: None,
                reply_to: None,
                expires_at: Some(expired_at),
                queue_limit,
            },
        )
        .await
        .unwrap_or_else(|error| panic!("insert {msg_id} failed: {error}"));
        assert!(matches!(outcome, InsertOutcome::Inserted(_)));
    }

    let error = match store::insert_message(
        &pool,
        NewMessage {
            id: "ttl-row-overflow",
            target_device_id: "dev_ttl",
            sender_key: "user:usr_ttl",
            sender_user_id: "usr_ttl",
            sender_device_id: None,
            sender_connection_id: None,
            sender_public_key: None,
            msg_id: "ttl-msg-overflow",
            event: "chat.send",
            content_type: "text",
            payload: "payload",
            enc: None,
            reply_to: None,
            expires_at: Some(expired_at),
            queue_limit,
        },
    )
    .await
    {
        Err(error) => error,
        Ok(_) => panic!("an expired backlog must still trip the cap"),
    };
    assert!(
        matches!(error, StoreError::MailboxFull),
        "expected MailboxFull, got {error}"
    );

    let stored: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM messages")
        .fetch_one(&pool)
        .await
        .expect("message count");
    assert_eq!(stored, queue_limit, "the rejected insert stored nothing");

    pool.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cleanup_deletes_in_batches_and_keeps_accepting_inserts() {
    let database = TempDatabase::new();
    let pool = db::connect(&database.url, 4).await.expect("database");
    db::migrate(&pool).await.expect("schema");
    seed_device(&pool, "usr_cleanup", "dev_cleanup").await;

    // More than one 500-row batch, so the loop has to run at least twice.
    let stale = 1_200;
    for index in 0..stale {
        let id = format!("stale-row-{index}");
        let msg_id = format!("stale-msg-{index}");
        store::insert_message(
            &pool,
            NewMessage {
                id: &id,
                target_device_id: "dev_cleanup",
                sender_key: "user:usr_cleanup",
                sender_user_id: "usr_cleanup",
                sender_device_id: None,
                sender_connection_id: None,
                sender_public_key: None,
                msg_id: &msg_id,
                event: "chat.send",
                content_type: "text",
                payload: "payload",
                enc: None,
                reply_to: None,
                expires_at: None,
                queue_limit: 100_000,
            },
        )
        .await
        .expect("insert stale row");
    }
    sqlx::query("UPDATE messages SET created_at = 1")
        .execute(&pool)
        .await
        .expect("age the rows");

    // A concurrent insert must not be starved by the delete: batching plus
    // `yield_now` leaves the write lock reachable between statements.
    let insert_pool = pool.clone();
    let inserter = tokio::spawn(async move {
        store::insert_message(
            &insert_pool,
            NewMessage {
                id: "fresh-row",
                target_device_id: "dev_cleanup",
                sender_key: "user:usr_cleanup",
                sender_user_id: "usr_cleanup",
                sender_device_id: None,
                sender_connection_id: None,
                sender_public_key: None,
                msg_id: "fresh-msg",
                event: "chat.send",
                content_type: "text",
                payload: "payload",
                enc: None,
                reply_to: None,
                expires_at: None,
                queue_limit: 100_000,
            },
        )
        .await
    });

    store::cleanup(&pool, 60, &RetentionCounters::new())
        .await
        .expect("cleanup");
    let outcome = inserter
        .await
        .expect("insert task")
        .expect("an insert during cleanup must still succeed");
    assert!(matches!(outcome, InsertOutcome::Inserted(_)));

    let stale_left: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM messages WHERE created_at < 1000")
            .fetch_one(&pool)
            .await
            .expect("stale count");
    assert_eq!(stale_left, 0, "cleanup removed every stale batch");

    let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM messages")
        .fetch_one(&pool)
        .await
        .expect("message count");
    assert_eq!(total, 1, "only the concurrent insert survives");

    pool.close().await;
}

#[tokio::test]
async fn cleanup_dead_letters_unacked_rows_and_deletes_acked_ones() {
    let database = TempDatabase::new();
    let pool = db::connect(&database.url, 4).await.expect("database");
    db::migrate(&pool).await.expect("schema");
    seed_device(&pool, "usr_dl", "dev_dl").await;

    for id in ["unacked-a", "unacked-b", "acked", "fresh"] {
        let msg_id = format!("msg-{id}");
        store::insert_message(
            &pool,
            NewMessage {
                id,
                target_device_id: "dev_dl",
                sender_key: "user:usr_dl",
                sender_user_id: "usr_dl",
                sender_device_id: None,
                sender_connection_id: None,
                sender_public_key: None,
                msg_id: &msg_id,
                event: "chat.send",
                content_type: "text",
                payload: "payload",
                enc: None,
                reply_to: None,
                expires_at: None,
                queue_limit: 100,
            },
        )
        .await
        .expect("insert message");
    }

    // Three rows are older than the 60 second retention window; the fourth
    // arrives now and must survive. One of the old rows was acknowledged, so it
    // is simply deleted instead of preserved.
    sqlx::query(
        "UPDATE messages SET created_at = 1 WHERE id IN ('unacked-a', 'unacked-b', 'acked')",
    )
    .execute(&pool)
    .await
    .expect("age the rows");
    sqlx::query("UPDATE messages SET acked_at = 2 WHERE id = 'acked'")
        .execute(&pool)
        .await
        .expect("ack one row");

    let counters = RetentionCounters::new();
    assert_eq!(counters.dead_letters(), 0, "the counter starts at zero");

    store::cleanup(&pool, 60, &counters).await.expect("cleanup");

    let preserved: Vec<(String, String, String, String, i64)> = sqlx::query_as(
        "SELECT id, target_device_id, payload, reason, dropped_at
         FROM dead_letter ORDER BY id",
    )
    .fetch_all(&pool)
    .await
    .expect("dead letters");
    assert_eq!(
        preserved
            .iter()
            .map(|(id, device, payload, reason, dropped_at)| (
                id.as_str(),
                device.as_str(),
                payload.as_str(),
                reason.as_str(),
                *dropped_at > 0
            ))
            .collect::<Vec<_>>(),
        vec![
            (
                "unacked-a",
                "dev_dl",
                "payload",
                store::DEAD_LETTER_RETENTION_UNACKED,
                true
            ),
            (
                "unacked-b",
                "dev_dl",
                "payload",
                store::DEAD_LETTER_RETENTION_UNACKED,
                true
            ),
        ],
        "only the unacked rows are preserved, with their original row and provenance"
    );

    let remaining: Vec<String> = sqlx::query_scalar("SELECT id FROM messages ORDER BY id")
        .fetch_all(&pool)
        .await
        .expect("messages");
    assert_eq!(
        remaining,
        vec!["fresh".to_string()],
        "the acked row is deleted and the unacked rows leave the mailbox"
    );

    assert_eq!(
        counters.dead_letters(),
        2,
        "the in-process counter tracks every preserved message"
    );

    // A second sweep must not re-preserve or re-count anything.
    store::cleanup(&pool, 60, &counters).await.expect("cleanup");
    assert_eq!(
        counters.dead_letters(),
        2,
        "an idle sweep leaves the counter alone"
    );
    let dead_letters: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM dead_letter")
        .fetch_one(&pool)
        .await
        .expect("dead letter count");
    assert_eq!(dead_letters, 2, "the dead-letter rows are not duplicated");

    pool.close().await;
}

/// A backlog larger than one batch must preserve every unacked row, including
/// the ones the first `DELETE` batch happens to pick.
#[tokio::test]
async fn cleanup_preserves_unacked_rows_across_batch_boundaries() {
    let database = TempDatabase::new();
    let pool = db::connect(&database.url, 4).await.expect("database");
    db::migrate(&pool).await.expect("schema");
    seed_device(&pool, "usr_dl_batch", "dev_dl_batch").await;

    let stale = 1_100;
    for index in 0..stale {
        let id = format!("row-{index:04}");
        let msg_id = format!("msg-{index:04}");
        store::insert_message(
            &pool,
            NewMessage {
                id: &id,
                target_device_id: "dev_dl_batch",
                sender_key: "user:usr_dl_batch",
                sender_user_id: "usr_dl_batch",
                sender_device_id: None,
                sender_connection_id: None,
                sender_public_key: None,
                msg_id: &msg_id,
                event: "chat.send",
                content_type: "text",
                payload: "payload",
                enc: None,
                reply_to: None,
                expires_at: None,
                queue_limit: 100_000,
            },
        )
        .await
        .expect("insert stale row");
    }
    sqlx::query("UPDATE messages SET created_at = 1")
        .execute(&pool)
        .await
        .expect("age the rows");

    let counters = RetentionCounters::new();
    store::cleanup(&pool, 60, &counters).await.expect("cleanup");

    let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM messages")
        .fetch_one(&pool)
        .await
        .expect("message count");
    assert_eq!(left, 0, "every stale row leaves the mailbox");

    let preserved: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM dead_letter")
        .fetch_one(&pool)
        .await
        .expect("dead letter count");
    assert_eq!(
        preserved, stale,
        "no unacked row is deleted before it is preserved"
    );
    assert_eq!(counters.dead_letters(), stale as u64);

    pool.close().await;
}

/// A mixed acked/unacked backlog larger than one batch: the copy and the delete
/// must cover exactly the same window, so no unacked row is counted twice and a
/// batch that copies more than it deletes still continues the sweep.
#[tokio::test]
async fn cleanup_mixed_backlog_moves_each_unacked_row_once() {
    let database = TempDatabase::new();
    let pool = db::connect(&database.url, 4).await.expect("database");
    db::migrate(&pool).await.expect("schema");
    seed_device(&pool, "usr_mixed", "dev_mixed").await;

    // Alternate acked and unacked rows by id so the delete window and the
    // unacked-only copy window diverge unless they are the same set.
    let stale = 1_100;
    let mut unacked = 0;
    for index in 0..stale {
        let id = format!("mixed-{index:04}");
        let msg_id = format!("mixed-msg-{index:04}");
        store::insert_message(
            &pool,
            NewMessage {
                id: &id,
                target_device_id: "dev_mixed",
                sender_key: "user:usr_mixed",
                sender_user_id: "usr_mixed",
                sender_device_id: None,
                sender_connection_id: None,
                sender_public_key: None,
                msg_id: &msg_id,
                event: "chat.send",
                content_type: "text",
                payload: "payload",
                enc: None,
                reply_to: None,
                expires_at: None,
                queue_limit: 100_000,
            },
        )
        .await
        .expect("insert stale row");
        if index % 2 == 0 {
            unacked += 1;
        }
    }
    sqlx::query("UPDATE messages SET created_at = 1")
        .execute(&pool)
        .await
        .expect("age the rows");
    sqlx::query("UPDATE messages SET acked_at = 2 WHERE CAST(substr(id, 7) AS INTEGER) % 2 = 1")
        .execute(&pool)
        .await
        .expect("ack the odd rows");

    let counters = RetentionCounters::new();
    store::cleanup(&pool, 60, &counters).await.expect("cleanup");

    let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM messages")
        .fetch_one(&pool)
        .await
        .expect("message count");
    assert_eq!(left, 0, "one sweep drains a mixed backlog completely");

    let preserved: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM dead_letter")
        .fetch_one(&pool)
        .await
        .expect("dead letter count");
    assert_eq!(
        preserved, unacked,
        "exactly the unacked rows are preserved, once each"
    );
    assert_eq!(
        counters.dead_letters(),
        preserved as u64,
        "the exported counter must equal the dead-letter table"
    );

    let acked_preserved: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM dead_letter WHERE acked_at IS NOT NULL")
            .fetch_one(&pool)
            .await
            .expect("acked dead letters");
    assert_eq!(
        acked_preserved, 0,
        "an acknowledged row is deleted, not preserved"
    );

    // An idle sweep changes neither the table nor the counter.
    store::cleanup(&pool, 60, &counters).await.expect("cleanup");
    assert_eq!(counters.dead_letters(), preserved as u64);
    let preserved_after: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM dead_letter")
        .fetch_one(&pool)
        .await
        .expect("dead letter count");
    assert_eq!(preserved_after, preserved);

    pool.close().await;
}

#[tokio::test]
async fn ack_by_msg_id_clears_the_oldest_duplicate() {
    let database = TempDatabase::new();
    let pool = db::connect(&database.url, 4).await.expect("database");
    db::migrate(&pool).await.expect("schema");
    seed_device(&pool, "usr_dupe", "dev_dupe").await;

    // Two senders reuse the same `msgId`; replay hands them out in `seq` order.
    for (index, sender) in ["user:usr_dupe", "user:usr_other"].iter().enumerate() {
        let id = format!("dupe-row-{index}");
        store::insert_message(
            &pool,
            NewMessage {
                id: &id,
                target_device_id: "dev_dupe",
                sender_key: sender,
                sender_user_id: "usr_dupe",
                sender_device_id: None,
                sender_connection_id: None,
                sender_public_key: None,
                msg_id: "shared-msg-id",
                event: "chat.send",
                content_type: "text",
                payload: "payload",
                enc: None,
                reply_to: None,
                expires_at: None,
                queue_limit: 100,
            },
        )
        .await
        .expect("insert duplicate");
    }

    let acked = store::ack_message_by_msg_id(&pool, "dev_dupe", "shared-msg-id")
        .await
        .expect("ack")
        .expect("a row was acknowledged");
    assert_eq!(acked.seq, 1, "the row delivered first is the one acked");
    assert_eq!(acked.sender_key, "user:usr_dupe");

    let unacked: Vec<i64> =
        sqlx::query_scalar("SELECT seq FROM messages WHERE acked_at IS NULL ORDER BY seq")
            .fetch_all(&pool)
            .await
            .expect("unacked rows");
    assert_eq!(unacked, vec![2], "exactly one duplicate remains pending");

    pool.close().await;
}

/// Revoking a grant drops the grantee's unacknowledged mail, but only when the
/// revoke actually flipped the row. The message DELETE is scoped by
/// `(device_id, grantee_user_id)`, not by grant id, so an unconditional delete
/// on a second (no-op) revoke would also wipe mail queued under a newer grant
/// for the same pair.
#[tokio::test]
async fn a_repeated_revoke_does_not_drop_mail_queued_under_a_new_grant() {
    let database = TempDatabase::new();
    let pool = db::connect(&database.url, 4).await.expect("database");
    db::migrate(&pool).await.expect("schema");

    store::create_user(
        &pool,
        "usr_owner",
        "owner@example.com",
        "hash",
        None,
        &OwnerIdentity::user("usr_owner"),
    )
    .await
    .expect("owner");
    store::create_user(
        &pool,
        "usr_grantee",
        "grantee@example.com",
        "hash",
        None,
        &OwnerIdentity::user("usr_grantee"),
    )
    .await
    .expect("grantee");
    store::create_device(
        &pool,
        &DeviceRow {
            id: "dev_shared".to_string(),
            user_id: "usr_owner".to_string(),
            owner_subject: "usr_owner".to_string(),
            owner_kind: "user".to_string(),
            name: "Shared".to_string(),
            platform: Some("test".to_string()),
            public_key: None,
            credential_hash: "hash".to_string(),
            credential_prefix: "prefix".to_string(),
            created_at: 1,
            last_seen_at: None,
            revoked_at: None,
        },
    )
    .await
    .expect("device");

    let grant = |id: &str, created_at: i64| airport_server::store::GrantRow {
        id: id.to_string(),
        device_id: "dev_shared".to_string(),
        owner_user_id: "usr_owner".to_string(),
        grantee_user_id: "usr_grantee".to_string(),
        owner_subject: "usr_owner".to_string(),
        label: None,
        allowed_events: r#"["*"]"#.to_string(),
        created_at,
        revoked_at: None,
        expires_at: None,
        workload: None,
        audience: None,
    };

    store::create_grant(&pool, &grant("grant_first", 1))
        .await
        .expect("first grant");

    let queue = |id: &'static str| {
        let pool = pool.clone();
        async move {
            store::insert_message(
                &pool,
                NewMessage {
                    id,
                    target_device_id: "dev_shared",
                    sender_key: "user:usr_grantee",
                    sender_user_id: "usr_grantee",
                    sender_device_id: None,
                    sender_connection_id: None,
                    sender_public_key: None,
                    msg_id: id,
                    event: "chat.send",
                    content_type: "text",
                    payload: "payload",
                    enc: None,
                    reply_to: None,
                    expires_at: None,
                    queue_limit: 100,
                },
            )
            .await
            .expect("insert message");
        }
    };

    let pending = || {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, i64>(
                "SELECT COUNT(*) FROM messages WHERE acked_at IS NULL AND target_device_id = 'dev_shared'",
            )
            .fetch_one(&pool)
            .await
            .expect("pending count")
        }
    };

    queue("msg-before-first-revoke").await;
    assert_eq!(pending().await, 1);

    assert!(
        store::revoke_grant(&pool, "grant_first")
            .await
            .expect("revoke"),
        "the first revoke flips the row"
    );
    assert_eq!(
        pending().await,
        0,
        "revoking the live grant drops that grantee's unacked mail"
    );

    // `grants_active` is a partial unique index, so re-granting the same pair is
    // legal and yields a new id.
    store::create_grant(&pool, &grant("grant_second", 2))
        .await
        .expect("second grant");
    queue("msg-after-second-grant").await;
    assert_eq!(pending().await, 1);

    assert!(
        !store::revoke_grant(&pool, "grant_first")
            .await
            .expect("repeat revoke"),
        "revoking an already-revoked grant reports no change"
    );
    assert_eq!(
        pending().await,
        1,
        "a no-op revoke must not delete mail queued under the newer grant"
    );

    pool.close().await;
}

/// Two rotations that both read the same key must not both win. The
/// compare-and-swap on `public_key` inside `BEGIN IMMEDIATE` lets exactly one
/// writer replace it; every other caller sees the winner's key and conflicts
/// instead of overwriting it. The device id is unchanged, so nothing keyed to it
/// is orphaned.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_key_rotations_replace_the_key_exactly_once() {
    use airport_server::crypto::public_key_fingerprint;

    let database = TempDatabase::new();
    let pool = db::connect(&database.url, 8).await.expect("database");
    db::migrate(&pool).await.expect("schema");

    store::create_user(
        &pool,
        "usr_rotate",
        "rotate@example.com",
        "hash",
        None,
        &OwnerIdentity::user("usr_rotate"),
    )
    .await
    .expect("user");
    let old_key = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let new_key = base64::engine::general_purpose::STANDARD.encode([9u8; 32]);
    store::create_device(
        &pool,
        &DeviceRow {
            id: "dev_rotate".to_string(),
            user_id: "usr_rotate".to_string(),
            owner_subject: "usr_rotate".to_string(),
            owner_kind: "user".to_string(),
            name: "Rotating device".to_string(),
            platform: Some("test".to_string()),
            public_key: Some(old_key.clone()),
            credential_hash: "hash".to_string(),
            credential_prefix: "prefix".to_string(),
            created_at: 1,
            last_seen_at: None,
            revoked_at: None,
        },
    )
    .await
    .expect("device");

    let expected = public_key_fingerprint(&old_key);
    let barrier = Arc::new(tokio::sync::Barrier::new(9));
    let mut tasks = Vec::new();
    for index in 0..8 {
        let pool = pool.clone();
        let barrier = Arc::clone(&barrier);
        let new_key = new_key.clone();
        let expected = expected.clone();
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            store::rotate_device_key(
                &pool,
                "usr_rotate",
                "dev_rotate",
                &new_key,
                Some(&expected),
                None,
                &format!("aud_race_{index}"),
            )
            .await
            .expect("rotation")
        }));
    }
    barrier.wait().await;

    let mut rotated = 0;
    let mut conflicts = 0;
    for task in tasks {
        match task.await.expect("rotation task") {
            RotateKeyOutcome::Rotated(_) => rotated += 1,
            RotateKeyOutcome::Conflict => conflicts += 1,
            RotateKeyOutcome::NotFound => panic!("the device must still exist"),
        }
    }
    assert_eq!(rotated, 1, "exactly one rotation may win");
    assert_eq!(conflicts, 7, "every stale caller must be told it lost");

    let stored: Option<String> =
        sqlx::query_scalar("SELECT public_key FROM devices WHERE id = 'dev_rotate'")
            .fetch_one(&pool)
            .await
            .expect("stored key");
    assert_eq!(stored.as_deref(), Some(new_key.as_str()));

    let events: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM audit_events WHERE device_id = 'dev_rotate'")
            .fetch_one(&pool)
            .await
            .expect("audit rows");
    assert_eq!(events, 1, "a losing rotation must not write an audit row");

    pool.close().await;
}
