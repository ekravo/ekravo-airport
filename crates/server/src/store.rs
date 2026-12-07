use std::sync::atomic::{AtomicU64, Ordering};

use axum::http::StatusCode;
use sqlx::SqlitePool;

use crate::error::{is_unique_violation, ApiError};
use crate::owner::{OwnerIdentity, OwnerKind};
use crate::util::now_secs;

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct UserRow {
    pub id: String,
    pub email: String,
    pub password_hash: String,
    pub display_name: Option<String>,
    pub created_at: i64,
    pub disabled: i64,
    /// Incremented by `logout`. Every access token carries the value it was
    /// issued with, so a bump invalidates all of them at once.
    pub token_epoch: i64,
    /// The Ekravo owner this account acts for. Opaque; see [`crate::owner`].
    pub owner_subject: String,
    /// `user`, `tenant`, or `service`.
    pub owner_kind: String,
}

impl UserRow {
    pub fn owner_identity(&self) -> OwnerIdentity {
        OwnerIdentity::new(
            self.owner_subject.clone(),
            OwnerKind::from_db(&self.owner_kind),
        )
    }
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct RefreshRow {
    pub id: String,
    pub user_id: String,
    pub token_hash: String,
    pub expires_at: i64,
    pub created_at: i64,
    pub revoked_at: Option<i64>,
    pub replaced_by: Option<String>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct DeviceRow {
    pub id: String,
    pub user_id: String,
    /// Inherited from the owning account at pairing time.
    pub owner_subject: String,
    /// Inherited from the owning account at pairing time.
    pub owner_kind: String,
    pub name: String,
    pub platform: Option<String>,
    pub public_key: Option<String>,
    pub credential_hash: String,
    pub credential_prefix: String,
    pub created_at: i64,
    pub last_seen_at: Option<i64>,
    pub revoked_at: Option<i64>,
}

impl DeviceRow {
    pub fn owner_identity(&self) -> OwnerIdentity {
        OwnerIdentity::new(
            self.owner_subject.clone(),
            OwnerKind::from_db(&self.owner_kind),
        )
    }
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct PairingRow {
    pub user_id: String,
    pub device_name: String,
    pub consumed_at: Option<i64>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct TicketRow {
    pub id: String,
    pub user_id: String,
    pub device_id: Option<String>,
    pub kind: String,
    pub expires_at: i64,
    /// Whether the admin capability was presented when the ticket was minted.
    /// Carries a service caller's cross-owner scope across the WebSocket
    /// upgrade, which cannot carry the capability header itself.
    pub admin: i64,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct GrantRow {
    pub id: String,
    pub device_id: String,
    pub owner_user_id: String,
    pub grantee_user_id: String,
    /// The owner subject of the device the grant is bound to. A grant never
    /// crosses owners: the grantee is in the same scope.
    pub owner_subject: String,
    pub label: Option<String>,
    pub allowed_events: String,
    pub created_at: i64,
    pub revoked_at: Option<i64>,
    /// Unix seconds. `None` means the grant never expires.
    pub expires_at: Option<i64>,
    /// Optional workload label the grant is bound to. `None` means no binding.
    pub workload: Option<String>,
    /// Optional audience identifier the requester must match. `None` means no
    /// binding.
    pub audience: Option<String>,
}

impl GrantRow {
    /// Whether the grant's deadline has passed at `now`.
    pub fn is_expired(&self, now: i64) -> bool {
        self.expires_at.is_some_and(|expires_at| expires_at <= now)
    }

    /// Whether a request from `workload` satisfies the grant's bindings.
    ///
    /// Every non-`NULL` binding must match, so a grant that names both a
    /// workload and an audience is only usable when they agree with the
    /// requester. `None` bindings never restrict.
    pub fn audience_matches(&self, workload: Option<&str>) -> bool {
        let matches = |expected: Option<&str>| match expected {
            None => true,
            Some(expected) => workload == Some(expected),
        };
        matches(self.workload.as_deref()) && matches(self.audience.as_deref())
    }
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct AuditEventRow {
    pub id: String,
    pub user_id: String,
    pub device_id: Option<String>,
    pub event: String,
    pub actor_device_id: Option<String>,
    pub old_fingerprint: Option<String>,
    pub new_fingerprint: Option<String>,
    pub created_at: i64,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct MessageRow {
    pub id: String,
    pub target_device_id: String,
    pub seq: i64,
    pub sender_key: String,
    pub sender_user_id: String,
    pub sender_device_id: Option<String>,
    pub sender_connection_id: Option<String>,
    pub sender_public_key: Option<String>,
    pub msg_id: String,
    pub event: String,
    pub content_type: String,
    pub payload: String,
    pub enc: Option<String>,
    pub reply_to: Option<String>,
    pub created_at: i64,
    pub expires_at: Option<i64>,
    pub delivered_at: Option<i64>,
    pub acked_at: Option<i64>,
}

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("mailbox full")]
    MailboxFull,
    #[error("device is not available for a grant")]
    DeviceUnavailable,
    #[error("the grant has expired")]
    GrantExpired,
    #[error("the grant is bound to a different workload")]
    GrantAudienceMismatch,
    #[error("the resource belongs to a different owner")]
    OwnerMismatch,
    #[error(transparent)]
    Sqlx(#[from] sqlx::Error),
}

impl From<StoreError> for ApiError {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::DeviceUnavailable => ApiError::not_found("device not found"),
            StoreError::MailboxFull => ApiError::internal("the request could not be completed"),
            StoreError::GrantExpired => {
                ApiError::new(StatusCode::GONE, "grant_expired", "the grant has expired")
            }
            StoreError::GrantAudienceMismatch => ApiError::new(
                StatusCode::FORBIDDEN,
                "grant_audience_mismatch",
                "the grant is bound to a different workload",
            ),
            StoreError::OwnerMismatch => {
                ApiError::owner_mismatch("the resource belongs to a different owner")
            }
            StoreError::Sqlx(error) => error.into(),
        }
    }
}

// --- Users ------------------------------------------------------------------

pub async fn create_user(
    pool: &SqlitePool,
    id: &str,
    email: &str,
    password_hash: &str,
    display_name: Option<&str>,
    owner: &OwnerIdentity,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO users
         (id, email, password_hash, display_name, created_at, owner_subject, owner_kind)
         VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(id)
    .bind(email)
    .bind(password_hash)
    .bind(display_name)
    .bind(now_secs())
    .bind(owner.as_str())
    .bind(owner.kind.as_str())
    .execute(pool)
    .await
    .map(|_| ())
}

pub enum CreateUserOutcome {
    Created,
    RegistrationClosed,
}

/// Create an account while enforcing the closed-registration rule and the
/// first-account exception atomically.
///
/// The route's early check makes the common case cheap, but checking the user
/// count and inserting in separate statements lets several simultaneous
/// requests all observe an empty users table and all create an account on a
/// closed instance. `BEGIN IMMEDIATE` serializes the check with the insert.
#[allow(clippy::too_many_arguments)]
pub async fn create_user_guarded(
    pool: &SqlitePool,
    id: &str,
    email: &str,
    password_hash: &str,
    display_name: Option<&str>,
    owner: &OwnerIdentity,
    allow_registration: bool,
) -> Result<CreateUserOutcome, sqlx::Error> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    if !allow_registration {
        let users: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
            .fetch_one(&mut *tx)
            .await?;
        if users > 0 {
            tx.rollback().await?;
            return Ok(CreateUserOutcome::RegistrationClosed);
        }
    }

    if let Err(error) = sqlx::query(
        "INSERT INTO users
         (id, email, password_hash, display_name, created_at, owner_subject, owner_kind)
         VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(id)
    .bind(email)
    .bind(password_hash)
    .bind(display_name)
    .bind(now_secs())
    .bind(owner.as_str())
    .bind(owner.kind.as_str())
    .execute(&mut *tx)
    .await
    {
        tx.rollback().await?;
        return Err(error);
    }
    tx.commit().await?;
    Ok(CreateUserOutcome::Created)
}

pub async fn user_by_email(pool: &SqlitePool, email: &str) -> Result<Option<UserRow>, sqlx::Error> {
    sqlx::query_as::<_, UserRow>("SELECT * FROM users WHERE email = ?")
        .bind(email)
        .fetch_optional(pool)
        .await
}

pub async fn user_by_id(pool: &SqlitePool, id: &str) -> Result<Option<UserRow>, sqlx::Error> {
    sqlx::query_as::<_, UserRow>("SELECT * FROM users WHERE id = ?")
        .bind(id)
        .fetch_optional(pool)
        .await
}

pub async fn user_count(pool: &SqlitePool) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM users")
        .fetch_one(pool)
        .await
}

// --- Refresh tokens ---------------------------------------------------------

/// Live refresh sessions kept per account. Every login inserts a row with a
/// 30-day lifetime; without a cap a long-lived account grows them without bound
/// and no client can ever prune another device's session.
pub const MAX_LIVE_REFRESH_TOKENS: i64 = 20;

/// Evict the oldest live refresh rows beyond `keep` for one account. Ordering
/// uses `rowid` as the tiebreaker because several logins can share a
/// second-precision `created_at`.
async fn prune_live_refresh_tokens(
    connection: &mut sqlx::SqliteConnection,
    user_id: &str,
    keep: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "DELETE FROM refresh_tokens
         WHERE id IN (
             SELECT id FROM refresh_tokens
             WHERE user_id = ? AND revoked_at IS NULL AND expires_at > ?
             ORDER BY created_at DESC, rowid DESC
             LIMIT -1 OFFSET ?
         )",
    )
    .bind(user_id)
    .bind(now_secs())
    .bind(keep)
    .execute(connection)
    .await
    .map(|_| ())
}

pub async fn insert_refresh_token(
    pool: &SqlitePool,
    id: &str,
    user_id: &str,
    token_hash: &str,
    expires_at: i64,
) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query(
        "INSERT INTO refresh_tokens (id, user_id, token_hash, expires_at, created_at) VALUES (?, ?, ?, ?, ?)",
    )
    .bind(id)
    .bind(user_id)
    .bind(token_hash)
    .bind(expires_at)
    .bind(now_secs())
    .execute(&mut *tx)
    .await?;
    prune_live_refresh_tokens(&mut tx, user_id, MAX_LIVE_REFRESH_TOKENS).await?;
    tx.commit().await?;
    Ok(())
}

pub async fn refresh_by_hash(
    pool: &SqlitePool,
    token_hash: &str,
) -> Result<Option<RefreshRow>, sqlx::Error> {
    sqlx::query_as::<_, RefreshRow>("SELECT * FROM refresh_tokens WHERE token_hash = ?")
        .bind(token_hash)
        .fetch_optional(pool)
        .await
}

/// End a session: revoke the refresh row and bump the account's token epoch.
///
/// Revoking the refresh token alone leaves the short-lived access token usable
/// until it expires, which is exactly the window a shared machine needs closed.
/// The epoch bump invalidates every access token outstanding for the account;
/// a later login reads the new epoch and works normally. Both statements run in
/// one transaction so a crash cannot leave the refresh row live with the epoch
/// bumped. An unknown or already-revoked token is a no-op: logout stays
/// idempotent and does not reveal whether the token existed.
pub async fn revoke_session(pool: &SqlitePool, token_hash: &str) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    let user_id: Option<String> =
        sqlx::query_scalar("SELECT user_id FROM refresh_tokens WHERE token_hash = ?")
            .bind(token_hash)
            .fetch_optional(&mut *tx)
            .await?;
    let Some(user_id) = user_id else {
        tx.rollback().await?;
        return Ok(());
    };
    sqlx::query(
        "UPDATE refresh_tokens SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL",
    )
    .bind(now_secs())
    .bind(token_hash)
    .execute(&mut *tx)
    .await?;
    sqlx::query("UPDATE users SET token_epoch = token_epoch + 1 WHERE id = ?")
        .bind(&user_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

/// Atomically revoke the old refresh token and insert its replacement.
///
/// `None` means another request already consumed the old row, which is treated
/// as token theft by the caller. Doing both statements in one transaction rules
/// out the window where two refreshes could both succeed.
pub async fn rotate_refresh_token(
    pool: &SqlitePool,
    old_id: &str,
    new_id: &str,
    user_id: &str,
    token_hash: &str,
    expires_at: i64,
) -> Result<Option<()>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let now = now_secs();
    let updated = sqlx::query(
        "UPDATE refresh_tokens SET revoked_at = ?, replaced_by = ?
         WHERE id = ? AND revoked_at IS NULL",
    )
    .bind(now)
    .bind(new_id)
    .bind(old_id)
    .execute(&mut *tx)
    .await?;
    if updated.rows_affected() == 0 {
        tx.rollback().await?;
        return Ok(None);
    }
    sqlx::query(
        "INSERT INTO refresh_tokens (id, user_id, token_hash, expires_at, created_at)
         VALUES (?, ?, ?, ?, ?)",
    )
    .bind(new_id)
    .bind(user_id)
    .bind(token_hash)
    .bind(expires_at)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    prune_live_refresh_tokens(&mut tx, user_id, MAX_LIVE_REFRESH_TOKENS).await?;
    tx.commit().await?;
    Ok(Some(()))
}

pub async fn revoke_all_refresh_tokens(
    pool: &SqlitePool,
    user_id: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE refresh_tokens SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL")
        .bind(now_secs())
        .bind(user_id)
        .execute(pool)
        .await
        .map(|_| ())
}

// --- Pairing ----------------------------------------------------------------

pub async fn create_pairing_code(
    pool: &SqlitePool,
    code_hash: &str,
    user_id: &str,
    device_name: &str,
    expires_at: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO pairing_codes (code_hash, user_id, device_name, expires_at, created_at) VALUES (?, ?, ?, ?, ?)",
    )
    .bind(code_hash)
    .bind(user_id)
    .bind(device_name)
    .bind(expires_at)
    .bind(now_secs())
    .execute(pool)
    .await
    .map(|_| ())
}

/// Look up a pairing code without spending it, so callers can reject a
/// request (disabled account, device cap) before the single-use credential is
/// consumed.
pub async fn pairing_code_by_hash(
    pool: &SqlitePool,
    code_hash: &str,
) -> Result<Option<PairingRow>, sqlx::Error> {
    sqlx::query_as::<_, PairingRow>(
        "SELECT user_id, device_name, consumed_at FROM pairing_codes
         WHERE code_hash = ? AND consumed_at IS NULL AND expires_at > ?",
    )
    .bind(code_hash)
    .bind(now_secs())
    .fetch_optional(pool)
    .await
}

/// Single-use consumption. The `consumed_at IS NULL` predicate makes two
/// simultaneous exchanges race safely: exactly one updates a row.
pub async fn consume_pairing_code(
    pool: &SqlitePool,
    code_hash: &str,
) -> Result<Option<PairingRow>, sqlx::Error> {
    sqlx::query_as::<_, PairingRow>(
        "UPDATE pairing_codes SET consumed_at = ?
         WHERE code_hash = ? AND consumed_at IS NULL AND expires_at > ?
         RETURNING user_id, device_name, consumed_at",
    )
    .bind(now_secs())
    .bind(code_hash)
    .bind(now_secs())
    .fetch_optional(pool)
    .await
}

/// Return a consumed code to the unused pool. Used only when a request that
/// already spent the code is rejected afterwards (a concurrent device created
/// between the cap check and the guarded insert). The `consumed_at` predicate
/// keeps this from releasing a code another request has since consumed.
pub async fn release_pairing_code(
    pool: &SqlitePool,
    code_hash: &str,
    consumed_at: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE pairing_codes SET consumed_at = NULL WHERE code_hash = ? AND consumed_at = ?",
    )
    .bind(code_hash)
    .bind(consumed_at)
    .execute(pool)
    .await
    .map(|_| ())
}

// --- Devices ----------------------------------------------------------------

pub async fn create_device(pool: &SqlitePool, device: &DeviceRow) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO devices
         (id, user_id, owner_subject, owner_kind, name, platform, public_key,
          credential_hash, credential_prefix, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&device.id)
    .bind(&device.user_id)
    .bind(&device.owner_subject)
    .bind(&device.owner_kind)
    .bind(&device.name)
    .bind(&device.platform)
    .bind(&device.public_key)
    .bind(&device.credential_hash)
    .bind(&device.credential_prefix)
    .bind(device.created_at)
    .execute(pool)
    .await
    .map(|_| ())
}

pub enum CreateDeviceOutcome {
    Created,
    LimitReached,
}

/// Create a device while enforcing the active-device cap in the same write
/// transaction. Concurrent pairing-code exchanges must not each observe room
/// and then exceed the cap.
pub async fn create_device_guarded(
    pool: &SqlitePool,
    device: &DeviceRow,
    max_active: i64,
) -> Result<CreateDeviceOutcome, sqlx::Error> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let active: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM devices WHERE user_id = ? AND revoked_at IS NULL")
            .bind(&device.user_id)
            .fetch_one(&mut *tx)
            .await?;
    if active >= max_active {
        tx.rollback().await?;
        return Ok(CreateDeviceOutcome::LimitReached);
    }

    if let Err(error) = sqlx::query(
        "INSERT INTO devices
         (id, user_id, owner_subject, owner_kind, name, platform, public_key,
          credential_hash, credential_prefix, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&device.id)
    .bind(&device.user_id)
    .bind(&device.owner_subject)
    .bind(&device.owner_kind)
    .bind(&device.name)
    .bind(&device.platform)
    .bind(&device.public_key)
    .bind(&device.credential_hash)
    .bind(&device.credential_prefix)
    .bind(device.created_at)
    .execute(&mut *tx)
    .await
    {
        tx.rollback().await?;
        return Err(error);
    }
    tx.commit().await?;
    Ok(CreateDeviceOutcome::Created)
}

pub async fn device_by_id(pool: &SqlitePool, id: &str) -> Result<Option<DeviceRow>, sqlx::Error> {
    sqlx::query_as::<_, DeviceRow>("SELECT * FROM devices WHERE id = ?")
        .bind(id)
        .fetch_optional(pool)
        .await
}

pub async fn devices_for_user(
    pool: &SqlitePool,
    user_id: &str,
) -> Result<Vec<DeviceRow>, sqlx::Error> {
    sqlx::query_as::<_, DeviceRow>(
        "SELECT * FROM devices WHERE user_id = ? AND revoked_at IS NULL ORDER BY created_at",
    )
    .bind(user_id)
    .fetch_all(pool)
    .await
}

/// Every active device on the instance, for an admin listing. Only a caller
/// that presented the admin capability may reach this; the owner is included in
/// the response so the operator can tell whose device is whose.
pub async fn devices_all(pool: &SqlitePool) -> Result<Vec<DeviceRow>, sqlx::Error> {
    sqlx::query_as::<_, DeviceRow>(
        "SELECT * FROM devices WHERE revoked_at IS NULL ORDER BY owner_subject, created_at",
    )
    .fetch_all(pool)
    .await
}

pub async fn active_device_count(pool: &SqlitePool, user_id: &str) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM devices WHERE user_id = ? AND revoked_at IS NULL",
    )
    .bind(user_id)
    .fetch_one(pool)
    .await
}

/// Resolve a device credential by its full hash. The 64-bit prefix index is not
/// unique, so the predicate also matches the full hash; the constant-time
/// compare in `extract` remains as belt-and-braces.
pub async fn device_by_credential(
    pool: &SqlitePool,
    prefix: &str,
    hash: &str,
) -> Result<Option<DeviceRow>, sqlx::Error> {
    sqlx::query_as::<_, DeviceRow>(
        "SELECT * FROM devices
         WHERE credential_prefix = ? AND credential_hash = ? AND revoked_at IS NULL",
    )
    .bind(prefix)
    .bind(hash)
    .fetch_optional(pool)
    .await
}

pub async fn revoke_device(
    pool: &SqlitePool,
    user_id: &str,
    device_id: &str,
) -> Result<bool, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let now = now_secs();
    let result = sqlx::query(
        "UPDATE devices SET revoked_at = ? WHERE id = ? AND user_id = ? AND revoked_at IS NULL",
    )
    .bind(now)
    .bind(device_id)
    .bind(user_id)
    .execute(&mut *tx)
    .await?;
    if result.rows_affected() == 0 {
        tx.rollback().await?;
        return Ok(false);
    }
    // A share of a revoked device must not survive in the grantee's list or
    // keep authorizing replies.
    sqlx::query("UPDATE grants SET revoked_at = ? WHERE device_id = ? AND revoked_at IS NULL")
        .bind(now)
        .bind(device_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(true)
}

pub async fn rotate_device_credential(
    pool: &SqlitePool,
    user_id: &str,
    device_id: &str,
    credential_hash: &str,
    credential_prefix: &str,
) -> Result<bool, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let now = now_secs();
    let result = sqlx::query(
        "UPDATE devices SET credential_hash = ?, credential_prefix = ?
         WHERE id = ? AND user_id = ? AND revoked_at IS NULL",
    )
    .bind(credential_hash)
    .bind(credential_prefix)
    .bind(device_id)
    .bind(user_id)
    .execute(&mut *tx)
    .await?;
    if result.rows_affected() == 0 {
        tx.rollback().await?;
        return Ok(false);
    }
    // Rotation is the incident-response action for a leaked credential, but a
    // ticket is authorized from its own row and outlives the credential that
    // minted it. Retire every outstanding ticket for the device in the same
    // transaction, so a pre-minted ticket cannot hand the identity to whoever
    // already holds it.
    sqlx::query("UPDATE tickets SET consumed_at = ? WHERE device_id = ? AND consumed_at IS NULL")
        .bind(now)
        .bind(device_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(true)
}

/// Result of a conditional device-key update.
pub enum RotateKeyOutcome {
    /// The key and its audit row were written in one transaction.
    Rotated(AuditEventRow),
    /// The device does not exist, is revoked, or belongs to another account.
    NotFound,
    /// The caller's `expected_fingerprint` no longer describes the stored key.
    Conflict,
}

/// Replace a device's long-term public key without changing its `deviceId`.
///
/// Grants and queued mailbox rows reference `devices.id`, so leaving the id
/// alone is what keeps them attached; there is nothing to migrate. The write is
/// a compare-and-swap on `public_key`: the caller names the key it is replacing
/// (by fingerprint) and the `UPDATE` only matches while that key is still the
/// stored one. `BEGIN IMMEDIATE` serializes writers, so two rotations cannot
/// both observe the old key and then overwrite each other; the loser sees the
/// winner's key and returns [`RotateKeyOutcome::Conflict`].
///
/// The audit row is inserted in the same transaction, so a rotation can never be
/// committed without its record. `user_id` is the account that owns the device;
/// `actor_device_id` is set when the request was authenticated with the device's
/// own credential rather than the owner's access token.
#[allow(clippy::too_many_arguments)]
pub async fn rotate_device_key(
    pool: &SqlitePool,
    owner_user_id: &str,
    device_id: &str,
    new_public_key: &str,
    expected_fingerprint: Option<&str>,
    actor_device_id: Option<&str>,
    audit_id: &str,
) -> Result<RotateKeyOutcome, sqlx::Error> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let current_key: Option<Option<String>> = sqlx::query_scalar(
        "SELECT public_key FROM devices
         WHERE id = ? AND user_id = ? AND revoked_at IS NULL",
    )
    .bind(device_id)
    .bind(owner_user_id)
    .fetch_optional(&mut *tx)
    .await?;

    let Some(current_key) = current_key else {
        tx.rollback().await?;
        return Ok(RotateKeyOutcome::NotFound);
    };

    // A device that was paired without a key has no fingerprint to name, so the
    // only accepted precondition is the absence of one. Every other case must
    // name the fingerprint the caller last saw.
    let expected_matches = match (current_key.as_deref(), expected_fingerprint) {
        (None, None) => true,
        (Some(current), Some(expected)) => crate::crypto::fingerprints_match(
            &crate::crypto::public_key_fingerprint(current),
            expected,
        ),
        _ => false,
    };
    if !expected_matches {
        tx.rollback().await?;
        return Ok(RotateKeyOutcome::Conflict);
    }

    let old_fingerprint = current_key
        .as_deref()
        .map(crate::crypto::public_key_fingerprint);
    let new_fingerprint = crate::crypto::public_key_fingerprint(new_public_key);

    // `IS ?` rather than `= ?` so the same statement handles a device whose
    // previous key was NULL. This is the compare-and-swap: only the writer that
    // still sees the key it read may update the row.
    let result = sqlx::query(
        "UPDATE devices SET public_key = ?
         WHERE id = ? AND user_id = ? AND revoked_at IS NULL AND public_key IS ?",
    )
    .bind(new_public_key)
    .bind(device_id)
    .bind(owner_user_id)
    .bind(current_key.as_deref())
    .execute(&mut *tx)
    .await?;
    if result.rows_affected() == 0 {
        tx.rollback().await?;
        return Ok(RotateKeyOutcome::Conflict);
    }

    let event = AuditEventRow {
        id: audit_id.to_string(),
        user_id: owner_user_id.to_string(),
        device_id: Some(device_id.to_string()),
        event: "device.key_rotated".to_string(),
        actor_device_id: actor_device_id.map(str::to_string),
        old_fingerprint,
        new_fingerprint: Some(new_fingerprint),
        created_at: now_secs(),
    };
    sqlx::query(
        "INSERT INTO audit_events
         (id, user_id, device_id, event, actor_device_id, old_fingerprint,
          new_fingerprint, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&event.id)
    .bind(&event.user_id)
    .bind(&event.device_id)
    .bind(&event.event)
    .bind(&event.actor_device_id)
    .bind(&event.old_fingerprint)
    .bind(&event.new_fingerprint)
    .bind(event.created_at)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(RotateKeyOutcome::Rotated(event))
}

/// Audit trail for one device, oldest first. Used by tests and operators; the
/// HTTP API does not expose it yet.
pub async fn audit_events_for_device(
    pool: &SqlitePool,
    device_id: &str,
) -> Result<Vec<AuditEventRow>, sqlx::Error> {
    sqlx::query_as::<_, AuditEventRow>(
        "SELECT * FROM audit_events WHERE device_id = ? ORDER BY created_at, id",
    )
    .bind(device_id)
    .fetch_all(pool)
    .await
}

pub async fn touch_device(pool: &SqlitePool, device_id: &str) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE devices SET last_seen_at = ? WHERE id = ?")
        .bind(now_secs())
        .bind(device_id)
        .execute(pool)
        .await
        .map(|_| ())
}

// --- Tickets ----------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
pub async fn create_ticket(
    pool: &SqlitePool,
    id: &str,
    ticket_hash: &str,
    user_id: &str,
    device_id: Option<&str>,
    kind: &str,
    expires_at: i64,
    admin: bool,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO tickets
         (id, ticket_hash, user_id, device_id, kind, expires_at, created_at, admin)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(id)
    .bind(ticket_hash)
    .bind(user_id)
    .bind(device_id)
    .bind(kind)
    .bind(expires_at)
    .bind(now_secs())
    .bind(i64::from(admin))
    .execute(pool)
    .await
    .map(|_| ())
}

pub async fn consume_ticket(
    pool: &SqlitePool,
    ticket_hash: &str,
) -> Result<Option<TicketRow>, sqlx::Error> {
    sqlx::query_as::<_, TicketRow>(
        "UPDATE tickets SET consumed_at = ?
         WHERE ticket_hash = ? AND consumed_at IS NULL AND expires_at > ?
         RETURNING id, user_id, device_id, kind, expires_at, admin",
    )
    .bind(now_secs())
    .bind(ticket_hash)
    .bind(now_secs())
    .fetch_optional(pool)
    .await
}

// --- Grants -----------------------------------------------------------------

pub async fn create_grant(pool: &SqlitePool, grant: &GrantRow) -> Result<(), StoreError> {
    // Ownership and revocation are read on the route, but the insert must
    // re-check inside the same write transaction: a concurrent `revoke_device`
    // can commit between that read and this INSERT and leave an active grant on
    // a revoked device.
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    // The route authorized the caller against the device's owner scope. The
    // write re-reads the device so a concurrent `revoke_device` cannot commit
    // between that check and this INSERT, and binds the grant to the owner the
    // device actually has rather than to whatever the caller claimed.
    let device_owner: Option<(Option<i64>, String)> =
        sqlx::query_as("SELECT revoked_at, owner_subject FROM devices WHERE id = ?")
            .bind(&grant.device_id)
            .fetch_optional(&mut *tx)
            .await?;
    let Some((revoked_at, owner_subject)) = device_owner else {
        tx.rollback().await?;
        return Err(StoreError::DeviceUnavailable);
    };
    if revoked_at.is_some() {
        tx.rollback().await?;
        return Err(StoreError::DeviceUnavailable);
    }
    sqlx::query(
        "INSERT INTO grants
         (id, device_id, owner_user_id, grantee_user_id, owner_subject, label,
          allowed_events, created_at, expires_at, workload, audience)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&grant.id)
    .bind(&grant.device_id)
    .bind(&grant.owner_user_id)
    .bind(&grant.grantee_user_id)
    .bind(&owner_subject)
    .bind(&grant.label)
    .bind(&grant.allowed_events)
    .bind(grant.created_at)
    .bind(grant.expires_at)
    .bind(&grant.workload)
    .bind(&grant.audience)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

pub async fn grants_owned_by(
    pool: &SqlitePool,
    owner_user_id: &str,
) -> Result<Vec<GrantRow>, sqlx::Error> {
    sqlx::query_as::<_, GrantRow>(
        "SELECT * FROM grants WHERE owner_user_id = ? AND revoked_at IS NULL ORDER BY created_at",
    )
    .bind(owner_user_id)
    .fetch_all(pool)
    .await
}

pub async fn grants_for_grantee(
    pool: &SqlitePool,
    grantee_user_id: &str,
) -> Result<Vec<GrantRow>, sqlx::Error> {
    sqlx::query_as::<_, GrantRow>(
        "SELECT * FROM grants WHERE grantee_user_id = ? AND revoked_at IS NULL ORDER BY created_at",
    )
    .bind(grantee_user_id)
    .fetch_all(pool)
    .await
}

pub async fn grant_by_id(pool: &SqlitePool, id: &str) -> Result<Option<GrantRow>, sqlx::Error> {
    sqlx::query_as::<_, GrantRow>("SELECT * FROM grants WHERE id = ?")
        .bind(id)
        .fetch_optional(pool)
        .await
}

/// Resolve the active grant for `(device, grantee)` and authorize the
/// requesting workload.
///
/// A revoked grant is absent (`Ok(None)`), exactly as before. An expired or
/// audience-bound grant is a distinct error instead of being folded into
/// `None`: a caller must be able to tell "you never had access" from "your
/// access ran out" or "this grant belongs to another workload", both for the
/// client and for the operator log.
///
/// Expiry is checked first so an expired grant always reports `grant_expired`
/// even when its audience also fails to match.
pub async fn active_grant(
    pool: &SqlitePool,
    device_id: &str,
    grantee_user_id: &str,
    requester_workload: Option<&str>,
) -> Result<Option<GrantRow>, StoreError> {
    let grant = sqlx::query_as::<_, GrantRow>(
        "SELECT * FROM grants
         WHERE device_id = ? AND grantee_user_id = ? AND revoked_at IS NULL",
    )
    .bind(device_id)
    .bind(grantee_user_id)
    .fetch_optional(pool)
    .await?;
    let Some(grant) = grant else {
        return Ok(None);
    };
    if grant.is_expired(now_secs()) {
        return Err(StoreError::GrantExpired);
    }
    if !grant.audience_matches(requester_workload) {
        return Err(StoreError::GrantAudienceMismatch);
    }
    Ok(Some(grant))
}

pub async fn revoke_grant(pool: &SqlitePool, id: &str) -> Result<bool, sqlx::Error> {
    // Revoking a share also drops the grantee's still-queued messages for that
    // device. Policy: a grant authorizes future delivery, so mail accepted under
    // it must not reach the device after the share is gone. Already-delivered
    // messages are left alone; only unacknowledged rows are removed.
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let result =
        sqlx::query("UPDATE grants SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL")
            .bind(now_secs())
            .bind(id)
            .execute(&mut *tx)
            .await?;
    // Only a revoke that actually flipped the row may drop mail. The delete is
    // scoped by `(device_id, grantee_user_id)`, not by grant id, so running it
    // on an already-revoked grant would also wipe mail queued under a *newer*
    // grant for the same pair.
    if result.rows_affected() > 0 {
        sqlx::query(
            "DELETE FROM messages
             WHERE acked_at IS NULL
               AND target_device_id = (SELECT device_id FROM grants WHERE id = ?)
               AND sender_user_id = (SELECT grantee_user_id FROM grants WHERE id = ?)",
        )
        .bind(id)
        .bind(id)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(result.rows_affected() > 0)
}

// --- Messages ---------------------------------------------------------------

pub struct NewMessage<'a> {
    pub id: &'a str,
    pub target_device_id: &'a str,
    pub sender_key: &'a str,
    pub sender_user_id: &'a str,
    pub sender_device_id: Option<&'a str>,
    pub sender_connection_id: Option<&'a str>,
    pub sender_public_key: Option<&'a str>,
    pub msg_id: &'a str,
    pub event: &'a str,
    pub content_type: &'a str,
    pub payload: &'a str,
    pub enc: Option<&'a str>,
    pub reply_to: Option<&'a str>,
    pub expires_at: Option<i64>,
    pub queue_limit: i64,
}

pub enum InsertOutcome {
    Inserted(MessageRow),
    Duplicate(MessageRow),
}

/// Store a message exactly once per `(target device, sender, msgId)`.
///
/// The transaction both reserves a per-device sequence number and enforces the
/// mailbox cap. SQLite serializes writers, so `device_counters` cannot hand the
/// same sequence to two messages.
///
/// The recipient is part of the idempotency key on purpose. Keyed on the sender
/// alone, reusing one `msgId` for a second device answered `duplicate` for a
/// message that was never queued there, carrying the first device's `seq` and
/// `deliveryId`.
///
/// `BEGIN IMMEDIATE` is deliberate. A deferred transaction reads the duplicate
/// and mailbox-depth checks before writing; in WAL mode, if another connection
/// commits in that window, the later write fails with `SQLITE_BUSY_SNAPSHOT`
/// and the message is lost. Taking the write lock first makes the read part of
/// the same serialized write operation, so concurrent inserts and acks wait
/// instead of failing.
pub async fn insert_message(
    pool: &SqlitePool,
    new: NewMessage<'_>,
) -> Result<InsertOutcome, StoreError> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;

    // The mailbox entry is bound to the target device's owner, read from the
    // device row rather than from the sender's request. The route has already
    // authorized the send against this same scope; doing it here as well means
    // a row can never be stored under an owner the device does not have.
    let owner_subject: Option<String> =
        sqlx::query_scalar("SELECT owner_subject FROM devices WHERE id = ?")
            .bind(new.target_device_id)
            .fetch_optional(&mut *tx)
            .await?;
    let Some(owner_subject) = owner_subject else {
        tx.rollback().await?;
        return Err(StoreError::DeviceUnavailable);
    };

    if let Some(existing) = sqlx::query_as::<_, MessageRow>(
        "SELECT * FROM messages
         WHERE target_device_id = ? AND sender_key = ? AND msg_id = ?",
    )
    .bind(new.target_device_id)
    .bind(new.sender_key)
    .bind(new.msg_id)
    .fetch_optional(&mut *tx)
    .await?
    {
        tx.rollback().await?;
        return Ok(InsertOutcome::Duplicate(existing));
    }

    let now = now_secs();
    // Count every unacknowledged row, expired or not. The sender chooses
    // `ttlMs`, so an expiry-aware depth would let `ttlMs: 0` grow the mailbox
    // without bound: each message would expire immediately and never be
    // counted. Expired rows are removed by the retention sweep, not here.
    let depth: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM messages
         WHERE target_device_id = ? AND acked_at IS NULL",
    )
    .bind(new.target_device_id)
    .fetch_one(&mut *tx)
    .await?;
    if depth >= new.queue_limit {
        tx.rollback().await?;
        return Err(StoreError::MailboxFull);
    }

    let seq: i64 = sqlx::query_scalar(
        "INSERT INTO device_counters (device_id, last_seq) VALUES (?, 1)
         ON CONFLICT(device_id) DO UPDATE SET last_seq = device_counters.last_seq + 1
         RETURNING last_seq",
    )
    .bind(new.target_device_id)
    .fetch_one(&mut *tx)
    .await?;

    if let Err(error) = sqlx::query(
        "INSERT INTO messages
         (id, target_device_id, owner_subject, seq, sender_key, sender_user_id,
          sender_device_id, sender_connection_id, sender_public_key, msg_id, event,
          content_type, payload, enc, reply_to, created_at, expires_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(new.id)
    .bind(new.target_device_id)
    .bind(&owner_subject)
    .bind(seq)
    .bind(new.sender_key)
    .bind(new.sender_user_id)
    .bind(new.sender_device_id)
    .bind(new.sender_connection_id)
    .bind(new.sender_public_key)
    .bind(new.msg_id)
    .bind(new.event)
    .bind(new.content_type)
    .bind(new.payload)
    .bind(new.enc)
    .bind(new.reply_to)
    .bind(now)
    .bind(new.expires_at)
    .execute(&mut *tx)
    .await
    {
        // Two concurrent submissions from the same sender to the same device
        // can both pass the SELECT above. The unique index decides which one
        // wins; the loser returns the winner's row instead of a 500.
        let duplicate = is_unique_violation(&error);
        tx.rollback().await?;
        if duplicate {
            if let Some(existing) = sqlx::query_as::<_, MessageRow>(
                "SELECT * FROM messages
                 WHERE target_device_id = ? AND sender_key = ? AND msg_id = ?",
            )
            .bind(new.target_device_id)
            .bind(new.sender_key)
            .bind(new.msg_id)
            .fetch_optional(pool)
            .await?
            {
                return Ok(InsertOutcome::Duplicate(existing));
            }
        }
        return Err(error.into());
    }

    tx.commit().await?;

    Ok(InsertOutcome::Inserted(MessageRow {
        id: new.id.to_string(),
        target_device_id: new.target_device_id.to_string(),
        seq,
        sender_key: new.sender_key.to_string(),
        sender_user_id: new.sender_user_id.to_string(),
        sender_device_id: new.sender_device_id.map(str::to_string),
        sender_connection_id: new.sender_connection_id.map(str::to_string),
        sender_public_key: new.sender_public_key.map(str::to_string),
        msg_id: new.msg_id.to_string(),
        event: new.event.to_string(),
        content_type: new.content_type.to_string(),
        payload: new.payload.to_string(),
        enc: new.enc.map(str::to_string),
        reply_to: new.reply_to.map(str::to_string),
        created_at: now,
        expires_at: new.expires_at,
        delivered_at: None,
        acked_at: None,
    }))
}

pub async fn mark_delivered(pool: &SqlitePool, message_id: &str) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE messages SET delivered_at = ? WHERE id = ? AND delivered_at IS NULL")
        .bind(now_secs())
        .bind(message_id)
        .execute(pool)
        .await
        .map(|_| ())
}

pub async fn pending_messages(
    pool: &SqlitePool,
    device_id: &str,
    limit: i64,
) -> Result<Vec<MessageRow>, sqlx::Error> {
    sqlx::query_as::<_, MessageRow>(
        "SELECT * FROM messages
         WHERE target_device_id = ? AND acked_at IS NULL
           AND (expires_at IS NULL OR expires_at > ?)
         ORDER BY seq LIMIT ?",
    )
    .bind(device_id)
    .bind(now_secs())
    .bind(limit)
    .fetch_all(pool)
    .await
}

/// How many mailbox rows are still unacknowledged, across every device.
///
/// This is the `/metrics` queue depth. It is a table read rather than a
/// maintained counter because the sweep, grant revocation, and message TTL all
/// delete rows without going through the delivery path; a counter would drift.
/// The partial index `messages_pending` covers exactly this predicate.
pub async fn pending_message_count(pool: &SqlitePool) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT COUNT(*) FROM messages WHERE acked_at IS NULL")
        .fetch_one(pool)
        .await
}

/// Like [`pending_messages`], but only rows newer than the caller's high-water
/// mark. The acknowledgement path uses this so it never re-sends a row that is
/// already in flight on the same socket.
pub async fn pending_messages_after(
    pool: &SqlitePool,
    device_id: &str,
    after_seq: i64,
    limit: i64,
) -> Result<Vec<MessageRow>, sqlx::Error> {
    sqlx::query_as::<_, MessageRow>(
        "SELECT * FROM messages
         WHERE target_device_id = ? AND acked_at IS NULL AND seq > ?
           AND (expires_at IS NULL OR expires_at > ?)
         ORDER BY seq LIMIT ?",
    )
    .bind(device_id)
    .bind(after_seq)
    .bind(now_secs())
    .bind(limit)
    .fetch_all(pool)
    .await
}

/// Acknowledge the exact mailbox entry the device was given. `seq` is unique
/// per target device, so two senders may reuse the same `msgId` without one
/// acknowledgement clearing the other's message.
pub async fn ack_message_by_seq(
    pool: &SqlitePool,
    device_id: &str,
    seq: i64,
) -> Result<Option<MessageRow>, sqlx::Error> {
    sqlx::query_as::<_, MessageRow>(
        "UPDATE messages SET acked_at = ?
         WHERE target_device_id = ? AND seq = ? AND acked_at IS NULL
         RETURNING *",
    )
    .bind(now_secs())
    .bind(device_id)
    .bind(seq)
    .fetch_optional(pool)
    .await
}

/// Fallback for peers that do not send `seq`: acknowledge only the oldest
/// unacknowledged row with this id, never every row that happens to share it.
/// `seq` ascending matches replay order, so the row that was delivered first is
/// the row that gets acknowledged.
pub async fn ack_message_by_msg_id(
    pool: &SqlitePool,
    device_id: &str,
    msg_id: &str,
) -> Result<Option<MessageRow>, sqlx::Error> {
    sqlx::query_as::<_, MessageRow>(
        "UPDATE messages SET acked_at = ?
         WHERE id = (
             SELECT id FROM messages
             WHERE target_device_id = ? AND msg_id = ? AND acked_at IS NULL
             ORDER BY seq ASC LIMIT 1
         )
         RETURNING *",
    )
    .bind(now_secs())
    .bind(device_id)
    .bind(msg_id)
    .fetch_optional(pool)
    .await
}

/// Rows deleted per statement by [`cleanup`]. A single unbounded `DELETE` over
/// a large backlog holds the SQLite write lock for its whole duration, which
/// stalls every `BEGIN IMMEDIATE` mailbox insert behind it.
const CLEANUP_BATCH: i64 = 500;

/// `dead_letter.reason` for a message that fell out of retention while still
/// unacknowledged. Stored verbatim so a later eviction policy can be told apart
/// from this one.
pub const DEAD_LETTER_RETENTION_UNACKED: &str = "retention_unacked";

/// Copy the unacked rows a retention batch is about to drop.
///
/// The `id IN (SELECT ... ORDER BY id LIMIT ?)` window is exactly the one the
/// `DELETE` below uses, and both run inside one transaction, so the copy and
/// the delete always cover the same set: no row is copied twice and no row is
/// deleted before it is preserved. `INSERT OR REPLACE` keeps a retried batch
/// idempotent instead of aborting on the primary key.
const DEAD_LETTER_BATCH: &str = r#"
INSERT OR REPLACE INTO dead_letter (
    id, target_device_id, seq, sender_key, sender_user_id, sender_device_id,
    sender_connection_id, sender_public_key, msg_id, event, content_type, payload,
    enc, reply_to, created_at, expires_at, delivered_at, acked_at, dropped_at, reason
)
SELECT
    id, target_device_id, seq, sender_key, sender_user_id, sender_device_id,
    sender_connection_id, sender_public_key, msg_id, event, content_type, payload,
    enc, reply_to, created_at, expires_at, delivered_at, acked_at, ?, ?
FROM messages
WHERE acked_at IS NULL AND id IN (
    SELECT id FROM messages WHERE created_at < ? ORDER BY id LIMIT ?
)
"#;

/// Delete one retention batch. Acked and dead-lettered rows both go; unacked
/// rows are copied by [`DEAD_LETTER_BATCH`] first, in the same transaction.
const EXPIRE_BATCH: &str = r#"
DELETE FROM messages WHERE id IN (
    SELECT id FROM messages WHERE created_at < ? ORDER BY id LIMIT ?
)
"#;

/// Process-wide retention counters, shared through [`crate::state::AppState`].
///
/// The dead-letter count is monotonic for the lifetime of the process, so
/// `/metrics` and the cleanup `WARN` can report it even when nobody is watching
/// the debug log. It is deliberately not persisted: the dead-letter table is
/// the durable record, and the counter answers "is this happening right now".
#[derive(Debug, Default)]
pub struct RetentionCounters {
    dead_letters: AtomicU64,
}

impl RetentionCounters {
    pub fn new() -> Self {
        Self::default()
    }

    /// Messages moved from `messages` to `dead_letter` since start.
    pub fn dead_letters(&self) -> u64 {
        self.dead_letters.load(Ordering::Relaxed)
    }

    /// Record a committed batch and return the new total.
    fn record_dead_letters(&self, count: u64) -> u64 {
        self.dead_letters.fetch_add(count, Ordering::Relaxed) + count
    }
}

/// Drop old rows that no longer serve delivery, idempotency, or revocation.
///
/// Unacked mail is never destroyed silently: any row past the retention cutoff
/// that a device never acknowledged is copied into `dead_letter` first, then
/// removed, and the shared [`RetentionCounters`] plus a `WARN` record how many
/// were preserved.
pub async fn cleanup(
    pool: &SqlitePool,
    retention_secs: i64,
    counters: &RetentionCounters,
) -> Result<(), sqlx::Error> {
    let cutoff = now_secs() - retention_secs;
    let dropped_at = now_secs();
    let mut dead_lettered = 0u64;
    loop {
        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;

        let moved = sqlx::query(DEAD_LETTER_BATCH)
            .bind(dropped_at)
            .bind(DEAD_LETTER_RETENTION_UNACKED)
            .bind(cutoff)
            .bind(CLEANUP_BATCH)
            .execute(&mut *tx)
            .await?
            .rows_affected();

        let deleted = sqlx::query(EXPIRE_BATCH)
            .bind(cutoff)
            .bind(CLEANUP_BATCH)
            .execute(&mut *tx)
            .await?
            .rows_affected();

        tx.commit().await?;

        if moved > 0 {
            // Counted after the commit: a rolled-back batch preserved nothing.
            dead_lettered += moved;
            counters.record_dead_letters(moved);
        }
        tracing::debug!(
            rows_affected = deleted,
            dead_lettered = moved,
            "retention cleanup batch"
        );
        if deleted < CLEANUP_BATCH as u64 && moved < CLEANUP_BATCH as u64 {
            break;
        }
        // Let queued inserts take the write lock between batches.
        tokio::task::yield_now().await;
    }
    if dead_lettered > 0 {
        tracing::warn!(
            dead_lettered,
            dead_letters_total = counters.dead_letters(),
            retention_secs,
            cutoff,
            "unacked messages reached the retention cutoff and were moved to the dead-letter table"
        );
    }
    sqlx::query("DELETE FROM pairing_codes WHERE expires_at < ?")
        .bind(now_secs() - 3600)
        .execute(pool)
        .await?;
    sqlx::query("DELETE FROM tickets WHERE expires_at < ?")
        .bind(now_secs() - 3600)
        .execute(pool)
        .await?;
    sqlx::query("DELETE FROM refresh_tokens WHERE expires_at < ?")
        .bind(cutoff)
        .execute(pool)
        .await?;
    Ok(())
}
