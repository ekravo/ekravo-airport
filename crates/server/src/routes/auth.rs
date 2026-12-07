use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use serde::{Deserialize, Serialize};

use crate::auth::{hash_password, issue_access_token, new_secret, sha256_hex, verify_password};
use crate::error::{is_unique_violation, ApiError};
use crate::extract::{ApiJson, AuthUser};
use crate::owner::{
    admin_capability_presented, clean_owner_kind, clean_owner_subject, OwnerIdentity, OwnerKind,
};
use crate::routes::client_ip;
use crate::state::AppState;
use crate::store::{self, UserRow};
use crate::util::{iso, new_id, now_secs};

const MIN_PASSWORD_LEN: usize = 10;
const MAX_PASSWORD_LEN: usize = 256;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterRequest {
    pub email: String,
    pub password: String,
    pub display_name: Option<String>,
    /// The Ekravo owner this account acts for. Honoured only when the request
    /// presents the admin capability; a plain self-registration that supplies
    /// it is rejected. Omitted on a self-registration binds the account to its
    /// own user id, and omitted on an operator-driven registration keeps the
    /// pre-A-04 shared `legacy-service` scope.
    pub owner_subject: Option<String>,
    /// `user`, `tenant`, or `service`. Only honoured alongside the admin
    /// capability, with the same defaults as `owner_subject`.
    pub owner_kind: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginRequest {
    pub email: String,
    pub password: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RefreshRequest {
    pub refresh_token: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UserDto {
    pub id: String,
    pub email: String,
    pub display_name: Option<String>,
    pub created_at: String,
}

impl From<&UserRow> for UserDto {
    fn from(user: &UserRow) -> Self {
        Self {
            id: user.id.clone(),
            email: user.email.clone(),
            display_name: user.display_name.clone(),
            created_at: iso(user.created_at),
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthResponse {
    pub user: UserDto,
    pub access_token: String,
    pub refresh_token: String,
    pub token_type: &'static str,
    pub expires_in: i64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RefreshResponse {
    pub access_token: String,
    pub refresh_token: String,
    pub token_type: &'static str,
    pub expires_in: i64,
}

/// Lowercase, trimmed email with a deliberately small validity check. RFC 5322
/// compliance is not the goal; rejecting whitespace and missing parts is.
pub(crate) fn normalize_email(raw: &str) -> Result<String, ApiError> {
    let email = raw.trim().to_lowercase();
    let valid = email.len() <= 254
        && !email.contains(char::is_whitespace)
        && email.matches('@').count() == 1
        && email
            .split_once('@')
            .map(|(local, domain)| !local.is_empty() && !domain.is_empty() && domain.contains('.'))
            .unwrap_or(false);
    if !valid {
        return Err(ApiError::bad_request("a valid email address is required"));
    }
    Ok(email)
}

fn validate_password(password: &str) -> Result<(), ApiError> {
    if password.len() < MIN_PASSWORD_LEN {
        return Err(ApiError::bad_request(format!(
            "password must be at least {MIN_PASSWORD_LEN} characters"
        )));
    }
    if password.len() > MAX_PASSWORD_LEN {
        return Err(ApiError::bad_request("password is too long"));
    }
    Ok(())
}

/// Hash a registration password. Extracted so the unit test can prove the
/// duplicate-account path still performs the hash before it answers.
fn hash_registration_password(password: &str) -> Result<String, ApiError> {
    #[cfg(test)]
    REGISTRATION_HASHES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    hash_password(password)
}

#[cfg(test)]
static REGISTRATION_HASHES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Create a refresh token row and mint an access token.
async fn issue_session(state: &Arc<AppState>, user: &UserRow) -> Result<AuthResponse, ApiError> {
    let (access_token, expires_in) = issue_access_token(
        &state.config.jwt_secret,
        &user.id,
        user.token_epoch,
        state.config.access_token_ttl_secs,
    )?;
    let refresh_token = new_secret(32);
    store::insert_refresh_token(
        &state.pool,
        &new_id("rt"),
        &user.id,
        &sha256_hex(&refresh_token),
        now_secs() + state.config.refresh_token_ttl_secs,
    )
    .await?;
    Ok(AuthResponse {
        user: UserDto::from(user),
        access_token,
        refresh_token,
        token_type: "Bearer",
        expires_in,
    })
}

/// The single answer every successful `register` call returns, whatever the
/// database said. Keeping one status and one body for the new-account and
/// duplicate-account branches is what makes the endpoint useless as an
/// account-enumeration oracle: a caller cannot tell whether the address was
/// already taken. Callers sign in afterwards to obtain a session.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterResponse {
    pub status: &'static str,
    pub message: &'static str,
}

impl RegisterResponse {
    fn accepted() -> Self {
        Self {
            status: "accepted",
            message: "registration received; sign in with your email and password to continue",
        }
    }
}

pub async fn register(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    ApiJson(request): ApiJson<RegisterRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let ip = client_ip(&headers, addr, state.config.trust_proxy);
    if !state.http_limits.check(
        &format!("register:{ip}"),
        state.config.auth_attempts_per_minute,
    ) {
        return Err(ApiError::too_many_requests(
            "too many registration attempts; try again shortly",
        ));
    }

    let email = normalize_email(&request.email)?;
    if !state.http_limits.check(
        &format!("register-email:{email}"),
        state.config.auth_attempts_per_minute,
    ) {
        return Err(ApiError::too_many_requests(
            "too many registration attempts; try again shortly",
        ));
    }
    validate_password(&request.password)?;
    let display_name = request
        .display_name
        .as_deref()
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(|name| name.chars().take(80).collect::<String>());

    // A closed instance still needs its first account, otherwise self-hosting
    // requires editing the database by hand.
    if !state.config.allow_registration && store::user_count(&state.pool).await? > 0 {
        return Err(ApiError::forbidden(
            "registration is closed on this Airport instance",
        ));
    }

    // Hash before looking the address up. A duplicate registration must pay the
    // same Argon2id cost as a new one, otherwise a taken address answers in
    // milliseconds and a free one in tens of milliseconds, which turns this
    // endpoint into an account-enumeration oracle.
    let password_hash = hash_registration_password(&request.password)?;

    let user_id = new_id("usr");
    // The owner identity is fixed at registration: a later request cannot move
    // an existing account into another owner's scope, because the duplicate
    // branch below keeps the stored row untouched.
    //
    // An owner identity is an authorization claim, so only the operator may
    // assert one. `ownerSubject`/`ownerKind` are honoured only when the request
    // presents the admin capability; a plain self-registration that names an
    // owner is rejected instead of silently joining another tenant's scope.
    // Without a claim, a self-registration is bound to its own account id, the
    // narrowest scope. Operator-driven registration that names no owner keeps
    // the pre-A-04 shared `legacy-service` scope.
    let admin = admin_capability_presented(&headers, state.config.service_admin_token.as_deref());
    let owner = if admin {
        match (
            request.owner_subject.as_deref(),
            request.owner_kind.as_deref(),
        ) {
            (Some(subject), Some(kind)) => {
                OwnerIdentity::new(clean_owner_subject(subject)?, clean_owner_kind(kind)?)
            }
            (Some(subject), None) => {
                OwnerIdentity::new(clean_owner_subject(subject)?, OwnerKind::User)
            }
            (None, Some(kind)) => OwnerIdentity::new(user_id.clone(), clean_owner_kind(kind)?),
            (None, None) => OwnerIdentity::legacy_service(),
        }
    } else {
        if request.owner_subject.is_some() || request.owner_kind.is_some() {
            return Err(ApiError::bad_request(
                "ownerSubject and ownerKind require the admin capability",
            ));
        }
        OwnerIdentity::user(user_id.clone())
    };

    // Both branches below answer with the identical `202 Accepted` body. The
    // route is therefore "create the account if it is missing", not "report
    // whether it exists": a duplicate silently keeps the stored password hash
    // and never issues a session. The caller signs in afterwards, which is the
    // only place credentials are checked.
    if store::user_by_email(&state.pool, &email).await?.is_none() {
        match store::create_user_guarded(
            &state.pool,
            &user_id,
            &email,
            &password_hash,
            display_name.as_deref(),
            &owner,
            state.config.allow_registration,
        )
        .await
        {
            Ok(store::CreateUserOutcome::Created) => {
                tracing::info!(
                    user_id = %user_id,
                    owner_subject = %owner.subject,
                    owner_kind = owner.kind.as_str(),
                    "account registered"
                );
            }
            // A concurrent registration won the race, or the instance closed
            // registration between the check and the insert. The first case is
            // indistinguishable from a duplicate, so it takes the same generic
            // answer. The second is a property of the instance, not of the
            // address, and stays a 403.
            Ok(store::CreateUserOutcome::RegistrationClosed) => {
                return Err(ApiError::forbidden(
                    "registration is closed on this Airport instance",
                ))
            }
            Err(error) if is_unique_violation(&error) => {}
            Err(error) => return Err(error.into()),
        }
    }

    Ok((StatusCode::ACCEPTED, Json(RegisterResponse::accepted())))
}

pub async fn login(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    ApiJson(request): ApiJson<LoginRequest>,
) -> Result<Json<AuthResponse>, ApiError> {
    // Reject absurd inputs before hashing or querying, so an oversized body
    // cannot turn into unnecessary CPU work.
    if request.email.len() > 254 || request.password.len() > MAX_PASSWORD_LEN {
        return Err(ApiError::unauthorized("invalid email or password"));
    }
    let ip = client_ip(&headers, addr, state.config.trust_proxy);
    if !state.http_limits.check(
        &format!("login:{ip}"),
        state.config.auth_attempts_per_minute,
    ) {
        return Err(ApiError::too_many_requests(
            "too many sign-in attempts; try again shortly",
        ));
    }

    let email = request.email.trim().to_lowercase();
    let user = store::user_by_email(&state.pool, &email).await?;
    let Some(user) = user else {
        // Do the same work as a real verification so timing does not reveal
        // whether the address exists. The dummy hash never verifies.
        let _ = verify_password(
            &request.password,
            "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHRzb21lc2FsdA$7Zmq0hE1eC0nT5wPZQ1YgG6rZ1n9bYhLrB0V0u3Zx8k",
        );
        return Err(ApiError::unauthorized("invalid email or password"));
    };
    if !verify_password(&request.password, &user.password_hash) {
        return Err(ApiError::unauthorized("invalid email or password"));
    }
    if user.disabled != 0 {
        return Err(ApiError::forbidden("this account is disabled"));
    }

    let session = issue_session(&state, &user).await?;
    tracing::info!(user_id = %user.id, "sign-in");
    Ok(Json(session))
}

/// Rotate a refresh token. Reuse of an already-rotated token revokes the whole
/// family, which is the standard response to a stolen-token replay.
pub async fn refresh(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    ApiJson(request): ApiJson<RefreshRequest>,
) -> Result<Json<RefreshResponse>, ApiError> {
    let ip = client_ip(&headers, addr, state.config.trust_proxy);
    if !state.http_limits.check(
        &format!("refresh:{ip}"),
        state.config.auth_attempts_per_minute,
    ) {
        return Err(ApiError::too_many_requests(
            "too many refresh attempts; try again shortly",
        ));
    }
    if request.refresh_token.len() > 512 {
        return Err(ApiError::unauthorized("refresh token is invalid"));
    }
    let hash = sha256_hex(&request.refresh_token);
    let row = store::refresh_by_hash(&state.pool, &hash)
        .await?
        .ok_or_else(|| ApiError::unauthorized("refresh token is invalid"))?;

    if row.revoked_at.is_some() {
        tracing::warn!(user_id = %row.user_id, "refresh token reuse detected; revoking the family");
        store::revoke_all_refresh_tokens(&state.pool, &row.user_id).await?;
        return Err(ApiError::unauthorized("refresh token was already used"));
    }
    if row.expires_at <= now_secs() {
        return Err(ApiError::unauthorized("refresh token has expired"));
    }

    let user = store::user_by_id(&state.pool, &row.user_id)
        .await?
        .filter(|user| user.disabled == 0)
        .ok_or_else(|| ApiError::unauthorized("account is not active"))?;

    let refresh_token = new_secret(32);
    let new_id_value = new_id("rt");
    // The read above is only a shortcut. The rotation itself is a conditional
    // update in one transaction, so two simultaneous refreshes cannot both
    // succeed and split the token family.
    let rotated = store::rotate_refresh_token(
        &state.pool,
        &row.id,
        &new_id_value,
        &user.id,
        &sha256_hex(&refresh_token),
        now_secs() + state.config.refresh_token_ttl_secs,
    )
    .await?;
    if rotated.is_none() {
        tracing::warn!(user_id = %user.id, "concurrent refresh token use detected; revoking the family");
        store::revoke_all_refresh_tokens(&state.pool, &user.id).await?;
        return Err(ApiError::unauthorized("refresh token was already used"));
    }

    let (access_token, expires_in) = issue_access_token(
        &state.config.jwt_secret,
        &user.id,
        user.token_epoch,
        state.config.access_token_ttl_secs,
    )?;

    Ok(Json(RefreshResponse {
        access_token,
        refresh_token,
        token_type: "Bearer",
        expires_in,
    }))
}

pub async fn logout(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    ApiJson(request): ApiJson<RefreshRequest>,
) -> Result<StatusCode, ApiError> {
    let ip = client_ip(&headers, addr, state.config.trust_proxy);
    if !state.http_limits.check(
        &format!("logout:{ip}"),
        state.config.auth_attempts_per_minute,
    ) {
        return Err(ApiError::too_many_requests(
            "too many logout attempts; try again shortly",
        ));
    }
    // Logout is idempotent and does not reveal whether the token existed. A
    // value longer than any real token cannot match, so avoid hashing an
    // attacker-sized string. Revoking the refresh row alone would leave the
    // access token usable until it expires; `revoke_session` also bumps the
    // account's token epoch, which retires every access token issued so far.
    if request.refresh_token.len() > 512 {
        return Ok(StatusCode::NO_CONTENT);
    }
    let hash = sha256_hex(&request.refresh_token);
    store::revoke_session(&state.pool, &hash).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MeResponse {
    pub user: UserDto,
    pub devices: i64,
}

pub async fn me(
    State(state): State<Arc<AppState>>,
    AuthUser { user_id, .. }: AuthUser,
) -> Result<Json<MeResponse>, ApiError> {
    let user = store::user_by_id(&state.pool, &user_id)
        .await?
        .ok_or_else(|| ApiError::unauthorized("account is not active"))?;
    let devices = store::active_device_count(&state.pool, &user_id).await?;
    Ok(Json(MeResponse {
        user: UserDto::from(&user),
        devices,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::Ordering;

    async fn state() -> Arc<AppState> {
        let config = crate::config::Config::dev_defaults();
        let pool = crate::db::connect(&config.database_url, 1)
            .await
            .expect("database");
        crate::db::migrate(&pool).await.expect("schema");
        Arc::new(AppState::new(config, pool))
    }

    fn request(email: &str) -> ApiJson<RegisterRequest> {
        ApiJson(RegisterRequest {
            email: email.into(),
            password: "correct horse battery staple".into(),
            display_name: None,
            owner_subject: None,
            owner_kind: None,
        })
    }

    #[tokio::test]
    async fn duplicate_registration_is_indistinguishable_from_a_new_one() {
        let state = state().await;
        let addr = SocketAddr::from(([127, 0, 0, 1], 4000));
        // The counter is process-global and other tests register concurrently, so
        // only deltas of at least one are meaningful here.
        let before_fresh = REGISTRATION_HASHES.load(Ordering::Relaxed);

        let (fresh_status, fresh_body) = call_register(&state, addr, "oracle@example.com").await;
        assert!(REGISTRATION_HASHES.load(Ordering::Relaxed) > before_fresh);

        let before_duplicate = REGISTRATION_HASHES.load(Ordering::Relaxed);
        let (duplicate_status, duplicate_body) =
            call_register(&state, addr, "oracle@example.com").await;
        assert!(
            REGISTRATION_HASHES.load(Ordering::Relaxed) > before_duplicate,
            "the duplicate path must hash before it answers"
        );

        // Same status and byte-identical body: the endpoint cannot be used to
        // learn whether an address is already registered.
        assert_eq!(fresh_status, StatusCode::ACCEPTED);
        assert_eq!(duplicate_status, fresh_status);
        assert_eq!(duplicate_body, fresh_body);
        assert!(
            !fresh_body.contains("already exists"),
            "the response must not mention existing accounts: {fresh_body}"
        );

        // A duplicate must not create a second account, and neither branch
        // hands out a session (the caller signs in instead).
        assert_eq!(store::user_count(&state.pool).await.expect("count"), 1);
        assert!(!fresh_body.contains("accessToken"));
    }

    #[tokio::test]
    async fn registration_never_reveals_whether_an_address_exists() {
        let state = state().await;
        let addr = SocketAddr::from(([127, 0, 0, 1], 4001));

        // A taken address and a free one answer with the same status and body.
        let (_, taken) = call_register(&state, addr, "taken@example.com").await;
        let (_, taken_again) = call_register(&state, addr, "taken@example.com").await;
        let (_, free) = call_register(&state, addr, "free@example.com").await;
        assert_eq!(taken, taken_again);
        assert_eq!(taken, free);
    }

    /// Drive the handler and flatten the response so two calls can be compared.
    async fn call_register(
        state: &Arc<AppState>,
        addr: SocketAddr,
        email: &str,
    ) -> (StatusCode, String) {
        let response = register(
            State(state.clone()),
            ConnectInfo(addr),
            HeaderMap::new(),
            request(email),
        )
        .await
        .expect("registration answers")
        .into_response();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 8 * 1024)
            .await
            .expect("body");
        (
            status,
            String::from_utf8(bytes.to_vec()).expect("utf-8 body"),
        )
    }
}
