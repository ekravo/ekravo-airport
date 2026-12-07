use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use serde::{Deserialize, Serialize};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use crate::error::{is_unique_violation, ApiError};
use crate::extract::{ApiJson, AuthUser};
use crate::routes::auth::normalize_email;
use crate::state::AppState;
use crate::store::{self, GrantRow, StoreError};
use crate::util::{iso, new_id, now_secs};

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateGrantRequest {
    pub device_id: String,
    pub grantee_email: String,
    pub label: Option<String>,
    // Required: a grant must state which events it exposes. It is an `Option`
    // only so that omission can be rejected with a `400` instead of the
    // generic `422` serde produces; `None` is never accepted.
    pub allowed_events: Option<Vec<String>>,
    /// RFC 3339 deadline. Omitted or `null` means the grant never expires.
    pub expires_at: Option<String>,
    /// Optional workload label the grant is bound to.
    pub workload: Option<String>,
    /// Optional audience identifier the requester must match.
    pub audience: Option<String>,
}

/// Upper bound for `workload` and `audience`. Both are compared verbatim, so a
/// longer value would only add storage and response noise.
const MAX_GRANT_BINDING: usize = 128;

/// Parse an optional RFC 3339 deadline and reject anything that is not in the
/// future. A deadline equal to "now" is already expired, so it is rejected as
/// well rather than creating a grant that cannot be used.
fn parse_expires_at(raw: Option<String>) -> Result<Option<i64>, ApiError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let value = raw.trim();
    if value.is_empty() {
        return Ok(None);
    }
    let parsed = OffsetDateTime::parse(value, &Rfc3339)
        .map_err(|_| ApiError::bad_request("expiresAt must be an RFC 3339 timestamp"))?;
    let seconds = parsed.unix_timestamp();
    if seconds <= now_secs() {
        return Err(ApiError::bad_request("expiresAt must be in the future"));
    }
    Ok(Some(seconds))
}

/// Trim an optional binding, reject control characters and over-long values,
/// and treat an empty string as absent.
fn clean_binding(field: &str, raw: Option<String>) -> Result<Option<String>, ApiError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let value = raw.trim();
    if value.is_empty() {
        return Ok(None);
    }
    if value.chars().count() > MAX_GRANT_BINDING {
        return Err(ApiError::bad_request(format!(
            "{field} must be {MAX_GRANT_BINDING} characters or fewer"
        )));
    }
    if value.chars().any(char::is_control) {
        return Err(ApiError::bad_request(format!(
            "{field} must not contain control characters"
        )));
    }
    Ok(Some(value.to_string()))
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OwnedGrantDto {
    pub id: String,
    pub device_id: String,
    pub device_name: String,
    pub grantee_email: String,
    pub label: Option<String>,
    pub allowed_events: Vec<String>,
    pub created_at: String,
    /// `null` when the grant never expires.
    pub expires_at: Option<String>,
    pub workload: Option<String>,
    pub audience: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReceivedGrantDto {
    pub id: String,
    pub device_id: String,
    pub device_name: String,
    pub label: Option<String>,
    pub allowed_events: Vec<String>,
    pub created_at: String,
    /// `null` when the grant never expires.
    pub expires_at: Option<String>,
    pub workload: Option<String>,
    pub audience: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GrantListResponse {
    pub owned: Vec<OwnedGrantDto>,
    pub received: Vec<ReceivedGrantDto>,
}

/// `*`, an exact event name, or a `prefix*` pattern.
fn valid_pattern(pattern: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    match pattern.strip_suffix('*') {
        Some(prefix) => {
            !prefix.is_empty()
                && prefix.len() < 128
                && !prefix.contains('*')
                && airport_protocol::ids::valid_event(prefix)
        }
        None => airport_protocol::ids::valid_event(pattern) && !pattern.contains('*'),
    }
}

fn patterns_of(grant: &GrantRow) -> Vec<String> {
    serde_json::from_str(&grant.allowed_events).unwrap_or_default()
}

pub async fn create(
    State(state): State<Arc<AppState>>,
    AuthUser { user_id, owner }: AuthUser,
    ApiJson(request): ApiJson<CreateGrantRequest>,
) -> Result<(StatusCode, Json<OwnedGrantDto>), ApiError> {
    // Grant creation looks accounts up by email. Rate limiting it per account
    // keeps that from becoming an unlimited address-enumeration oracle.
    if !state.http_limits.check(
        &format!("grant:{user_id}"),
        state.config.auth_attempts_per_minute,
    ) {
        return Err(ApiError::too_many_requests(
            "too many grant requests; try again shortly",
        ));
    }
    let device = store::device_by_id(&state.pool, &request.device_id)
        .await?
        .filter(|device| device.revoked_at.is_none())
        .ok_or_else(|| ApiError::not_found("device not found"))?;
    // Owner first: a device in another owner's scope is a scope violation, not
    // a missing resource. A service caller that presented the admin capability
    // may act inside that other scope, which is today's shared-account
    // behaviour. A different account in the *same* scope keeps the old 404,
    // because that is an ordinary "not your device".
    owner.require(&device.owner_subject)?;
    if device.user_id != user_id && !owner.is_admin() {
        return Err(ApiError::not_found("device not found"));
    }

    let email = normalize_email(&request.grantee_email)?;
    let grantee = store::user_by_email(&state.pool, &email)
        .await?
        .ok_or_else(|| ApiError::not_found("no account with that email"))?;
    if grantee.id == user_id {
        return Err(ApiError::bad_request(
            "you already have access to your own devices",
        ));
    }
    // A grant never crosses owners. The admin capability lets a service caller
    // create a grant *inside* another scope; it does not let one grant join two
    // scopes, because that would move the boundary back into the Website.
    if grantee.owner_subject != device.owner_subject {
        return Err(ApiError::owner_mismatch(
            "a grant cannot cross owner boundaries",
        ));
    }

    let allowed_events = request.allowed_events.ok_or_else(|| {
        ApiError::bad_request("allowedEvents is required and must list at least one pattern")
    })?;
    if allowed_events.is_empty() || allowed_events.len() > 20 {
        return Err(ApiError::bad_request(
            "allowedEvents must contain between 1 and 20 patterns",
        ));
    }
    for pattern in &allowed_events {
        if !valid_pattern(pattern) {
            return Err(ApiError::bad_request(format!(
                "`{pattern}` is not a valid event pattern"
            )));
        }
    }
    let allowed_json = serde_json::to_string(&allowed_events)
        .map_err(|_| ApiError::internal("could not store the grant"))?;

    let expires_at = parse_expires_at(request.expires_at)?;
    let workload = clean_binding("workload", request.workload)?;
    let audience = clean_binding("audience", request.audience)?;
    // Two different bindings cannot both match one requester, so such a grant
    // would be dead on arrival. Reject it instead of creating an unusable row.
    if let (Some(workload), Some(audience)) = (&workload, &audience) {
        if workload != audience {
            return Err(ApiError::bad_request(
                "workload and audience must match when both are set",
            ));
        }
    }

    let grant = GrantRow {
        id: new_id("grant"),
        device_id: device.id.clone(),
        // The grant belongs to the device's account, not to the actor: an
        // admin creating it inside another scope must not appear as its owner.
        owner_user_id: device.user_id.clone(),
        grantee_user_id: grantee.id.clone(),
        owner_subject: device.owner_subject.clone(),
        label: request
            .label
            .as_deref()
            .map(str::trim)
            .filter(|label| !label.is_empty())
            .map(|label| label.chars().take(80).collect()),
        allowed_events: allowed_json,
        created_at: now_secs(),
        revoked_at: None,
        expires_at,
        workload,
        audience,
    };
    if let Err(error) = store::create_grant(&state.pool, &grant).await {
        match &error {
            StoreError::Sqlx(error) if is_unique_violation(error) => {
                return Err(ApiError::conflict(
                    "that account already has access to this device",
                ));
            }
            _ => return Err(error.into()),
        }
    }

    tracing::info!(owner = %user_id, device_id = %device.id, "share grant created");
    Ok((
        StatusCode::CREATED,
        Json(OwnedGrantDto {
            id: grant.id,
            device_id: device.id,
            device_name: device.name,
            grantee_email: grantee.email,
            label: grant.label,
            allowed_events,
            created_at: iso(grant.created_at),
            expires_at: grant.expires_at.map(iso),
            workload: grant.workload,
            audience: grant.audience,
        }),
    ))
}

pub async fn list(
    State(state): State<Arc<AppState>>,
    AuthUser { user_id, owner }: AuthUser,
) -> Result<Json<GrantListResponse>, ApiError> {
    let owned_rows = store::grants_owned_by(&state.pool, &user_id).await?;
    let mut owned = Vec::new();
    for grant in owned_rows {
        let Some(device) = store::device_by_id(&state.pool, &grant.device_id).await? else {
            continue;
        };
        let Some(grantee) = store::user_by_id(&state.pool, &grant.grantee_user_id).await? else {
            continue;
        };
        let allowed_events = patterns_of(&grant);
        owned.push(OwnedGrantDto {
            id: grant.id,
            device_id: grant.device_id,
            device_name: device.name,
            grantee_email: grantee.email,
            label: grant.label,
            allowed_events,
            created_at: iso(grant.created_at),
            expires_at: grant.expires_at.map(iso),
            workload: grant.workload,
            audience: grant.audience,
        });
    }

    let received_rows = store::grants_for_grantee(&state.pool, &user_id).await?;
    let mut received = Vec::new();
    for grant in received_rows {
        let Some(device) = store::device_by_id(&state.pool, &grant.device_id).await? else {
            continue;
        };
        // A grant row can outlive its device when it was created before a
        // cascade, or when an older database still holds one. `devices::shared`
        // already hides those, so the received list must agree.
        if device.revoked_at.is_some() {
            continue;
        }
        // Defence in depth, matching `devices::shared`: a grant is created only
        // within one owner scope, so this cannot normally fire, but the two
        // views of the same rows must not disagree if one ever crosses owners.
        if !owner.can_access(&device.owner_subject) {
            continue;
        }
        let allowed_events = patterns_of(&grant);
        received.push(ReceivedGrantDto {
            id: grant.id,
            device_id: grant.device_id,
            device_name: device.name,
            label: grant.label,
            allowed_events,
            created_at: iso(grant.created_at),
            expires_at: grant.expires_at.map(iso),
            workload: grant.workload,
            audience: grant.audience,
        });
    }

    Ok(Json(GrantListResponse { owned, received }))
}

/// Both the owner and the grantee may revoke. A stranger gets 404 so the id's
/// existence is not confirmed.
pub async fn revoke(
    State(state): State<Arc<AppState>>,
    AuthUser { user_id, owner }: AuthUser,
    Path(grant_id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let grant = store::grant_by_id(&state.pool, &grant_id)
        .await?
        .ok_or_else(|| ApiError::not_found("grant not found"))?;
    owner.require(&grant.owner_subject)?;
    if grant.owner_user_id != user_id && grant.grantee_user_id != user_id {
        return Err(ApiError::not_found("grant not found"));
    }
    store::revoke_grant(&state.pool, &grant_id).await?;
    // The grantee may still have the device open. Tell every one of its live
    // client connections that the share is gone instead of waiting for the next
    // send to fail with `forbidden`.
    if let Ok(text) = airport_protocol::encode_frame(&airport_protocol::GrantRevokedFrame::new(
        grant_id.clone(),
        grant.device_id.clone(),
        now_secs(),
    )) {
        state
            .registry
            .broadcast_clients(&grant.grantee_user_id, &text, None);
    }
    tracing::info!(user_id = %user_id, grant_id = %grant_id, "grant revoked");
    Ok(StatusCode::NO_CONTENT)
}
