//! The owner model.
//!
//! Before A-04 every device on an Airport instance was reachable by the one
//! shared Website service account, so the only boundary between two Ekravo
//! users was the Website's own map. This module moves that boundary into
//! Airport: every account carries an [`OwnerIdentity`], every device inherits
//! its account's identity, and every grant and mailbox row is bound to the
//! owner subject it belongs to.
//!
//! An [`OwnerScope`] is what one authenticated caller may act within. It is
//! always the caller's own owner subject, widened to "any subject" only when
//! the caller is a `service` account that presented the operator-held admin
//! capability. A `user` or `tenant` account can never widen its scope, whatever
//! header it sends, because the capability is only meaningful for `service`.

use axum::http::header::HeaderName;
use axum::http::HeaderMap;
use subtle::ConstantTimeEq;

use crate::error::ApiError;

/// Owner subject shared by every account that predates the owner model, and by
/// an account registered without an explicit owner identity. It keeps today's
/// behaviour: those accounts form one service scope, so a grant between two of
/// them is not a cross-owner grant.
pub const LEGACY_SERVICE_SUBJECT: &str = "legacy-service";

/// Request header that presents the operator-held admin capability. The value
/// is compared against `AIRPORT_SERVICE_ADMIN_TOKEN`.
pub const ADMIN_CAPABILITY_HEADER: &str = "x-airport-admin-capability";

/// Longest accepted owner subject. Subjects are opaque Ekravo ids; the bound is
/// generous but keeps a caller from storing an unbounded string.
pub const MAX_OWNER_SUBJECT_LEN: usize = 128;

/// Shortest accepted admin capability. Shorter secrets are brute-forceable and
/// are rejected at startup.
pub const MIN_ADMIN_CAPABILITY_LEN: usize = 32;

/// What an owner subject names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnerKind {
    /// A single Ekravo user.
    User,
    /// An Ekravo tenant, which may hold several accounts and devices.
    Tenant,
    /// A backend service acting on behalf of users (the Website). Only this
    /// kind may use the admin capability to cross owner boundaries.
    Service,
}

impl OwnerKind {
    pub fn as_str(self) -> &'static str {
        match self {
            OwnerKind::User => "user",
            OwnerKind::Tenant => "tenant",
            OwnerKind::Service => "service",
        }
    }

    /// Strict parse, used for caller input.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "user" => Some(OwnerKind::User),
            "tenant" => Some(OwnerKind::Tenant),
            "service" => Some(OwnerKind::Service),
            _ => None,
        }
    }

    /// Parse a value read from the database.
    ///
    /// An unrecognised value fails closed as [`OwnerKind::User`]: it can never
    /// grant the cross-owner capability, so a corrupted or hand-edited row is
    /// more restrictive than a missing one, not less.
    pub fn from_db(raw: &str) -> Self {
        Self::parse(raw).unwrap_or(OwnerKind::User)
    }
}

/// Validate a caller-supplied owner subject.
pub fn clean_owner_subject(raw: &str) -> Result<String, ApiError> {
    let subject = raw.trim();
    if subject.is_empty() {
        return Err(ApiError::bad_request("ownerSubject must not be empty"));
    }
    if subject.chars().count() > MAX_OWNER_SUBJECT_LEN {
        return Err(ApiError::bad_request(format!(
            "ownerSubject must be {MAX_OWNER_SUBJECT_LEN} characters or fewer"
        )));
    }
    if subject.chars().any(char::is_control) {
        return Err(ApiError::bad_request(
            "ownerSubject must not contain control characters",
        ));
    }
    Ok(subject.to_string())
}

/// Validate a caller-supplied owner kind.
pub fn clean_owner_kind(raw: &str) -> Result<OwnerKind, ApiError> {
    OwnerKind::parse(raw)
        .ok_or_else(|| ApiError::bad_request("ownerKind must be `user`, `tenant`, or `service`"))
}

/// The owner an account (and therefore its devices) belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnerIdentity {
    pub subject: String,
    pub kind: OwnerKind,
}

impl OwnerIdentity {
    pub fn new(subject: impl Into<String>, kind: OwnerKind) -> Self {
        Self {
            subject: subject.into(),
            kind,
        }
    }

    /// The identity of an ordinary account that owns only its own devices.
    pub fn user(subject: impl Into<String>) -> Self {
        Self::new(subject, OwnerKind::User)
    }

    /// The identity that preserves pre-A-04 behaviour: one shared service scope.
    pub fn legacy_service() -> Self {
        Self::new(LEGACY_SERVICE_SUBJECT, OwnerKind::Service)
    }

    pub fn as_str(&self) -> &str {
        &self.subject
    }
}

/// What one authenticated caller may act within.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnerScope {
    pub subject: String,
    pub kind: OwnerKind,
    /// Whether the caller presented the operator-held admin capability. Only
    /// consulted for [`OwnerKind::Service`].
    pub admin: bool,
}

impl OwnerScope {
    pub fn new(subject: impl Into<String>, kind: OwnerKind, admin: bool) -> Self {
        Self {
            subject: subject.into(),
            kind,
            admin,
        }
    }

    /// A `service` caller that presented the admin capability may act across
    /// owner boundaries, which is today's shared-service-account behaviour. A
    /// `user` or `tenant` caller never can, even if it sends the header.
    pub fn is_admin(&self) -> bool {
        self.kind == OwnerKind::Service && self.admin
    }

    /// Whether this caller may act on a resource owned by `owner_subject`.
    ///
    /// Same subject is always allowed: that is the caller's own scope. Anything
    /// else needs the admin capability.
    pub fn can_access(&self, owner_subject: &str) -> bool {
        self.subject == owner_subject || self.is_admin()
    }

    /// Enforce [`OwnerScope::can_access`], answering `owner_mismatch` instead of
    /// pretending the resource is missing.
    pub fn require(&self, owner_subject: &str) -> Result<(), ApiError> {
        if self.can_access(owner_subject) {
            Ok(())
        } else {
            Err(ApiError::owner_mismatch(
                "the resource belongs to a different owner",
            ))
        }
    }
}

/// Whether the request presented the operator-held admin capability.
///
/// The comparison is constant time so a caller cannot learn the token from
/// response timing. An instance with no token configured never honours the
/// header, which is the safe default: cross-owner access then requires an
/// explicit opt-in by the operator.
pub fn admin_capability_presented(headers: &HeaderMap, expected: Option<&str>) -> bool {
    let Some(expected) = expected else {
        return false;
    };
    let Some(presented) = headers
        .get(HeaderName::from_static(ADMIN_CAPABILITY_HEADER))
        .and_then(|value| value.to_str().ok())
    else {
        return false;
    };
    let presented = presented.trim().as_bytes();
    let expected = expected.as_bytes();
    presented.len() == expected.len() && presented.ct_eq(expected).unwrap_u8() == 1
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn owner_kinds_round_trip_and_unknown_values_fail_closed() {
        for kind in [OwnerKind::User, OwnerKind::Tenant, OwnerKind::Service] {
            assert_eq!(OwnerKind::parse(kind.as_str()), Some(kind));
            assert_eq!(OwnerKind::from_db(kind.as_str()), kind);
        }
        assert_eq!(OwnerKind::parse("admin"), None);
        assert_eq!(OwnerKind::from_db("admin"), OwnerKind::User);
        assert_eq!(OwnerKind::from_db(""), OwnerKind::User);
    }

    #[test]
    fn only_a_service_scope_with_the_capability_crosses_owners() {
        let user = OwnerScope::new("a", OwnerKind::User, true);
        assert!(!user.is_admin());
        assert!(user.can_access("a"));
        assert!(!user.can_access("b"));

        let tenant = OwnerScope::new("t", OwnerKind::Tenant, true);
        assert!(!tenant.can_access("b"));

        let service_without = OwnerScope::new("svc", OwnerKind::Service, false);
        assert!(!service_without.is_admin());
        assert!(!service_without.can_access("b"));

        let service_with = OwnerScope::new("svc", OwnerKind::Service, true);
        assert!(service_with.is_admin());
        assert!(service_with.can_access("b"));
    }

    #[test]
    fn a_cross_owner_denial_is_owner_mismatch_not_not_found() {
        let scope = OwnerScope::new("a", OwnerKind::User, false);
        let error = scope.require("b").expect_err("cross-owner access");
        assert_eq!(error.status, axum::http::StatusCode::FORBIDDEN);
        assert_eq!(error.code, "owner_mismatch");
        assert!(scope.require("a").is_ok());
    }

    #[test]
    fn the_admin_capability_is_only_honoured_when_configured_and_exact() {
        let token = "0123456789abcdef0123456789abcdef";
        let mut headers = HeaderMap::new();
        assert!(!admin_capability_presented(&headers, Some(token)));
        assert!(!admin_capability_presented(&headers, None));

        headers.insert(
            ADMIN_CAPABILITY_HEADER,
            HeaderValue::from_static("0123456789abcdef0123456789abcdef"),
        );
        assert!(admin_capability_presented(&headers, Some(token)));
        assert!(
            !admin_capability_presented(&headers, None),
            "an unconfigured instance must not honour the header"
        );

        headers.insert(
            ADMIN_CAPABILITY_HEADER,
            HeaderValue::from_static("0123456789abcdef0123456789abcdeX"),
        );
        assert!(!admin_capability_presented(&headers, Some(token)));

        // A shorter value cannot match, and must not panic.
        headers.insert(ADMIN_CAPABILITY_HEADER, HeaderValue::from_static("short"));
        assert!(!admin_capability_presented(&headers, Some(token)));
    }

    #[test]
    fn owner_subjects_are_validated() {
        assert_eq!(
            clean_owner_subject("  ekravo-user-1  ").unwrap(),
            "ekravo-user-1"
        );
        assert!(clean_owner_subject("   ").is_err());
        assert!(clean_owner_subject(&"x".repeat(MAX_OWNER_SUBJECT_LEN + 1)).is_err());
        assert!(clean_owner_subject("a\u{0}b").is_err());
        assert_eq!(clean_owner_kind("tenant").unwrap(), OwnerKind::Tenant);
        assert!(clean_owner_kind("root").is_err());
    }
}
