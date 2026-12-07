//! Trust-on-first-use pins for peer public keys.
//!
//! Airport is a relay: it decides which public key it hands to a sender. The
//! only defence a device has against a substituted key is to remember the key it
//! saw the first time and refuse a different one later. That is TOFU, and it is
//! exactly what this module implements:
//!
//! * the first key seen for a peer is pinned;
//! * the same key keeps working;
//! * a different key is refused with [`PEER_KEY_CHANGED`], and the only way past
//!   it is to pair again (which deletes the local config, and therefore the pin).
//!
//! The fingerprint must match `crates/server/src/crypto.rs` and
//! `packages/sdk/src/crypto.ts`: `SHA-256` over the base64 public-key string as
//! it appears on the wire, lowercase hex, grouped in fours.

use std::collections::BTreeMap;
use std::fmt;

use sha2::{Digest, Sha256};

/// Code reported when a peer presents a key that does not match its pin.
pub const PEER_KEY_CHANGED: &str = "peer_key_changed";

/// Code reported when the relay's fingerprint does not describe the key it sent.
pub const PEER_FINGERPRINT_MISMATCH: &str = "peer_fingerprint_mismatch";

/// Code reported when a message was sealed to a key this device does not hold.
pub const RECIPIENT_KEY_MISMATCH: &str = "recipient_key_mismatch";

/// Hex characters per group.
const GROUP: usize = 4;

/// Fingerprint of a base64 public key, grouped in fours.
pub fn fingerprint(public_key: &str) -> String {
    let digest = Sha256::digest(public_key.as_bytes());
    let mut hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(hex, "{byte:02x}");
    }
    let mut grouped = String::with_capacity(hex.len() + hex.len() / GROUP);
    for (index, character) in hex.chars().enumerate() {
        if index > 0 && index % GROUP == 0 {
            grouped.push(' ');
        }
        grouped.push(character);
    }
    grouped
}

/// Compare two fingerprints, ignoring case and whitespace.
pub fn fingerprints_match(left: &str, right: &str) -> bool {
    let normalise = |value: &str| -> String {
        value
            .chars()
            .filter(|character| !character.is_whitespace())
            .flat_map(char::to_lowercase)
            .collect()
    };
    let (left, right) = (normalise(left), normalise(right));
    !left.is_empty() && left == right
}

/// Why a peer key was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinError {
    /// `from.fingerprint` does not describe `from.publicKey`. The relay built
    /// one of the two, so they can only disagree if something rewrote them.
    FingerprintMismatch { announced: String, computed: String },
    /// The peer's key changed since it was pinned.
    PeerKeyChanged {
        peer_id: String,
        pinned: String,
        presented: String,
    },
    /// The ciphertext was sealed to a key this device does not hold.
    RecipientKeyMismatch { announced: String, own: String },
}

impl PinError {
    /// Stable code for logs and tests.
    pub fn code(&self) -> &'static str {
        match self {
            PinError::FingerprintMismatch { .. } => PEER_FINGERPRINT_MISMATCH,
            PinError::PeerKeyChanged { .. } => PEER_KEY_CHANGED,
            PinError::RecipientKeyMismatch { .. } => RECIPIENT_KEY_MISMATCH,
        }
    }
}

impl fmt::Display for PinError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PinError::FingerprintMismatch { announced, computed } => write!(
                formatter,
                "{PEER_FINGERPRINT_MISMATCH}: the relay announced fingerprint {announced} for a key \
                 whose fingerprint is {computed}"
            ),
            PinError::PeerKeyChanged {
                peer_id,
                pinned,
                presented,
            } => write!(
                formatter,
                "{PEER_KEY_CHANGED}: the public key of {peer_id} changed (pinned {pinned}, \
                 presented {presented}); refusing to use it. Re-pair this device to accept a new \
                 key."
            ),
            PinError::RecipientKeyMismatch { announced, own } => write!(
                formatter,
                "{RECIPIENT_KEY_MISMATCH}: the message was sealed to {announced}, but this device's \
                 key is {own}"
            ),
        }
    }
}

impl std::error::Error for PinError {}

/// A peer key that passed the pin check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPeer {
    /// Stable identity of the peer: its device id, or its connection id when it
    /// is a client that has no device id.
    pub peer_id: String,
    /// The key to encrypt replies to.
    pub public_key: String,
    /// Whether this call created the pin.
    pub newly_pinned: bool,
}

/// Check `public_key` against the pin stored for `peer_id`, pinning it on first
/// use.
///
/// `announced_fingerprint` is the relay-supplied `from.fingerprint`. It is
/// checked for consistency and then ignored: the pin, not the relay, decides.
pub fn check_peer_key(
    pins: &mut BTreeMap<String, String>,
    peer_id: &str,
    public_key: &str,
    announced_fingerprint: Option<&str>,
) -> Result<VerifiedPeer, PinError> {
    let computed = fingerprint(public_key);
    if let Some(announced) = announced_fingerprint {
        if !fingerprints_match(announced, &computed) {
            return Err(PinError::FingerprintMismatch {
                announced: announced.to_string(),
                computed,
            });
        }
    }
    match pins.get(peer_id) {
        Some(pinned) if !fingerprints_match(pinned, &computed) => Err(PinError::PeerKeyChanged {
            peer_id: peer_id.to_string(),
            pinned: pinned.clone(),
            presented: computed,
        }),
        Some(_) => Ok(VerifiedPeer {
            peer_id: peer_id.to_string(),
            public_key: public_key.to_string(),
            newly_pinned: false,
        }),
        None => {
            pins.insert(peer_id.to_string(), computed);
            Ok(VerifiedPeer {
                peer_id: peer_id.to_string(),
                public_key: public_key.to_string(),
                newly_pinned: true,
            })
        }
    }
}

/// Confirm that a delivery was sealed to this device's own key.
pub fn check_recipient(
    own_public_key: &str,
    announced_fingerprint: Option<&str>,
) -> Result<(), PinError> {
    let Some(announced) = announced_fingerprint else {
        return Ok(());
    };
    let own = fingerprint(own_public_key);
    if fingerprints_match(announced, &own) {
        Ok(())
    } else {
        Err(PinError::RecipientKeyMismatch {
            announced: announced.to_string(),
            own,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The same 32-byte key and digest the server and SDK tests use, so the
    /// three implementations are pinned to one constant.
    const KEY: &str = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=";
    const FINGERPRINT: &str =
        "ebba d97f 4787 55d9 0c8f 34be c044 44dc 8b00 25d5 fc09 ed35 23aa 5d17 e605 9d86";
    const OTHER_KEY: &str = "CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk=";

    #[test]
    fn the_fingerprint_matches_the_other_implementations() {
        assert_eq!(fingerprint(KEY), FINGERPRINT);
        assert_eq!(fingerprint(KEY).split(' ').count(), 16);
    }

    #[test]
    fn a_first_use_key_is_pinned_and_a_repeat_is_accepted() {
        let mut pins = BTreeMap::new();
        let verified = check_peer_key(&mut pins, "dev_2", KEY, Some(FINGERPRINT))
            .expect("first use pins the key");
        assert!(verified.newly_pinned);
        assert_eq!(verified.public_key, KEY);
        assert_eq!(pins.get("dev_2"), Some(&FINGERPRINT.to_string()));

        // The same key on a later message is accepted without re-pinning.
        let again =
            check_peer_key(&mut pins, "dev_2", KEY, None).expect("a pinned key is accepted");
        assert!(!again.newly_pinned);
        assert_eq!(again.public_key, KEY);
    }

    #[test]
    fn a_changed_peer_key_is_refused() {
        let mut pins = BTreeMap::new();
        check_peer_key(&mut pins, "dev_2", KEY, None).expect("pin the first key");

        let error = check_peer_key(&mut pins, "dev_2", OTHER_KEY, None)
            .expect_err("a different key must be refused");
        assert_eq!(error.code(), PEER_KEY_CHANGED);
        assert!(error.to_string().starts_with("peer_key_changed:"));
        assert_eq!(
            pins.get("dev_2"),
            Some(&FINGERPRINT.to_string()),
            "a refused key must not replace the pin"
        );
        match error {
            PinError::PeerKeyChanged { presented, .. } => {
                assert_eq!(presented, fingerprint(OTHER_KEY))
            }
            other => panic!("unexpected error: {other}"),
        }
    }

    #[test]
    fn a_relay_fingerprint_that_does_not_describe_the_key_is_refused() {
        let mut pins = BTreeMap::new();
        let error = check_peer_key(&mut pins, "dev_2", KEY, Some(&fingerprint(OTHER_KEY)))
            .expect_err("an inconsistent fingerprint is refused");
        assert_eq!(error.code(), PEER_FINGERPRINT_MISMATCH);
        assert!(pins.is_empty(), "nothing may be pinned from a bad frame");
    }

    #[test]
    fn a_pin_written_in_a_different_case_still_matches() {
        let mut pins = BTreeMap::new();
        pins.insert(
            "dev_2".to_string(),
            FINGERPRINT.replace(' ', "").to_uppercase(),
        );
        assert!(check_peer_key(&mut pins, "dev_2", KEY, None).is_ok());
    }

    #[test]
    fn a_message_sealed_to_another_key_is_refused() {
        assert!(check_recipient(KEY, Some(FINGERPRINT)).is_ok());
        assert!(check_recipient(KEY, None).is_ok(), "older relays omit it");
        let error = check_recipient(KEY, Some(&fingerprint(OTHER_KEY)))
            .expect_err("a foreign recipient key is refused");
        assert_eq!(error.code(), RECIPIENT_KEY_MISMATCH);
        assert!(error.to_string().starts_with("recipient_key_mismatch:"));
    }
}
