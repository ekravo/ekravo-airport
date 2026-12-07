//! Public-key fingerprints.
//!
//! A fingerprint is `SHA-256(publicKey)` over the base64 public-key string
//! exactly as it appears on the wire (`hello.publicKey`, `devices[].publicKey`),
//! rendered as lowercase hex and grouped in fours:
//!
//! ```text
//! ebba d97f 4787 55d9 0c8f 34be c044 44dc 8b00 25d5 fc09 ed35 23aa 5d17 e605 9d86
//! ```
//!
//! Hashing the encoded string rather than the decoded bytes is deliberate: every
//! participant already holds that exact string, so the Rust server, the device
//! CLI, and the TypeScript SDK derive the same value without a base64 round trip
//! or a canonical-encoding rule. The base64 decoder both sides use rejects
//! non-canonical padding, so a 32-byte key has exactly one accepted encoding.
//!
//! The relay only *displays* fingerprints. Trust is decided by the pins the
//! endpoints keep locally (see `docs/security.md`); a fingerprint supplied by
//! the relay is never authoritative.

use std::fmt::Write as _;

use sha2::{Digest, Sha256};

/// Hex characters per group.
const GROUP: usize = 4;

/// Fingerprint of a base64 public key, grouped in fours.
pub fn public_key_fingerprint(public_key: &str) -> String {
    let digest = Sha256::digest(public_key.as_bytes());
    let mut hex = String::with_capacity(64);
    for byte in digest {
        let _ = write!(hex, "{byte:02x}");
    }
    group(&hex)
}

/// Render a hex digest as lowercase groups of four separated by one space.
fn group(hex: &str) -> String {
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
///
/// A pin may have been typed in by a human or stored by an older client, so the
/// comparison normalises both sides instead of demanding the exact rendering.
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A 32-byte key of `0x07` bytes, standard base64. The expected digest was
    /// computed independently (Python `hashlib.sha256`), and the TypeScript SDK
    /// asserts the same constant, so the three implementations cannot drift.
    const KEY: &str = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=";
    const FINGERPRINT: &str =
        "ebba d97f 4787 55d9 0c8f 34be c044 44dc 8b00 25d5 fc09 ed35 23aa 5d17 e605 9d86";

    #[test]
    fn a_fingerprint_is_stable_across_derivations() {
        assert_eq!(public_key_fingerprint(KEY), FINGERPRINT);
        // Deriving twice must not depend on any hidden state.
        assert_eq!(public_key_fingerprint(KEY), public_key_fingerprint(KEY));
    }

    #[test]
    fn a_fingerprint_is_lowercase_hex_grouped_in_fours() {
        let fingerprint = public_key_fingerprint(KEY);
        let groups: Vec<&str> = fingerprint.split(' ').collect();
        assert_eq!(groups.len(), 16, "64 hex characters in groups of four");
        for group in groups {
            assert_eq!(group.len(), 4);
            assert!(
                group
                    .chars()
                    .all(|character| character.is_ascii_digit()
                        || ('a'..='f').contains(&character)),
                "not lowercase hex: {group}"
            );
        }
        assert_eq!(fingerprint.replace(' ', "").len(), 64);
    }

    #[test]
    fn a_different_key_has_a_different_fingerprint() {
        let other = "CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk=";
        assert_ne!(
            public_key_fingerprint(KEY),
            public_key_fingerprint(other),
            "two keys must never share a fingerprint"
        );
    }

    #[test]
    fn pins_compare_ignoring_case_and_whitespace() {
        assert!(fingerprints_match(FINGERPRINT, FINGERPRINT));
        assert!(fingerprints_match(
            &FINGERPRINT.replace(' ', "").to_uppercase(),
            FINGERPRINT
        ));
        assert!(!fingerprints_match(FINGERPRINT, ""));
        assert!(!fingerprints_match("", ""));
        assert!(!fingerprints_match(
            FINGERPRINT,
            "ebba d97f 4787 55d9 0c8f 34be c044 44dc 8b00 25d5 fc09 ed35 23aa 5d17 e605 9d87"
        ));
    }
}
