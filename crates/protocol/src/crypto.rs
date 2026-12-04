//! Optional end-to-end encryption.
//!
//! Airport relays ciphertext verbatim. The scheme is:
//!
//! 1. X25519 between the sender's fresh ephemeral private key and the
//!    recipient's long-term public key.
//! 2. HKDF-SHA256 with the salt `airport-e2ee-v1` and the info string
//!    [`E2EE_ALG`], producing a 32-byte key.
//! 3. AES-256-GCM with a random 12-byte nonce and the associated data
//!    `airport-e2ee-v1|<msgId>|<event>`.
//!
//! Binding the message id and event name as AAD stops a relayed ciphertext from
//! being silently re-labelled or replayed under a different id.
//!
//! Long-term keys identify endpoints; per-message ephemeral keys provide
//! forward secrecy for message contents. Airport only ever sees the ephemeral
//! public key and the nonce, both of which are public.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;

use crate::error::ProtocolError;
use crate::message::Encryption;

/// Algorithm identifier carried in every `enc` header.
pub const E2EE_ALG: &str = "x25519-hkdf-sha256-aes-256-gcm";

/// AES-GCM nonce length.
pub const NONCE_BYTES: usize = 12;

/// X25519 public key length.
pub const PUBLIC_KEY_BYTES: usize = 32;

/// Prefix used for the key-derivation salt and for associated data.
pub const E2EE_CONTEXT: &str = "airport-e2ee-v1";

/// Decode and validate a base64 X25519 public key.
pub fn validate_public_key(value: &str) -> Result<Vec<u8>, ProtocolError> {
    let bytes = B64
        .decode(value)
        .map_err(|_| ProtocolError::Invalid("public key is not valid base64".into()))?;
    if bytes.len() != PUBLIC_KEY_BYTES {
        return Err(ProtocolError::Invalid(format!(
            "public key must be {PUBLIC_KEY_BYTES} bytes"
        )));
    }
    // A low-order/zero key yields an all-zero shared secret. Rust and the SDK
    // both reject it; checking the obvious all-zero case here catches the
    // mistake early without pretending to replace the library's check.
    if bytes.iter().all(|byte| *byte == 0) {
        return Err(ProtocolError::Invalid("public key is not usable".into()));
    }
    Ok(bytes)
}

/// Validate an encryption header and base64 payload shape.
pub fn validate_encryption(enc: &Encryption, payload: &str) -> Result<(), ProtocolError> {
    if enc.alg != E2EE_ALG {
        // `enc.alg` is peer-chosen, so it is never echoed back.
        return Err(ProtocolError::InvalidEncryption(
            "unsupported algorithm".into(),
        ));
    }
    validate_public_key(&enc.epk)
        .map_err(|_| ProtocolError::InvalidEncryption("epk is not a valid public key".into()))?;
    let nonce = B64
        .decode(&enc.nonce)
        .map_err(|_| ProtocolError::InvalidEncryption("nonce is not valid base64".into()))?;
    if nonce.len() != NONCE_BYTES {
        return Err(ProtocolError::InvalidEncryption(format!(
            "nonce must be {NONCE_BYTES} bytes"
        )));
    }
    let ciphertext = B64
        .decode(payload)
        .map_err(|_| ProtocolError::InvalidEncryption("payload is not valid base64".into()))?;
    // AES-GCM appends a 16-byte tag; anything shorter cannot be a ciphertext.
    if ciphertext.len() < 16 {
        return Err(ProtocolError::InvalidEncryption(
            "ciphertext is shorter than an authentication tag".into(),
        ));
    }
    Ok(())
}

/// Associated data for a message. Both ends must build this identically.
pub fn associated_data(msg_id: &str, event: &str) -> Vec<u8> {
    format!("{E2EE_CONTEXT}|{msg_id}|{event}").into_bytes()
}

/// HKDF salt, exposed for SDK parity.
pub fn kdf_salt() -> &'static [u8] {
    E2EE_CONTEXT.as_bytes()
}

/// HKDF info, exposed for SDK parity.
pub fn kdf_info() -> &'static [u8] {
    E2EE_ALG.as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_bad_keys_and_nonces() {
        assert!(validate_public_key("not base64").is_err());
        assert!(validate_public_key(&B64.encode([0u8; 32])).is_err());
        assert!(validate_public_key(&B64.encode([7u8; 31])).is_err());
        assert!(validate_public_key(&B64.encode([7u8; 32])).is_ok());
    }

    /// Build an otherwise-valid encryption header, so a test can break exactly
    /// one field and be sure the reported error belongs to that field.
    fn valid_enc() -> Encryption {
        Encryption {
            alg: E2EE_ALG.into(),
            epk: B64.encode([9u8; PUBLIC_KEY_BYTES]),
            nonce: B64.encode([1u8; NONCE_BYTES]),
            plain_type: None,
        }
    }

    #[test]
    fn rejects_bad_nonce_and_payload_base64() {
        // Sanity: the baseline header and payload are accepted, otherwise the
        // failures below would not prove anything about the branch under test.
        let enc = valid_enc();
        let payload = B64.encode([0u8; 32]);
        assert!(validate_encryption(&enc, &payload).is_ok());

        // Branch 1: the nonce is not base64 at all.
        let mut bad_nonce = valid_enc();
        bad_nonce.nonce = "not base64!!".into();
        assert_eq!(
            validate_encryption(&bad_nonce, &payload),
            Err(ProtocolError::InvalidEncryption(
                "nonce is not valid base64".into()
            ))
        );

        // Branch 2: the nonce decodes but is not 12 bytes.
        for length in [0usize, NONCE_BYTES - 1, NONCE_BYTES + 1] {
            let mut short_nonce = valid_enc();
            short_nonce.nonce = B64.encode(vec![1u8; length]);
            let error = validate_encryption(&short_nonce, &payload)
                .expect_err("a nonce of the wrong length is rejected");
            assert_eq!(
                error,
                ProtocolError::InvalidEncryption("nonce must be 12 bytes".into())
            );
            assert_eq!(
                error.to_string(),
                "invalid encryption header: nonce must be 12 bytes"
            );
        }

        // Branch 3: the payload is not base64. The header is valid here, so
        // this can only fail on the payload decode.
        let error = validate_encryption(&valid_enc(), "not base64!!")
            .expect_err("a non-base64 payload is rejected");
        assert_eq!(
            error,
            ProtocolError::InvalidEncryption("payload is not valid base64".into())
        );
        assert_eq!(
            error.to_string(),
            "invalid encryption header: payload is not valid base64"
        );

        // A payload that decodes but cannot carry a GCM tag is a separate,
        // also-unreached branch.
        assert_eq!(
            validate_encryption(&valid_enc(), &B64.encode([0u8; 15])),
            Err(ProtocolError::InvalidEncryption(
                "ciphertext is shorter than an authentication tag".into()
            ))
        );
    }

    #[test]
    fn nonce_and_payload_errors_never_echo_the_peer_supplied_text() {
        // Peer-controlled inputs are the algorithm name, the ephemeral key, the
        // nonce, and the payload. None of them may appear in a rendered error.
        // `*` is outside the base64 alphabet, so the nonce is genuinely
        // undecodable and this exercises the "nonce is not valid base64" branch
        // (a bare `"NONCE"` repeat decodes and hits the length branch instead).
        let secret_nonce = "NONCE*".repeat(100);
        let mut enc = valid_enc();
        enc.nonce = secret_nonce.clone();
        let error = validate_encryption(&enc, &B64.encode([0u8; 32]))
            .expect_err("an undecodable nonce is rejected");
        assert_eq!(
            error,
            ProtocolError::InvalidEncryption("nonce is not valid base64".into())
        );
        let rendered = error.to_string();
        assert!(
            rendered.len() < 100,
            "error message is {} bytes: {rendered}",
            rendered.len()
        );
        assert!(!rendered.contains("NONCE"), "peer text echoed: {rendered}");

        // `*` is outside the base64 alphabet, so this is genuinely undecodable
        // while still containing a recognisable marker string.
        let secret_payload = "PAYLOAD*".repeat(100);
        let error = validate_encryption(&valid_enc(), &secret_payload)
            .expect_err("an undecodable payload is rejected");
        let rendered = error.to_string();
        assert!(
            rendered.len() < 100,
            "error message is {} bytes: {rendered}",
            rendered.len()
        );
        assert!(
            !rendered.contains("PAYLOAD"),
            "peer text echoed: {rendered}"
        );

        // The wrong-length nonce message is formatted from a constant, not from
        // the peer's value, so a very long nonce cannot lengthen it.
        let mut long_nonce = valid_enc();
        long_nonce.nonce = B64.encode(vec![1u8; 4096]);
        let rendered = validate_encryption(&long_nonce, &B64.encode([0u8; 32]))
            .expect_err("an oversized nonce is rejected")
            .to_string();
        assert_eq!(
            rendered,
            "invalid encryption header: nonce must be 12 bytes"
        );
    }

    #[test]
    fn rejects_wrong_algorithm_and_short_ciphertext() {
        let mut enc = Encryption {
            alg: "rot13".into(),
            epk: B64.encode([9u8; 32]),
            nonce: B64.encode([1u8; NONCE_BYTES]),
            plain_type: None,
        };
        assert!(validate_encryption(&enc, &B64.encode([0u8; 32])).is_err());
        enc.alg = E2EE_ALG.into();
        assert!(validate_encryption(&enc, &B64.encode([0u8; 8])).is_err());
        assert!(validate_encryption(&enc, &B64.encode([0u8; 32])).is_ok());
    }

    #[test]
    fn algorithm_errors_never_echo_the_peer_chosen_name() {
        let enc = Encryption {
            alg: "A".repeat(512),
            epk: B64.encode([9u8; 32]),
            nonce: B64.encode([1u8; NONCE_BYTES]),
            plain_type: None,
        };
        let error = validate_encryption(&enc, &B64.encode([0u8; 32]))
            .expect_err("an unknown algorithm is rejected");
        let rendered = error.to_string();
        assert!(
            rendered.len() < 100,
            "error message is {} bytes: {rendered}",
            rendered.len()
        );
        assert!(!rendered.contains("AAAA"), "peer text echoed: {rendered}");
    }

    #[test]
    fn associated_data_binds_id_and_event() {
        assert_eq!(
            associated_data("m1", "chat.send"),
            b"airport-e2ee-v1|m1|chat.send".to_vec()
        );
    }
}
