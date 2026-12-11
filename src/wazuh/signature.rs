// SPDX-License-Identifier: Apache-2.0

use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::fmt;
use subtle::ConstantTimeEq;
use thiserror::Error;

type HmacSha256 = Hmac<Sha256>;

const SHA256_PREFIX: &str = "sha256=";
const DIGEST_BYTE_LEN: usize = 32;
const DIGEST_HEX_LEN: usize = DIGEST_BYTE_LEN * 2;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SignatureError {
    #[error("HMAC signing secret must not be empty")]
    EmptySecret,
    #[error("missing or empty X-Wazuh-Signature header")]
    MissingHeader,
    #[error("malformed X-Wazuh-Signature header format")]
    MalformedHeader,
    #[error("invalid hexadecimal encoding in signature header")]
    InvalidHex,
    #[error("webhook HMAC-SHA256 signature verification failed")]
    SignatureMismatch,
}

/// Verifies Wazuh webhook payloads using constant-time HMAC-SHA256 with optional key rotation.
#[derive(Clone)]
pub struct HmacVerifier {
    primary_secret: Vec<u8>,
    secondary_secret: Option<Vec<u8>>,
}

impl fmt::Debug for HmacVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HmacVerifier")
            .field("primary_secret", &"[REDACTED]")
            .field(
                "secondary_secret",
                &self.secondary_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl HmacVerifier {
    /// Creates a verifier with a mandatory primary secret and an optional secondary rotation secret.
    ///
    /// # Errors
    ///
    /// Returns [`SignatureError::EmptySecret`] if `primary_secret` is empty or `secondary_secret` is `Some` with an empty slice.
    pub fn new(
        primary_secret: impl Into<Vec<u8>>,
        secondary_secret: Option<Vec<u8>>,
    ) -> Result<Self, SignatureError> {
        let primary = primary_secret.into();
        if primary.is_empty() {
            return Err(SignatureError::EmptySecret);
        }

        let secondary = match secondary_secret {
            Some(sec) if sec.is_empty() => return Err(SignatureError::EmptySecret),
            other => other,
        };

        Ok(Self {
            primary_secret: primary,
            secondary_secret: secondary,
        })
    }

    /// Computes a formatted `sha256=<hex>` signature for a raw payload using the primary secret.
    #[must_use]
    pub fn sign(&self, payload: &[u8]) -> String {
        let digest = compute_hmac(&self.primary_secret, payload);
        format!("{SHA256_PREFIX}{}", hex::encode(digest))
    }

    /// Verifies `header_value` against `payload` in constant time across configured secrets.
    ///
    /// # Errors
    ///
    /// Returns [`SignatureError::MissingHeader`] if the header is blank,
    /// [`SignatureError::MalformedHeader`] if its format or digest length is invalid,
    /// [`SignatureError::InvalidHex`] if the digest is not valid hexadecimal, or
    /// [`SignatureError::SignatureMismatch`] if neither the primary nor secondary key matches.
    pub fn verify(&self, header_value: &str, payload: &[u8]) -> Result<(), SignatureError> {
        let expected = parse_signature_header(header_value)?;

        let primary_digest = compute_hmac(&self.primary_secret, payload);
        let mut matched = primary_digest.ct_eq(&expected);

        if let Some(secondary) = &self.secondary_secret {
            let secondary_digest = compute_hmac(secondary, payload);
            matched |= secondary_digest.ct_eq(&expected);
        }

        if bool::from(matched) {
            Ok(())
        } else {
            Err(SignatureError::SignatureMismatch)
        }
    }
}

fn compute_hmac(secret: &[u8], payload: &[u8]) -> [u8; DIGEST_BYTE_LEN] {
    // HMAC-SHA256 accepts keys of any byte length.
    let Ok(mut mac) = HmacSha256::new_from_slice(secret) else {
        unreachable!("HMAC-SHA256 accepts keys of arbitrary length");
    };
    mac.update(payload);
    mac.finalize().into_bytes().into()
}

fn parse_signature_header(raw_header: &str) -> Result<[u8; DIGEST_BYTE_LEN], SignatureError> {
    let trimmed = raw_header.trim();
    if trimmed.is_empty() {
        return Err(SignatureError::MissingHeader);
    }

    let hex_part = if trimmed.len() > SHA256_PREFIX.len()
        && trimmed[..SHA256_PREFIX.len()].eq_ignore_ascii_case(SHA256_PREFIX)
    {
        &trimmed[SHA256_PREFIX.len()..]
    } else if trimmed.contains('=') {
        return Err(SignatureError::MalformedHeader);
    } else {
        trimmed
    };

    if hex_part.len() != DIGEST_HEX_LEN {
        return Err(SignatureError::MalformedHeader);
    }

    let mut decoded = [0_u8; DIGEST_BYTE_LEN];
    hex::decode_to_slice(hex_part, &mut decoded).map_err(|_| SignatureError::InvalidHex)?;
    Ok(decoded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error;

    #[test]
    fn verifies_valid_prefixed_and_unprefixed_signatures() -> Result<(), Box<dyn Error>> {
        let verifier = HmacVerifier::new(b"super-secret-signing-key", None)?;
        let payload = br#"{"id":"1733870000.1","rule":{"id":"5712","level":10}}"#;

        let prefixed = verifier.sign(payload);
        assert!(prefixed.starts_with("sha256="));
        verifier.verify(&prefixed, payload)?;

        let bare_hex = prefixed.trim_start_matches("sha256=");
        verifier.verify(bare_hex, payload)?;
        verifier.verify(
            &format!("SHA256={}", bare_hex.to_ascii_uppercase()),
            payload,
        )?;
        Ok(())
    }

    #[test]
    fn supports_primary_and_secondary_secret_rotation() -> Result<(), Box<dyn Error>> {
        let old_signer = HmacVerifier::new(b"legacy-key-v1", None)?;
        let rotated_verifier =
            HmacVerifier::new(b"current-key-v2", Some(b"legacy-key-v1".to_vec()))?;

        let payload = br#"{"rule":{"id":"100002","level":14}}"#;
        let legacy_sig = old_signer.sign(payload);
        let current_sig = rotated_verifier.sign(payload);

        rotated_verifier.verify(&legacy_sig, payload)?;
        rotated_verifier.verify(&current_sig, payload)?;
        Ok(())
    }

    #[test]
    fn rejects_tampered_payload_or_digest() -> Result<(), Box<dyn Error>> {
        let verifier = HmacVerifier::new(b"super-secret-signing-key", None)?;
        let payload = br#"{"rule":{"id":"5712","level":10}}"#;
        let tampered_payload = br#"{"rule":{"id":"5712","level":15}}"#;

        let valid_sig = verifier.sign(payload);
        assert_eq!(
            verifier.verify(&valid_sig, tampered_payload),
            Err(SignatureError::SignatureMismatch)
        );

        let mut altered_sig = valid_sig.clone();
        let last = altered_sig.pop().unwrap_or('0');
        altered_sig.push(if last == '0' { '1' } else { '0' });
        assert_eq!(
            verifier.verify(&altered_sig, payload),
            Err(SignatureError::SignatureMismatch)
        );
        Ok(())
    }

    #[test]
    fn rejects_empty_truncated_or_malformed_headers() -> Result<(), Box<dyn Error>> {
        let verifier = HmacVerifier::new(b"super-secret-signing-key", None)?;
        let payload = br#"{"test":true}"#;

        assert_eq!(
            verifier.verify("   ", payload),
            Err(SignatureError::MissingHeader)
        );
        assert_eq!(
            verifier.verify("sha256=abcd", payload),
            Err(SignatureError::MalformedHeader)
        );
        assert_eq!(
            verifier.verify("md5=0123456789abcdef0123456789abcdef", payload),
            Err(SignatureError::MalformedHeader)
        );

        let non_hex = format!("sha256={}", "z".repeat(64));
        assert_eq!(
            verifier.verify(&non_hex, payload),
            Err(SignatureError::InvalidHex)
        );
        assert_eq!(
            HmacVerifier::new(b"", None).unwrap_err(),
            SignatureError::EmptySecret
        );
        assert_eq!(
            HmacVerifier::new(b"valid", Some(Vec::new())).unwrap_err(),
            SignatureError::EmptySecret
        );
        Ok(())
    }
}
