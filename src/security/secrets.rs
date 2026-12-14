//! Cryptographically secure secret generation and comparison helpers.

use crate::errors::{AuralixError, Result};

/// Alphabet for generated passwords (no visually ambiguous characters).
pub const PASSWORD_ALPHABET: &[u8] =
    b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^*-_=+";

/// Alphabet for tokens (URL-safe).
pub const TOKEN_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";

/// Generate a cryptographically secure random password.
///
/// Guarantees at least one upper-case, one lower-case and one digit.
pub fn generate_password(len: usize) -> Result<String> {
    if !(8..=128).contains(&len) {
        return Err(AuralixError::validation("password length must be 8-128"));
    }
    let bytes = random_bytes(len)?;
    let mut out = String::with_capacity(len);
    for b in bytes {
        out.push(PASSWORD_ALPHABET[(b as usize) % PASSWORD_ALPHABET.len()] as char);
    }
    // Ensure complexity classes are present by fixing three positions.
    let bytes2 = random_bytes(3)?;
    let b = out.as_bytes();
    let mut chars: Vec<char> = b.iter().map(|&c| c as char).collect();
    chars[0] = (b'A' + (bytes2[0] % 24)) as char;
    chars[1] = (b'a' + (bytes2[1] % 24)) as char;
    chars[2] = (b'2' + (bytes2[2] % 8)) as char;
    Ok(chars.into_iter().collect())
}

/// Generate a cryptographically secure URL-safe token.
pub fn generate_token(len: usize) -> Result<String> {
    if !(8..=128).contains(&len) {
        return Err(AuralixError::validation("token length must be 8-128"));
    }
    let bytes = random_bytes(len)?;
    Ok(bytes
        .iter()
        .map(|&b| TOKEN_ALPHABET[(b as usize) % TOKEN_ALPHABET.len()] as char)
        .collect())
}

/// Fill a buffer with cryptographically secure random bytes.
pub fn random_bytes(len: usize) -> Result<Vec<u8>> {
    let mut buf = vec![0u8; len];
    getrandom::fill(&mut buf).map_err(|e| AuralixError::User(format!("rng failure: {e}")))?;
    Ok(buf)
}

/// Constant-time string equality for API keys.
///
/// Lengths are leaked (unavoidable without leaking more), contents are not.
pub fn constant_time_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Hex-encode bytes (for fingerprints and digests).
pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passwords_meet_complexity() {
        for _ in 0..50 {
            let pw = generate_password(16).unwrap();
            assert_eq!(pw.len(), 16);
            assert!(pw.chars().any(|c| c.is_ascii_uppercase()));
            assert!(pw.chars().any(|c| c.is_ascii_lowercase()));
            assert!(pw.chars().any(|c| c.is_ascii_digit()));
        }
    }

    #[test]
    fn passwords_are_random() {
        let a = generate_password(20).unwrap();
        let b = generate_password(20).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn tokens_are_alnum() {
        let t = generate_token(24).unwrap();
        assert_eq!(t.len(), 24);
        assert!(t.chars().all(|c| c.is_ascii_alphanumeric()));
    }

    #[test]
    fn length_bounds() {
        assert!(generate_password(4).is_err());
        assert!(generate_token(999).is_err());
    }

    #[test]
    fn constant_time_compare() {
        assert!(constant_time_eq("key-abc", "key-abc"));
        assert!(!constant_time_eq("key-abc", "key-abd"));
        assert!(!constant_time_eq("key-abc", "key-ab"));
    }

    #[test]
    fn hex_works() {
        assert_eq!(hex_encode(&[0xde, 0xad]), "dead");
    }
}
