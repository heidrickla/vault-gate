//! Random identifiers and names.

use rand::RngCore;

/// 16 lowercase hex characters (64 random bits): request ids.
pub fn request_id() -> String {
    random_hex(8)
}

/// 32 lowercase hex characters (128 random bits): nonces and one-time tokens.
pub fn nonce() -> String {
    random_hex(16)
}

pub fn random_hex(bytes: usize) -> String {
    let mut b = vec![0u8; bytes];
    rand::rng().fill_bytes(&mut b);
    hex::encode(b)
}

pub fn is_request_id(s: &str) -> bool {
    s.len() == 16 && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

/// Names of approvers, clients, operations, policies: 1 to 64 of `[A-Za-z0-9._-]`, not starting
/// with `.` or `-`.
pub fn is_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && !s.starts_with(['.', '-'])
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_and_names() {
        let id = request_id();
        assert!(is_request_id(&id));
        assert!(!is_request_id("0123456789abcdeF"));
        assert_eq!(nonce().len(), 32);
        assert!(is_name("secret.get"));
        assert!(is_name("ci-runner_1"));
        assert!(!is_name(""));
        assert!(!is_name("-x"));
        assert!(!is_name("a/b"));
        assert!(!is_name(&"a".repeat(65)));
    }
}
