//! Issuer URL helpers (pure).

use std::time::{SystemTime, UNIX_EPOCH};

/// Strips trailing slashes from the public base URL.
#[must_use]
pub fn normalize_base_url(base: &str) -> &str {
    base.trim().trim_end_matches('/')
}

/// Builds the realm issuer: `{public_base_url}/{realm_id}` (no trailing slash).
#[must_use]
pub fn issuer_url(public_base_url: &str, realm_id: &str) -> String {
    format!("{}/{}", normalize_base_url(public_base_url), realm_id)
}

/// Unix seconds from a [`SystemTime`], or `0` if before the epoch.
#[must_use]
pub fn unix_secs(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_and_issuer() {
        assert_eq!(
            issuer_url("https://idp.example/", "realm_abc"),
            "https://idp.example/realm_abc"
        );
        assert_eq!(
            issuer_url("http://127.0.0.1:8080", "realm_x"),
            "http://127.0.0.1:8080/realm_x"
        );
    }
}
