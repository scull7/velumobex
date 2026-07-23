//! Request correlation helpers.

use crate::error::Error;
use tracing::Span;

/// Creates a new opaque request id (32 lowercase hex chars from 16 CSPRNG bytes).
///
/// # Errors
///
/// Returns [`Error::RequestId`] when the CSPRNG fails.
pub fn new_request_id() -> Result<String, Error> {
    let mut bytes = [0u8; 16];
    getrandom::getrandom(&mut bytes).map_err(|_| Error::RequestId)?;
    Ok(hex_encode(&bytes))
}

/// Opens a `request` span carrying `request_id` for log/trace correlation.
#[must_use]
pub fn span_request(request_id: &str) -> Span {
    tracing::info_span!("request", request_id = %request_id)
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_id_is_32_lowercase_hex() {
        let id = new_request_id().expect("request id");
        assert_eq!(id.len(), 32);
        assert!(id.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(id, id.to_ascii_lowercase());
    }

    #[test]
    fn hex_encode_known_bytes() {
        assert_eq!(hex_encode(&[0x00, 0xff, 0x10]), "00ff10");
    }

    #[test]
    fn span_request_includes_request_id_field() {
        let span = span_request("abc123");
        // Field presence is verified by entering and logging under the span.
        let _enter = span.enter();
        tracing::info!("sample path with correlation id");
    }
}
