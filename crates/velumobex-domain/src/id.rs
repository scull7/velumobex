//! Prefixed nanoID public identifiers.
//!
//! Wire form is `{prefix}{body}` where `prefix` includes the trailing underscore
//! and `body` is exactly [`BODY_LEN`] characters from [`ALPHABET`].

use crate::error::IdError;
use std::fmt::{Debug, Display, Formatter, Result as FmtResult};
use std::str::FromStr;

/// Fixed alphabet for ID bodies (no `I`, `O`, or `l`).
pub const ALPHABET: &[u8] = b"0123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// Body length excluding the type prefix.
pub const BODY_LEN: usize = 24;

const ALPHABET_LEN: usize = ALPHABET.len();
/// Largest multiple of [`ALPHABET_LEN`] that fits in a `u8` range for rejection sampling.
const REJECT_THRESHOLD: u8 = ((u8::MAX as usize + 1) / ALPHABET_LEN * ALPHABET_LEN) as u8;

/// Returns `true` when `c` is in the fixed ID body alphabet.
#[must_use]
pub fn is_alphabet_char(c: char) -> bool {
    c.is_ascii() && alphabet_index(c as u8).is_some()
}

fn alphabet_index(byte: u8) -> Option<usize> {
    ALPHABET.iter().position(|&b| b == byte)
}

/// Pure validation of a wire-form id against an expected prefix.
///
/// On success returns the full validated string (prefix + body).
pub fn parse_prefixed(raw: &str, expected_prefix: &'static str) -> Result<String, IdError> {
    if raw.is_empty() {
        return Err(IdError::Empty);
    }

    let body = raw
        .strip_prefix(expected_prefix)
        .ok_or_else(|| IdError::WrongPrefix {
            expected: expected_prefix,
            got: observed_prefix(raw),
        })?;

    validate_body(body)?;
    Ok(raw.to_owned())
}

fn observed_prefix(raw: &str) -> String {
    match raw.find('_') {
        Some(idx) => raw[..=idx].to_owned(),
        None => raw.to_owned(),
    }
}

fn validate_body(body: &str) -> Result<(), IdError> {
    if body.len() != BODY_LEN {
        return Err(IdError::InvalidLength {
            expected: BODY_LEN,
            got: body.len(),
        });
    }

    body.chars()
        .find(|c| !is_alphabet_char(*c))
        .map_or(Ok(()), |c| Err(IdError::InvalidCharacter(c)))
}

/// Builds a random body of [`BODY_LEN`] alphabet characters (CSPRNG).
fn random_body() -> Result<String, IdError> {
    let mut out = String::with_capacity(BODY_LEN);
    while out.len() < BODY_LEN {
        let mut buf = [0u8; 32];
        getrandom::getrandom(&mut buf).map_err(|_| IdError::Random)?;
        for byte in buf {
            if out.len() == BODY_LEN {
                break;
            }
            if byte >= REJECT_THRESHOLD {
                continue;
            }
            let idx = (byte as usize) % ALPHABET_LEN;
            // SAFETY: idx < ALPHABET_LEN and ALPHABET is ASCII.
            out.push(ALPHABET[idx] as char);
        }
    }
    Ok(out)
}

fn generate_prefixed(prefix: &'static str) -> Result<String, IdError> {
    let body = random_body()?;
    let mut wire = String::with_capacity(prefix.len() + BODY_LEN);
    wire.push_str(prefix);
    wire.push_str(&body);
    Ok(wire)
}

macro_rules! define_id {
    ($(#[$meta:meta])* $name:ident, $prefix:literal) => {
        $(#[$meta])*
        #[derive(Clone, PartialEq, Eq, Hash)]
        pub struct $name(String);

        impl $name {
            /// Wire prefix including the trailing underscore.
            pub const PREFIX: &'static str = $prefix;

            /// Generates a new cryptographically random id.
            ///
            /// # Errors
            ///
            /// Returns [`IdError::Random`] when the CSPRNG fails.
            pub fn generate() -> Result<Self, IdError> {
                generate_prefixed(Self::PREFIX).map(Self)
            }

            /// Borrows the wire-form string.
            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl FromStr for $name {
            type Err = IdError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                parse_prefixed(s, Self::PREFIX).map(Self)
            }
        }

        impl Display for $name {
            fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
                f.write_str(&self.0)
            }
        }

        impl Debug for $name {
            fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
                f.debug_tuple(stringify!($name)).field(&self.0).finish()
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }
    };
}

define_id!(
    /// Opaque public identifier for a [`crate::entities::Realm`].
    RealmId,
    "realm_"
);
define_id!(
    /// Opaque public identifier for a [`crate::entities::User`] (token `sub`).
    VoidId,
    "void_"
);
define_id!(
    /// Opaque public identifier for a [`crate::entities::Client`].
    ClientId,
    "client_"
);
define_id!(
    /// Opaque public identifier for a [`crate::entities::Session`].
    SessId,
    "sess_"
);
define_id!(
    /// Opaque public identifier for a domain event.
    EvtId,
    "evt_"
);
define_id!(
    /// Opaque public identifier for a [`crate::entities::SigningKeyMeta`].
    KeyId,
    "key_"
);

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_round_trip<T>()
    where
        T: FromStr<Err = IdError> + Display + AsRef<str>,
        T: GenerateId,
    {
        let id = T::generate().expect("generate");
        let wire = id.to_string();
        assert!(wire.starts_with(T::PREFIX));
        assert_eq!(wire.len(), T::PREFIX.len() + BODY_LEN);

        let body = &wire[T::PREFIX.len()..];
        assert_eq!(body.len(), BODY_LEN);
        assert!(body.chars().all(is_alphabet_char));

        let parsed = T::from_str(&wire).expect("parse");
        assert_eq!(parsed.as_ref(), wire);
    }

    /// Local test helper so the macro types share one round-trip path.
    trait GenerateId: Sized {
        const PREFIX: &'static str;
        fn generate() -> Result<Self, IdError>;
    }

    macro_rules! impl_generate_id {
        ($($t:ty),+ $(,)?) => {
            $(impl GenerateId for $t {
                const PREFIX: &'static str = <$t>::PREFIX;
                fn generate() -> Result<Self, IdError> {
                    <$t>::generate()
                }
            })+
        };
    }

    impl_generate_id!(RealmId, VoidId, ClientId, SessId, EvtId, KeyId);

    #[test]
    fn alphabet_matches_locked_scheme() {
        assert_eq!(ALPHABET.len(), ALPHABET_LEN);
        assert_eq!(
            std::str::from_utf8(ALPHABET).expect("utf8"),
            "0123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
        );
        // Excluded lookalikes: I, O, l
        assert!(!ALPHABET.contains(&b'I'));
        assert!(!ALPHABET.contains(&b'O'));
        assert!(!ALPHABET.contains(&b'l'));
    }

    #[test]
    fn round_trip_realm() {
        assert_round_trip::<RealmId>();
    }

    #[test]
    fn round_trip_void() {
        assert_round_trip::<VoidId>();
    }

    #[test]
    fn round_trip_client() {
        assert_round_trip::<ClientId>();
    }

    #[test]
    fn round_trip_sess() {
        assert_round_trip::<SessId>();
    }

    #[test]
    fn round_trip_evt() {
        assert_round_trip::<EvtId>();
    }

    #[test]
    fn round_trip_key() {
        assert_round_trip::<KeyId>();
    }

    #[test]
    fn reject_empty() {
        assert_eq!(VoidId::from_str(""), Err(IdError::Empty));
    }

    #[test]
    fn reject_wrong_prefix() {
        let body = "0".repeat(BODY_LEN);
        let raw = format!("realm_{body}");
        let err = VoidId::from_str(&raw).expect_err("wrong prefix");
        assert_eq!(
            err,
            IdError::WrongPrefix {
                expected: "void_",
                got: "realm_".to_owned(),
            }
        );
    }

    #[test]
    fn reject_missing_underscore_prefix() {
        let raw = format!("void{}", "0".repeat(BODY_LEN));
        let err = VoidId::from_str(&raw).expect_err("missing underscore");
        assert!(matches!(err, IdError::WrongPrefix { .. }));
    }

    #[test]
    fn reject_wrong_length_short() {
        let raw = format!("void_{}", "0".repeat(BODY_LEN - 1));
        assert_eq!(
            VoidId::from_str(&raw),
            Err(IdError::InvalidLength {
                expected: BODY_LEN,
                got: BODY_LEN - 1,
            })
        );
    }

    #[test]
    fn reject_wrong_length_long() {
        let raw = format!("void_{}", "0".repeat(BODY_LEN + 1));
        assert_eq!(
            VoidId::from_str(&raw),
            Err(IdError::InvalidLength {
                expected: BODY_LEN,
                got: BODY_LEN + 1,
            })
        );
    }

    #[test]
    fn reject_bad_char_in_body() {
        let mut body = "0".repeat(BODY_LEN);
        body.replace_range(0..1, "I"); // 'I' excluded from alphabet
        let raw = format!("void_{body}");
        assert_eq!(VoidId::from_str(&raw), Err(IdError::InvalidCharacter('I')));
    }

    #[test]
    fn reject_bad_ascii_symbol_in_body() {
        let body = format!("{}!", "0".repeat(BODY_LEN - 1));
        let raw = format!("void_{body}");
        assert_eq!(VoidId::from_str(&raw), Err(IdError::InvalidCharacter('!')));
    }

    #[test]
    fn generated_body_uses_only_alphabet() {
        for _ in 0..32 {
            let id = RealmId::generate().expect("generate");
            let body = &id.as_str()[RealmId::PREFIX.len()..];
            assert!(body.bytes().all(|b| alphabet_index(b).is_some()));
        }
    }

    #[test]
    fn display_and_as_ref_match_wire_form() {
        let id = ClientId::generate().expect("generate");
        assert_eq!(id.as_str(), id.as_ref());
        assert_eq!(id.as_str(), id.to_string());
    }
}
