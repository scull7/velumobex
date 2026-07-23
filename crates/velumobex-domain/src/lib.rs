//! Core domain types and pure calculations for Velumobex.

pub mod entities;
pub mod error;
pub mod id;
pub mod time;

pub use entities::{Client, Credential, Realm, Session, SigningKeyMeta, User};
pub use error::IdError;
pub use id::{
    is_alphabet_char, parse_prefixed, ClientId, EvtId, KeyId, RealmId, SessId, VoidId, ALPHABET,
    BODY_LEN,
};
