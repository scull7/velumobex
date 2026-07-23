//! Core domain types and pure calculations for Velumobex.

pub mod entities;
pub mod error;
pub mod event;
pub mod id;
pub mod time;

pub use entities::{
    AuthCode, Client, Credential, Realm, RefreshToken, Session, SigningKeyMeta, SigningKeyRecord,
    User,
};
pub use error::IdError;
pub use event::{
    Actor, EventKind, EventPayload, EventRecord, NewEvent, UnknownEventKind,
};
pub use id::{
    is_alphabet_char, parse_prefixed, ClientId, EvtId, KeyId, RealmId, SessId, VoidId, ALPHABET,
    BODY_LEN,
};
pub use time::{Clock, FakeClock, SystemClock};
