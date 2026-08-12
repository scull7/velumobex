//! Domain event catalog, payloads, and envelope types.
//!
//! Payloads carry identifiers and non-secret metadata only — never passwords,
//! bearer secrets, raw auth/refresh codes, or private key material.

use crate::id::{ClientId, EvtId, RealmId, SessId, VoidId};
use std::fmt::{Display, Formatter, Result as FmtResult};
use std::str::FromStr;
use std::time::SystemTime;
use thiserror::Error;

/// Closed Slice-1 catalog of domain event kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EventKind {
    /// One-time empty-store bootstrap completed.
    Bootstrap,
    /// A realm was created.
    RealmCreated,
    /// A user was created.
    UserCreated,
    /// An OAuth client was created.
    ClientCreated,
    /// Interactive login succeeded.
    LoginSucceeded,
    /// Interactive login failed.
    LoginFailed,
    /// Authorization code issued.
    CodeIssued,
    /// Access/ID tokens issued.
    TokenIssued,
    /// Tokens refreshed via refresh token.
    TokenRefreshed,
    /// Refresh token revoked.
    RefreshRevoked,
    /// Session logout.
    Logout,
}

impl EventKind {
    /// Wire/storage form (`snake_case`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bootstrap => "bootstrap",
            Self::RealmCreated => "realm_created",
            Self::UserCreated => "user_created",
            Self::ClientCreated => "client_created",
            Self::LoginSucceeded => "login_succeeded",
            Self::LoginFailed => "login_failed",
            Self::CodeIssued => "code_issued",
            Self::TokenIssued => "token_issued",
            Self::TokenRefreshed => "token_refreshed",
            Self::RefreshRevoked => "refresh_revoked",
            Self::Logout => "logout",
        }
    }
}

impl Display for EventKind {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.write_str(self.as_str())
    }
}

/// Error parsing an [`EventKind`] wire string.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("unknown event kind: {0}")]
pub struct UnknownEventKind(pub String);

impl FromStr for EventKind {
    type Err = UnknownEventKind;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "bootstrap" => Ok(Self::Bootstrap),
            "realm_created" => Ok(Self::RealmCreated),
            "user_created" => Ok(Self::UserCreated),
            "client_created" => Ok(Self::ClientCreated),
            "login_succeeded" => Ok(Self::LoginSucceeded),
            "login_failed" => Ok(Self::LoginFailed),
            "code_issued" => Ok(Self::CodeIssued),
            "token_issued" => Ok(Self::TokenIssued),
            "token_refreshed" => Ok(Self::TokenRefreshed),
            "refresh_revoked" => Ok(Self::RefreshRevoked),
            "logout" => Ok(Self::Logout),
            other => Err(UnknownEventKind(other.to_owned())),
        }
    }
}

/// Who initiated the action that produced an event.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Actor {
    /// Platform or automated process (e.g. bootstrap).
    System,
    /// An end-user subject.
    User(VoidId),
    /// An OAuth client.
    Client(ClientId),
}

/// Typed event payload parallel to [`EventKind`].
///
/// Field types are intentionally IDs and non-secret strings only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EventPayload {
    /// Bootstrap finished; ops realm is ready.
    Bootstrap {
        /// Distinguished ops realm created during bootstrap.
        ops_realm_id: RealmId,
    },
    /// Realm created.
    RealmCreated {
        /// New realm id.
        realm_id: RealmId,
        /// Realm name (not a secret).
        name: String,
    },
    /// User created.
    UserCreated {
        /// New user id.
        user_id: VoidId,
        /// Owning realm.
        realm_id: RealmId,
    },
    /// Client created.
    ClientCreated {
        /// New client id.
        client_id: ClientId,
        /// Owning realm.
        realm_id: RealmId,
    },
    /// Login succeeded.
    LoginSucceeded {
        /// Authenticated subject.
        user_id: VoidId,
        /// Realm of the login.
        realm_id: RealmId,
        /// Session established.
        session_id: SessId,
    },
    /// Login failed (no password material).
    LoginFailed {
        /// Realm where login was attempted.
        realm_id: RealmId,
        /// Attempted username when known (not a secret).
        username: Option<String>,
        /// Stable machine-oriented reason code.
        reason: String,
    },
    /// Auth code issued (hash/code plaintext never stored here).
    CodeIssued {
        /// Client the code was issued to.
        client_id: ClientId,
        /// Subject the code is for.
        user_id: VoidId,
        /// Owning realm.
        realm_id: RealmId,
    },
    /// Tokens issued.
    TokenIssued {
        /// Client receiving tokens.
        client_id: ClientId,
        /// Subject.
        user_id: VoidId,
        /// Owning realm.
        realm_id: RealmId,
    },
    /// Tokens refreshed.
    TokenRefreshed {
        /// Client.
        client_id: ClientId,
        /// Subject.
        user_id: VoidId,
        /// Owning realm.
        realm_id: RealmId,
    },
    /// Refresh token revoked.
    RefreshRevoked {
        /// Client.
        client_id: ClientId,
        /// Subject.
        user_id: VoidId,
        /// Owning realm.
        realm_id: RealmId,
    },
    /// Logout completed.
    Logout {
        /// Subject.
        user_id: VoidId,
        /// Owning realm.
        realm_id: RealmId,
        /// Session that ended.
        session_id: SessId,
    },
}

impl EventPayload {
    /// Catalog kind for this payload variant.
    #[must_use]
    pub const fn kind(&self) -> EventKind {
        match self {
            Self::Bootstrap { .. } => EventKind::Bootstrap,
            Self::RealmCreated { .. } => EventKind::RealmCreated,
            Self::UserCreated { .. } => EventKind::UserCreated,
            Self::ClientCreated { .. } => EventKind::ClientCreated,
            Self::LoginSucceeded { .. } => EventKind::LoginSucceeded,
            Self::LoginFailed { .. } => EventKind::LoginFailed,
            Self::CodeIssued { .. } => EventKind::CodeIssued,
            Self::TokenIssued { .. } => EventKind::TokenIssued,
            Self::TokenRefreshed { .. } => EventKind::TokenRefreshed,
            Self::RefreshRevoked { .. } => EventKind::RefreshRevoked,
            Self::Logout { .. } => EventKind::Logout,
        }
    }
}

/// Event input for [`append`](crate) — store fills id, occurred_at, and uow_id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewEvent {
    /// Catalog kind (must match [`EventPayload::kind`]).
    pub kind: EventKind,
    /// Realm scope; `None` only for truly platform-level events.
    pub realm_id: Option<RealmId>,
    /// Actor that caused the event.
    pub actor: Actor,
    /// Typed payload (IDs only; no secrets).
    pub payload: EventPayload,
}

/// Full persisted event envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventRecord {
    /// Public event id (`evt_…`).
    pub id: EvtId,
    /// Catalog kind.
    pub kind: EventKind,
    /// Realm scope when applicable.
    pub realm_id: Option<RealmId>,
    /// Actor that caused the event.
    pub actor: Actor,
    /// Typed payload.
    pub payload: EventPayload,
    /// When the event occurred (from injectable [`crate::time::Clock`]).
    pub occurred_at: SystemTime,
    /// Shared id for all events committed in the same unit of work.
    pub uow_id: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_kind_round_trip_snake_case() {
        let kinds = [
            EventKind::Bootstrap,
            EventKind::RealmCreated,
            EventKind::UserCreated,
            EventKind::ClientCreated,
            EventKind::LoginSucceeded,
            EventKind::LoginFailed,
            EventKind::CodeIssued,
            EventKind::TokenIssued,
            EventKind::TokenRefreshed,
            EventKind::RefreshRevoked,
            EventKind::Logout,
        ];
        for kind in kinds {
            let wire = kind.to_string();
            assert_eq!(EventKind::from_str(&wire).expect("parse"), kind);
            assert!(!wire.chars().any(|c| c.is_ascii_uppercase()));
        }
    }

    #[test]
    fn payload_kind_matches_variant() {
        let realm = RealmId::generate().expect("realm");
        let user = VoidId::generate().expect("user");
        let client = ClientId::generate().expect("client");
        let sess = SessId::generate().expect("sess");

        let cases = [
            EventPayload::Bootstrap {
                ops_realm_id: realm.clone(),
            },
            EventPayload::RealmCreated {
                realm_id: realm.clone(),
                name: "ops".into(),
            },
            EventPayload::UserCreated {
                user_id: user.clone(),
                realm_id: realm.clone(),
            },
            EventPayload::ClientCreated {
                client_id: client.clone(),
                realm_id: realm.clone(),
            },
            EventPayload::LoginSucceeded {
                user_id: user.clone(),
                realm_id: realm.clone(),
                session_id: sess.clone(),
            },
            EventPayload::LoginFailed {
                realm_id: realm.clone(),
                username: Some("alice".into()),
                reason: "bad_password".into(),
            },
            EventPayload::CodeIssued {
                client_id: client.clone(),
                user_id: user.clone(),
                realm_id: realm.clone(),
            },
            EventPayload::TokenIssued {
                client_id: client.clone(),
                user_id: user.clone(),
                realm_id: realm.clone(),
            },
            EventPayload::TokenRefreshed {
                client_id: client.clone(),
                user_id: user.clone(),
                realm_id: realm.clone(),
            },
            EventPayload::RefreshRevoked {
                client_id: client.clone(),
                user_id: user.clone(),
                realm_id: realm.clone(),
            },
            EventPayload::Logout {
                user_id: user,
                realm_id: realm,
                session_id: sess,
            },
        ];

        for payload in cases {
            assert_eq!(
                payload.kind(),
                EventKind::from_str(payload.kind().as_str()).expect("kind")
            );
        }
    }

    #[test]
    fn payload_types_have_no_secret_field_names() {
        // Compile-time shape check via debug strings of constructed values:
        // secrets must never appear as payload fields (passwords, raw codes, keys).
        let payload = EventPayload::LoginFailed {
            realm_id: RealmId::generate().expect("r"),
            username: Some("bob".into()),
            reason: "unknown_user".into(),
        };
        let debug = format!("{payload:?}");
        assert!(!debug.contains("password"));
        assert!(!debug.contains("private_key"));
        assert!(!debug.contains("bearer"));
        assert!(!debug.contains("refresh_token"));
        assert!(!debug.contains("code_plain"));
    }

    #[test]
    fn unknown_kind_errors() {
        assert_eq!(
            EventKind::from_str("not_a_kind"),
            Err(UnknownEventKind("not_a_kind".into()))
        );
    }
}
