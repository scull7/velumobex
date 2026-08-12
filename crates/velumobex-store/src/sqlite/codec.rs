//! Manual JSON codec for closed event payload catalog and small string lists.
//! Domain stays serde-free; only the SQLite adapter serializes.

use crate::error::StoreError;
use velumobex_domain::{
    Actor, ClientId, EventKind, EventPayload, RealmId, SessId, VoidId,
};

pub(crate) fn encode_string_list(items: &[String]) -> String {
    let mut out = String::from("[");
    for (i, item) in items.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push('"');
        push_escaped(&mut out, item);
        out.push('"');
    }
    out.push(']');
    out
}

pub(crate) fn decode_string_list(raw: &str) -> Result<Vec<String>, StoreError> {
    let body = raw
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .ok_or_else(|| StoreError::InvalidData("string list must be a JSON array".into()))?;

    if body.is_empty() {
        return Ok(Vec::new());
    }

    let mut items = Vec::new();
    let mut rest = body;
    loop {
        let (item, next) = parse_json_string(rest)?;
        items.push(item);
        rest = next.trim_start();
        if rest.is_empty() {
            break;
        }
        rest = rest
            .strip_prefix(',')
            .ok_or_else(|| StoreError::InvalidData("expected comma in string list".into()))?
            .trim_start();
    }
    Ok(items)
}

pub(crate) fn encode_payload(payload: &EventPayload) -> String {
    match payload {
        EventPayload::Bootstrap { ops_realm_id } => {
            format!(
                r#"{{"t":"bootstrap","ops_realm_id":"{}"}}"#,
                ops_realm_id.as_str()
            )
        }
        EventPayload::RealmCreated { realm_id, name } => {
            let mut out = format!(r#"{{"t":"realm_created","realm_id":"{}","name":""#, realm_id.as_str());
            push_escaped(&mut out, name);
            out.push_str("\"}");
            out
        }
        EventPayload::UserCreated { user_id, realm_id } => {
            format!(
                r#"{{"t":"user_created","user_id":"{}","realm_id":"{}"}}"#,
                user_id.as_str(),
                realm_id.as_str()
            )
        }
        EventPayload::ClientCreated {
            client_id,
            realm_id,
        } => {
            format!(
                r#"{{"t":"client_created","client_id":"{}","realm_id":"{}"}}"#,
                client_id.as_str(),
                realm_id.as_str()
            )
        }
        EventPayload::LoginSucceeded {
            user_id,
            realm_id,
            session_id,
        } => {
            format!(
                r#"{{"t":"login_succeeded","user_id":"{}","realm_id":"{}","session_id":"{}"}}"#,
                user_id.as_str(),
                realm_id.as_str(),
                session_id.as_str()
            )
        }
        EventPayload::LoginFailed {
            realm_id,
            username,
            reason,
        } => {
            let mut out = format!(
                r#"{{"t":"login_failed","realm_id":"{}","username":"#,
                realm_id.as_str()
            );
            match username {
                Some(u) => {
                    out.push('"');
                    push_escaped(&mut out, u);
                    out.push('"');
                }
                None => out.push_str("null"),
            }
            out.push_str(r#","reason":""#);
            push_escaped(&mut out, reason);
            out.push_str("\"}");
            out
        }
        EventPayload::CodeIssued {
            client_id,
            user_id,
            realm_id,
        } => {
            format!(
                r#"{{"t":"code_issued","client_id":"{}","user_id":"{}","realm_id":"{}"}}"#,
                client_id.as_str(),
                user_id.as_str(),
                realm_id.as_str()
            )
        }
        EventPayload::TokenIssued {
            client_id,
            user_id,
            realm_id,
        } => {
            format!(
                r#"{{"t":"token_issued","client_id":"{}","user_id":"{}","realm_id":"{}"}}"#,
                client_id.as_str(),
                user_id.as_str(),
                realm_id.as_str()
            )
        }
        EventPayload::TokenRefreshed {
            client_id,
            user_id,
            realm_id,
        } => {
            format!(
                r#"{{"t":"token_refreshed","client_id":"{}","user_id":"{}","realm_id":"{}"}}"#,
                client_id.as_str(),
                user_id.as_str(),
                realm_id.as_str()
            )
        }
        EventPayload::RefreshRevoked {
            client_id,
            user_id,
            realm_id,
        } => {
            format!(
                r#"{{"t":"refresh_revoked","client_id":"{}","user_id":"{}","realm_id":"{}"}}"#,
                client_id.as_str(),
                user_id.as_str(),
                realm_id.as_str()
            )
        }
        EventPayload::Logout {
            user_id,
            realm_id,
            session_id,
        } => {
            format!(
                r#"{{"t":"logout","user_id":"{}","realm_id":"{}","session_id":"{}"}}"#,
                user_id.as_str(),
                realm_id.as_str(),
                session_id.as_str()
            )
        }
    }
}

pub(crate) fn decode_payload(raw: &str) -> Result<EventPayload, StoreError> {
    let t = required_string_field(raw, "t")?;
    match t.as_str() {
        "bootstrap" => Ok(EventPayload::Bootstrap {
            ops_realm_id: parse_id(&required_string_field(raw, "ops_realm_id")?)?,
        }),
        "realm_created" => Ok(EventPayload::RealmCreated {
            realm_id: parse_id(&required_string_field(raw, "realm_id")?)?,
            name: required_string_field(raw, "name")?,
        }),
        "user_created" => Ok(EventPayload::UserCreated {
            user_id: parse_id(&required_string_field(raw, "user_id")?)?,
            realm_id: parse_id(&required_string_field(raw, "realm_id")?)?,
        }),
        "client_created" => Ok(EventPayload::ClientCreated {
            client_id: parse_id(&required_string_field(raw, "client_id")?)?,
            realm_id: parse_id(&required_string_field(raw, "realm_id")?)?,
        }),
        "login_succeeded" => Ok(EventPayload::LoginSucceeded {
            user_id: parse_id(&required_string_field(raw, "user_id")?)?,
            realm_id: parse_id(&required_string_field(raw, "realm_id")?)?,
            session_id: parse_id(&required_string_field(raw, "session_id")?)?,
        }),
        "login_failed" => Ok(EventPayload::LoginFailed {
            realm_id: parse_id(&required_string_field(raw, "realm_id")?)?,
            username: optional_string_field(raw, "username")?,
            reason: required_string_field(raw, "reason")?,
        }),
        "code_issued" => Ok(EventPayload::CodeIssued {
            client_id: parse_id(&required_string_field(raw, "client_id")?)?,
            user_id: parse_id(&required_string_field(raw, "user_id")?)?,
            realm_id: parse_id(&required_string_field(raw, "realm_id")?)?,
        }),
        "token_issued" => Ok(EventPayload::TokenIssued {
            client_id: parse_id(&required_string_field(raw, "client_id")?)?,
            user_id: parse_id(&required_string_field(raw, "user_id")?)?,
            realm_id: parse_id(&required_string_field(raw, "realm_id")?)?,
        }),
        "token_refreshed" => Ok(EventPayload::TokenRefreshed {
            client_id: parse_id(&required_string_field(raw, "client_id")?)?,
            user_id: parse_id(&required_string_field(raw, "user_id")?)?,
            realm_id: parse_id(&required_string_field(raw, "realm_id")?)?,
        }),
        "refresh_revoked" => Ok(EventPayload::RefreshRevoked {
            client_id: parse_id(&required_string_field(raw, "client_id")?)?,
            user_id: parse_id(&required_string_field(raw, "user_id")?)?,
            realm_id: parse_id(&required_string_field(raw, "realm_id")?)?,
        }),
        "logout" => Ok(EventPayload::Logout {
            user_id: parse_id(&required_string_field(raw, "user_id")?)?,
            realm_id: parse_id(&required_string_field(raw, "realm_id")?)?,
            session_id: parse_id(&required_string_field(raw, "session_id")?)?,
        }),
        other => Err(StoreError::InvalidData(format!(
            "unknown payload type tag: {other}"
        ))),
    }
}

pub(crate) fn encode_actor(actor: &Actor) -> (&'static str, Option<&str>) {
    match actor {
        Actor::System => ("system", None),
        Actor::User(id) => ("user", Some(id.as_str())),
        Actor::Client(id) => ("client", Some(id.as_str())),
    }
}

pub(crate) fn decode_actor(
    actor_type: &str,
    actor_id: Option<&str>,
) -> Result<Actor, StoreError> {
    match actor_type {
        "system" => Ok(Actor::System),
        "user" => {
            let raw = actor_id.ok_or_else(|| {
                StoreError::InvalidData("user actor missing actor_id".into())
            })?;
            Ok(Actor::User(raw.parse()?))
        }
        "client" => {
            let raw = actor_id.ok_or_else(|| {
                StoreError::InvalidData("client actor missing actor_id".into())
            })?;
            Ok(Actor::Client(raw.parse()?))
        }
        other => Err(StoreError::InvalidData(format!(
            "unknown actor_type: {other}"
        ))),
    }
}

pub(crate) fn ensure_kind_matches(kind: EventKind, payload: &EventPayload) -> Result<(), StoreError> {
    if kind == payload.kind() {
        Ok(())
    } else {
        Err(StoreError::KindPayloadMismatch)
    }
}

fn parse_id<T: std::str::FromStr<Err = velumobex_domain::IdError>>(
    raw: &str,
) -> Result<T, StoreError> {
    raw.parse().map_err(StoreError::from)
}

fn push_escaped(out: &mut String, s: &str) {
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
}

fn parse_json_string(input: &str) -> Result<(String, &str), StoreError> {
    let input = input.trim_start();
    let rest = input
        .strip_prefix('"')
        .ok_or_else(|| StoreError::InvalidData("expected JSON string".into()))?;

    let mut out = String::new();
    let mut chars = rest.char_indices();
    while let Some((i, c)) = chars.next() {
        match c {
            '"' => return Ok((out, &rest[i + 1..])),
            '\\' => {
                let (_, esc) = chars.next().ok_or_else(|| {
                    StoreError::InvalidData("unterminated escape in JSON string".into())
                })?;
                match esc {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    'u' => {
                        let mut hex = String::with_capacity(4);
                        for _ in 0..4 {
                            let (_, h) = chars.next().ok_or_else(|| {
                                StoreError::InvalidData("short unicode escape".into())
                            })?;
                            hex.push(h);
                        }
                        let code = u32::from_str_radix(&hex, 16).map_err(|_| {
                            StoreError::InvalidData("invalid unicode escape".into())
                        })?;
                        let ch = char::from_u32(code).ok_or_else(|| {
                            StoreError::InvalidData("invalid unicode code point".into())
                        })?;
                        out.push(ch);
                    }
                    other => {
                        return Err(StoreError::InvalidData(format!(
                            "unsupported escape: \\{other}"
                        )));
                    }
                }
            }
            c => out.push(c),
        }
    }
    Err(StoreError::InvalidData(
        "unterminated JSON string".into(),
    ))
}

fn required_string_field(raw: &str, key: &str) -> Result<String, StoreError> {
    let needle = format!("\"{key}\":");
    let after_key = raw
        .find(&needle)
        .map(|i| &raw[i + needle.len()..])
        .ok_or_else(|| StoreError::InvalidData(format!("missing field {key}")))?
        .trim_start();

    if after_key.starts_with('"') {
        let (value, _) = parse_json_string(after_key)?;
        Ok(value)
    } else {
        Err(StoreError::InvalidData(format!(
            "field {key} is not a string"
        )))
    }
}

fn optional_string_field(raw: &str, key: &str) -> Result<Option<String>, StoreError> {
    let needle = format!("\"{key}\":");
    let Some(idx) = raw.find(&needle) else {
        return Ok(None);
    };
    let after_key = raw[idx + needle.len()..].trim_start();
    if after_key.starts_with("null") {
        return Ok(None);
    }
    if after_key.starts_with('"') {
        let (value, _) = parse_json_string(after_key)?;
        return Ok(Some(value));
    }
    Err(StoreError::InvalidData(format!(
        "field {key} must be string or null"
    )))
}

// Silence unused import warnings for id types used only via parse_id turbofish sites
// in older rustc — keep trait bounds explicit above.
#[allow(dead_code)]
fn _type_anchors() {
    let _: fn(&str) -> Result<RealmId, StoreError> = parse_id;
    let _: fn(&str) -> Result<VoidId, StoreError> = parse_id;
    let _: fn(&str) -> Result<ClientId, StoreError> = parse_id;
    let _: fn(&str) -> Result<SessId, StoreError> = parse_id;
}

#[cfg(test)]
mod tests {
    use super::*;
    use velumobex_domain::{ClientId, RealmId, SessId, VoidId};

    #[test]
    fn string_list_round_trip() {
        let items = vec![
            "https://a.example/cb".into(),
            r#"quote"slash\n"#.into(),
        ];
        let encoded = encode_string_list(&items);
        let decoded = decode_string_list(&encoded).expect("decode");
        assert_eq!(decoded, items);
    }

    #[test]
    fn payload_round_trip_all_variants() {
        let realm = RealmId::generate().expect("r");
        let user = VoidId::generate().expect("u");
        let client = ClientId::generate().expect("c");
        let sess = SessId::generate().expect("s");

        let payloads = [
            EventPayload::Bootstrap {
                ops_realm_id: realm.clone(),
            },
            EventPayload::RealmCreated {
                realm_id: realm.clone(),
                name: r#"ops"x"#.into(),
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
                username: None,
                reason: "bad".into(),
            },
            EventPayload::LoginFailed {
                realm_id: realm.clone(),
                username: Some("alice".into()),
                reason: "bad".into(),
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

        for payload in payloads {
            let encoded = encode_payload(&payload);
            let decoded = decode_payload(&encoded).expect("decode");
            assert_eq!(decoded, payload);
            ensure_kind_matches(payload.kind(), &decoded).expect("kind");
        }
    }
}
