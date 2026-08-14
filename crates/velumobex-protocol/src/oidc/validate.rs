//! Pure authorize/token request validation.

use crate::artifacts::PKCE_S256;
use crate::error::ProtocolError;
use std::str::FromStr;
use velumobex_domain::{Client, ClientId, RealmId};

/// Authorize query/form fields after serde.
#[derive(Debug, Clone, Default)]
pub struct AuthorizeInput {
    pub response_type: Option<String>,
    pub client_id: Option<String>,
    pub redirect_uri: Option<String>,
    pub scope: Option<String>,
    pub state: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub nonce: Option<String>,
}

/// Authorize request accepted for code issuance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedAuthorize {
    pub client_id: ClientId,
    pub redirect_uri: String,
    pub scope: String,
    pub state: Option<String>,
    pub code_challenge: String,
    pub nonce: Option<String>,
}

/// Whether `scope` contains the `openid` token (space-delimited).
#[must_use]
pub fn scope_has_openid(scope: &str) -> bool {
    scope.split_whitespace().any(|s| s == "openid")
}

/// Parses a realm id path segment; unknown shape → not found.
pub fn parse_realm_id(raw: &str) -> Result<RealmId, ProtocolError> {
    RealmId::from_str(raw).map_err(|_| ProtocolError::NotFound)
}

/// Parses a client id; invalid shape → invalid_client.
pub fn parse_client_id(raw: &str) -> Result<ClientId, ProtocolError> {
    ClientId::from_str(raw).map_err(|_| ProtocolError::invalid_client("invalid client_id"))
}

/// Outcome of authorize validation when a registered redirect may receive errors.
#[derive(Debug)]
pub enum AuthorizeValidation {
    /// All checks passed.
    Ok(ValidatedAuthorize),
    /// Error that must not redirect (unknown client / bad redirect).
    NonRedirectable(ProtocolError),
    /// Error that should redirect to `redirect_uri` when known.
    Redirectable {
        redirect_uri: String,
        state: Option<String>,
        error: &'static str,
        description: &'static str,
    },
}

/// Validates authorize parameters against a loaded client (or `None` if missing).
#[must_use]
pub fn validate_authorize_request(
    input: &AuthorizeInput,
    client: Option<&Client>,
    realm_id: &RealmId,
) -> AuthorizeValidation {
    let Some(client_raw) = input.client_id.as_deref().filter(|s| !s.is_empty()) else {
        return AuthorizeValidation::NonRedirectable(ProtocolError::invalid_request(
            "client_id required",
        ));
    };
    let client_id = match ClientId::from_str(client_raw) {
        Ok(id) => id,
        Err(_) => {
            return AuthorizeValidation::NonRedirectable(ProtocolError::invalid_client(
                "invalid client_id",
            ));
        }
    };

    let Some(client) = client else {
        return AuthorizeValidation::NonRedirectable(ProtocolError::invalid_client(
            "unknown client",
        ));
    };

    if client.realm_id != *realm_id || client.id != client_id {
        return AuthorizeValidation::NonRedirectable(ProtocolError::invalid_client(
            "client not in realm",
        ));
    }
    if !client.public {
        return AuthorizeValidation::NonRedirectable(ProtocolError::unauthorized_client(
            "confidential clients not supported",
        ));
    }

    let Some(redirect_uri) = input.redirect_uri.as_deref().filter(|s| !s.is_empty()) else {
        return AuthorizeValidation::NonRedirectable(ProtocolError::invalid_request(
            "redirect_uri required",
        ));
    };
    if !client.redirect_uris.iter().any(|u| u == redirect_uri) {
        return AuthorizeValidation::NonRedirectable(ProtocolError::invalid_request(
            "redirect_uri mismatch",
        ));
    }

    let state = input.state.clone();
    let redirect = redirect_uri.to_owned();

    let response_type = input.response_type.as_deref().unwrap_or("");
    if response_type != "code" {
        return AuthorizeValidation::Redirectable {
            redirect_uri: redirect,
            state,
            error: "unsupported_response_type",
            description: "only response_type=code is supported",
        };
    }

    let method = input.code_challenge_method.as_deref().unwrap_or("");
    if method.is_empty() {
        return AuthorizeValidation::Redirectable {
            redirect_uri: redirect,
            state,
            error: "invalid_request",
            description: "code_challenge_method required (S256)",
        };
    }
    if method != PKCE_S256 {
        return AuthorizeValidation::Redirectable {
            redirect_uri: redirect,
            state,
            error: "invalid_request",
            description: "code_challenge_method must be S256",
        };
    }

    let Some(challenge) = input
        .code_challenge
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return AuthorizeValidation::Redirectable {
            redirect_uri: redirect,
            state,
            error: "invalid_request",
            description: "code_challenge required",
        };
    };

    let scope = input.scope.as_deref().unwrap_or("").trim().to_owned();
    if !scope_has_openid(&scope) {
        return AuthorizeValidation::Redirectable {
            redirect_uri: redirect,
            state,
            error: "invalid_scope",
            description: "openid scope required",
        };
    }

    AuthorizeValidation::Ok(ValidatedAuthorize {
        client_id,
        redirect_uri: redirect,
        scope,
        state,
        code_challenge: challenge.to_owned(),
        nonce: input.nonce.clone().filter(|s| !s.is_empty()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use velumobex_domain::Client;

    fn client(realm: &RealmId, redirect: &str) -> (ClientId, Client) {
        let id = ClientId::generate().expect("id");
        let c = Client::public(id.clone(), realm.clone(), vec![redirect.to_owned()]);
        (id, c)
    }

    #[test]
    fn happy_authorize() {
        let realm = RealmId::generate().expect("r");
        let (cid, c) = client(&realm, "https://app.example/cb");
        let input = AuthorizeInput {
            response_type: Some("code".into()),
            client_id: Some(cid.to_string()),
            redirect_uri: Some("https://app.example/cb".into()),
            scope: Some("openid profile".into()),
            state: Some("s1".into()),
            code_challenge: Some("challenge".into()),
            code_challenge_method: Some("S256".into()),
            nonce: None,
        };
        match validate_authorize_request(&input, Some(&c), &realm) {
            AuthorizeValidation::Ok(v) => {
                assert_eq!(v.client_id, cid);
                assert_eq!(v.state.as_deref(), Some("s1"));
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn plain_pkce_rejected() {
        let realm = RealmId::generate().expect("r");
        let (cid, c) = client(&realm, "https://app.example/cb");
        let input = AuthorizeInput {
            response_type: Some("code".into()),
            client_id: Some(cid.to_string()),
            redirect_uri: Some("https://app.example/cb".into()),
            scope: Some("openid".into()),
            state: None,
            code_challenge: Some("x".into()),
            code_challenge_method: Some("plain".into()),
            nonce: None,
        };
        match validate_authorize_request(&input, Some(&c), &realm) {
            AuthorizeValidation::Redirectable { error, .. } => {
                assert_eq!(error, "invalid_request");
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn bad_redirect_non_redirectable() {
        let realm = RealmId::generate().expect("r");
        let (cid, c) = client(&realm, "https://app.example/cb");
        let input = AuthorizeInput {
            response_type: Some("code".into()),
            client_id: Some(cid.to_string()),
            redirect_uri: Some("https://evil.example/cb".into()),
            scope: Some("openid".into()),
            state: None,
            code_challenge: Some("x".into()),
            code_challenge_method: Some("S256".into()),
            nonce: None,
        };
        assert!(matches!(
            validate_authorize_request(&input, Some(&c), &realm),
            AuthorizeValidation::NonRedirectable(_)
        ));
    }

    #[test]
    fn scope_openid_parse() {
        assert!(scope_has_openid("openid"));
        assert!(scope_has_openid("profile openid email"));
        assert!(!scope_has_openid("profile"));
        assert!(!scope_has_openid(""));
    }
}
