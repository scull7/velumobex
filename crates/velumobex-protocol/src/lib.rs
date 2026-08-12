//! Public protocol HTTP surface for Velumobex (login; OIDC in T-13).

mod error;
mod login;
mod state;

pub use error::ProtocolError;
pub use login::{
    build_set_cookie, cookie_from_headers, cookie_secure, is_safe_relative_path, render_login_form,
    safe_return_to, CSRF_COOKIE, SESSION_COOKIE,
};
pub use state::ProtocolState;

use axum::routing::get;
use axum::Router;

/// Builds the realm-scoped protocol router (login today; authorize later).
pub fn router(state: ProtocolState) -> Router {
    Router::new()
        .route(
            "/{realm_id}/login",
            get(login::get_login).post(login::post_login),
        )
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{header, Request, StatusCode};
    use http_body_util::BodyExt;
    use std::sync::Arc;
    use std::time::{Duration, UNIX_EPOCH};
    use tempfile::TempDir;
    use tower::ServiceExt;
    use velumobex_crypto::hash_password;
    use velumobex_domain::time::{Clock, FakeClock};
    use velumobex_domain::{
        Actor, Credential, EventKind, EventPayload, NewEvent, Realm, RealmId, SessId, User, VoidId,
    };
    use velumobex_store::{SqliteStore, Store};

    const PASSWORD: &str = "correct-horse-battery";

    struct Fixture {
        _dir: TempDir,
        store: Arc<SqliteStore>,
        realm_id: RealmId,
        app: Router,
    }

    fn open_fixture(public_base_url: &str) -> Fixture {
        let clock: Arc<dyn Clock + Send + Sync> = Arc::new(FakeClock::new(
            UNIX_EPOCH + Duration::from_secs(1_700_000_000),
        ));
        let dir = TempDir::new().expect("tempdir");
        let store = SqliteStore::open(dir.path().join("login.db"), clock).expect("open");
        let realm_id = RealmId::generate().expect("realm");
        let user_id = VoidId::generate().expect("user");
        let handle = format!("user:{}", user_id.as_str());
        let password_hash = hash_password(PASSWORD).expect("hash");

        store
            .with_uow(|uow| {
                uow.put_realm(Realm {
                    id: realm_id.clone(),
                    name: "app".into(),
                })?;
                uow.put_user(User {
                    id: user_id.clone(),
                    realm_id: realm_id.clone(),
                    username: Some("alice".into()),
                    email: Some("alice@example.com".into()),
                    credential_handle: Some(handle.clone()),
                    disabled: false,
                })?;
                uow.put_credential(Credential {
                    handle,
                    password_hash,
                })?;
                uow.append_event(NewEvent {
                    kind: EventKind::RealmCreated,
                    realm_id: Some(realm_id.clone()),
                    actor: Actor::System,
                    payload: EventPayload::RealmCreated {
                        realm_id: realm_id.clone(),
                        name: "app".into(),
                    },
                })?;
                uow.append_event(NewEvent {
                    kind: EventKind::UserCreated,
                    realm_id: Some(realm_id.clone()),
                    actor: Actor::System,
                    payload: EventPayload::UserCreated {
                        user_id,
                        realm_id: realm_id.clone(),
                    },
                })?;
                Ok(())
            })
            .expect("seed");

        let store = Arc::new(store);
        let app = router(ProtocolState {
            store: Arc::clone(&store),
            public_base_url: public_base_url.to_owned(),
        });
        Fixture {
            _dir: dir,
            store,
            realm_id,
            app,
        }
    }

    async fn body_text(response: axum::response::Response) -> String {
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        String::from_utf8(bytes.to_vec()).expect("utf8")
    }

    fn set_cookies(response: &axum::response::Response) -> Vec<String> {
        response
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok().map(str::to_owned))
            .collect()
    }

    fn csrf_from_set_cookie(cookies: &[String]) -> String {
        cookies
            .iter()
            .find_map(|c| {
                c.split(';')
                    .next()
                    .and_then(|p| p.strip_prefix(&format!("{CSRF_COOKIE}=")))
                    .map(str::to_owned)
            })
            .expect("csrf cookie")
    }

    fn session_from_set_cookie(cookies: &[String]) -> String {
        cookies
            .iter()
            .find_map(|c| {
                c.split(';')
                    .next()
                    .and_then(|p| p.strip_prefix(&format!("{SESSION_COOKIE}=")))
                    .map(str::to_owned)
            })
            .expect("session cookie")
    }

    #[tokio::test]
    async fn get_login_200_form_contains_csrf() {
        let fx = open_fixture("http://127.0.0.1:8080");
        let uri = format!("/{}/login?return_to=/resume", fx.realm_id);
        let response = fx
            .app
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("res");

        assert_eq!(response.status(), StatusCode::OK);
        let cookies = set_cookies(&response);
        let csrf = csrf_from_set_cookie(&cookies);
        assert!(!csrf.is_empty());
        let secure_flag = cookies.iter().any(|c| c.contains("Secure"));
        assert!(!secure_flag, "http base url must not set Secure");

        let body = body_text(response).await;
        assert!(body.contains(r#"name="csrf""#));
        assert!(body.contains(&csrf));
        assert!(body.contains(r#"name="password""#));
        assert!(body.contains("/resume"));
    }

    #[tokio::test]
    async fn post_missing_csrf_403() {
        let fx = open_fixture("http://127.0.0.1:8080");
        let uri = format!("/{}/login", fx.realm_id);
        let body = "csrf=wrong&username=alice&password=x&return_to=/";
        let response = fx
            .app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(uri)
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(body))
                    .expect("req"),
            )
            .await
            .expect("res");
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn post_invalid_csrf_403() {
        let fx = open_fixture("http://127.0.0.1:8080");
        let uri = format!("/{}/login", fx.realm_id);
        let body = "csrf=form-token&username=alice&password=x&return_to=/";
        let response = fx
            .app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(uri)
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header(header::COOKIE, format!("{CSRF_COOKIE}=other-token"))
                    .body(Body::from(body))
                    .expect("req"),
            )
            .await
            .expect("res");
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn post_bad_password_generic_fail_and_login_failed_event() {
        let fx = open_fixture("http://127.0.0.1:8080");
        let get = fx
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/{}/login", fx.realm_id))
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("res");
        let csrf = csrf_from_set_cookie(&set_cookies(&get));

        let body = format!("csrf={csrf}&username=alice&password=wrong-password&return_to=%2Fnext");
        let response = fx
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/{}/login", fx.realm_id))
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header(header::COOKIE, format!("{CSRF_COOKIE}={csrf}"))
                    .body(Body::from(body))
                    .expect("req"),
            )
            .await
            .expect("res");

        assert_eq!(response.status(), StatusCode::OK);
        let text = body_text(response).await;
        assert!(text.contains("Invalid username or password"));
        assert!(!text.contains("wrong-password"));
        assert!(!text.contains(PASSWORD));

        fx.store
            .with_uow(|uow| {
                let events = uow.list_events(None, 50)?;
                let failed: Vec<_> = events
                    .iter()
                    .filter(|e| e.kind == EventKind::LoginFailed)
                    .collect();
                assert_eq!(failed.len(), 1);
                match &failed[0].payload {
                    EventPayload::LoginFailed {
                        reason, username, ..
                    } => {
                        assert_eq!(reason, "bad_credentials");
                        assert_eq!(username.as_deref(), Some("alice"));
                    }
                    other => panic!("unexpected payload {other:?}"),
                }
                let debug = format!("{:?}", failed[0].payload);
                assert!(!debug.contains("wrong-password"));
                assert!(!debug.contains(PASSWORD));
                Ok(())
            })
            .expect("events");
    }

    #[tokio::test]
    async fn post_good_password_302_set_cookie_session_exists() {
        let fx = open_fixture("https://idp.example");
        let get = fx
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/{}/login?return_to=/{}/authorize",
                        fx.realm_id, fx.realm_id
                    ))
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("res");
        let csrf = csrf_from_set_cookie(&set_cookies(&get));
        let return_to = format!("/{}/authorize", fx.realm_id);
        let body = format!(
            "csrf={csrf}&username=alice&password={PASSWORD}&return_to={}",
            urlencoding_path(&return_to)
        );

        let response = fx
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/{}/login", fx.realm_id))
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header(header::COOKIE, format!("{CSRF_COOKIE}={csrf}"))
                    .body(Body::from(body))
                    .expect("req"),
            )
            .await
            .expect("res");

        assert_eq!(response.status(), StatusCode::FOUND);
        assert_eq!(
            response
                .headers()
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok()),
            Some(return_to.as_str())
        );
        let cookies = set_cookies(&response);
        let sess = session_from_set_cookie(&cookies);
        assert!(sess.starts_with("sess_"));
        let sess_cookie = cookies
            .iter()
            .find(|c| c.starts_with(SESSION_COOKIE))
            .expect("sess cookie header");
        assert!(sess_cookie.contains("HttpOnly"));
        assert!(sess_cookie.contains("Secure"));
        assert!(sess_cookie.contains("SameSite=Lax"));
        assert!(sess_cookie.contains(&format!("Path=/{}", fx.realm_id)));

        let sess_id = SessId::from_str_checked(&sess);
        fx.store
            .with_uow(|uow| {
                let session = uow.get_session(&sess_id)?.expect("session row");
                assert_eq!(session.realm_id, fx.realm_id);
                let events = uow.list_events(None, 50)?;
                assert!(events.iter().any(|e| e.kind == EventKind::LoginSucceeded));
                Ok(())
            })
            .expect("session");
    }

    #[tokio::test]
    async fn post_good_password_by_email() {
        let fx = open_fixture("http://127.0.0.1:8080");
        let get = fx
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/{}/login", fx.realm_id))
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("res");
        let csrf = csrf_from_set_cookie(&set_cookies(&get));
        let body =
            format!("csrf={csrf}&username=alice%40example.com&password={PASSWORD}&return_to=%2F");
        let response = fx
            .app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/{}/login", fx.realm_id))
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header(header::COOKIE, format!("{CSRF_COOKIE}={csrf}"))
                    .body(Body::from(body))
                    .expect("req"),
            )
            .await
            .expect("res");
        assert_eq!(response.status(), StatusCode::FOUND);
    }

    /// Minimal path encoding for test bodies (encode `/` only when needed).
    fn urlencoding_path(s: &str) -> String {
        s.replace('/', "%2F")
    }

    trait SessParse {
        fn from_str_checked(s: &str) -> SessId;
    }

    impl SessParse for SessId {
        fn from_str_checked(s: &str) -> SessId {
            use std::str::FromStr;
            SessId::from_str(s).expect("sess id")
        }
    }
}
