//! Slice 1 exit dogfood: bootstrap → admin → login → OIDC end-to-end on ephemeral SQLite.
//!
//! Exercises the composition-root router (`velumobex::app`) in-process (no sleep, parallel-safe).

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tempfile::TempDir;
use tower::ServiceExt;
use velumobex::bootstrap::{ensure_bootstrapped, BootstrapOutcome};
use velumobex::{app, FreshBootstrap};
use velumobex_admin::AdminState;
use velumobex_crypto::{pkce_s256_challenge, verify_token, SigningKeypair};
use velumobex_domain::time::{Clock, FakeClock};
use velumobex_domain::{EventKind, RealmId};
use velumobex_protocol::{ProtocolState, CSRF_COOKIE, SESSION_COOKIE};
use velumobex_store::{SqliteStore, Store};

const PASSWORD: &str = "correct-horse-battery";
const REDIRECT: &str = "https://app.example/cb";
const BASE: &str = "http://127.0.0.1:8080";
const USERNAME: &str = "alice";
/// Auth code TTL is 600s in protocol; advance past that without sleep.
const AUTH_CODE_TTL_PLUS: Duration = Duration::from_secs(601);
const PKCE_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

struct Dogfood {
    _dir: TempDir,
    store: Arc<SqliteStore>,
    fake_clock: FakeClock,
    app: Router,
    bearer: String,
    ops_realm_id: RealmId,
}

struct Provisioned {
    realm_id: String,
    other_realm_id: String,
    user_id: String,
    client_id: String,
    verifying: velumobex_crypto::VerifyingPublicKey,
}

fn open_dogfood() -> Dogfood {
    // Wall-clock-aligned so JWT verify_token (SystemTime::now) accepts minted tokens.
    let fake_clock = FakeClock::new(SystemTime::now());
    let clock: Arc<dyn Clock + Send + Sync> = Arc::new(fake_clock.clone());
    let dir = TempDir::new().expect("tempdir");
    let store = SqliteStore::open(dir.path().join("dogfood.db"), Arc::clone(&clock)).expect("open");
    let BootstrapOutcome::Fresh(FreshBootstrap {
        printed_bearer,
        ops_realm_id,
        ..
    }) = ensure_bootstrapped(&store, dir.path()).expect("bootstrap")
    else {
        panic!("empty store must bootstrap fresh");
    };

    let store = Arc::new(store);
    let admin_state = AdminState {
        store: Arc::clone(&store),
        data_dir: dir.path().to_path_buf(),
    };
    let protocol_state = ProtocolState {
        store: Arc::clone(&store),
        clock,
        public_base_url: BASE.to_owned(),
        data_dir: dir.path().to_path_buf(),
    };
    Dogfood {
        _dir: dir,
        store,
        fake_clock,
        app: app(admin_state, protocol_state),
        bearer: printed_bearer,
        ops_realm_id,
    }
}

async fn oneshot(app: Router, req: Request<Body>) -> axum::response::Response {
    app.oneshot(req).await.expect("response")
}

async fn body_bytes(response: axum::response::Response) -> Vec<u8> {
    response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes()
        .to_vec()
}

async fn body_json(response: axum::response::Response) -> serde_json::Value {
    serde_json::from_slice(&body_bytes(response).await).expect("json")
}

async fn body_text(response: axum::response::Response) -> String {
    String::from_utf8(body_bytes(response).await).expect("utf8")
}

fn location(response: &axum::response::Response) -> String {
    response
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned()
}

fn set_cookies(response: &axum::response::Response) -> Vec<String> {
    response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok().map(str::to_owned))
        .collect()
}

fn cookie_value(cookies: &[String], name: &str) -> String {
    cookies
        .iter()
        .find_map(|c| {
            c.split(';')
                .next()
                .and_then(|p| p.strip_prefix(&format!("{name}=")))
                .map(str::to_owned)
        })
        .unwrap_or_else(|| panic!("missing cookie {name}"))
}

fn query_param(url: &str, key: &str) -> Option<String> {
    let q = url.split_once('?').map(|(_, q)| q)?;
    q.split('&').find_map(|part| {
        let (k, v) = part.split_once('=')?;
        (k == key).then(|| url_decode(v))
    })
}

fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.as_bytes() {
        match *b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*b as char);
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn url_decode(s: &str) -> String {
    let mut out = Vec::new();
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("00");
                out.push(u8::from_str_radix(hex, 16).unwrap_or(0));
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

async fn admin_post(
    app: &Router,
    uri: &str,
    bearer: Option<&str>,
    body: serde_json::Value,
) -> axum::response::Response {
    let mut builder = Request::builder()
        .method("POST")
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(token) = bearer {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    oneshot(
        app.clone(),
        builder.body(Body::from(body.to_string())).expect("request"),
    )
    .await
}

async fn admin_get(app: &Router, uri: &str, bearer: Option<&str>) -> axum::response::Response {
    let mut builder = Request::builder().method("GET").uri(uri);
    if let Some(token) = bearer {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    oneshot(app.clone(), builder.body(Body::empty()).expect("request")).await
}

async fn provision(df: &Dogfood) -> Provisioned {
    let realm_res = admin_post(
        &df.app,
        "/admin/v1/realms",
        Some(&df.bearer),
        serde_json::json!({ "name": "app" }),
    )
    .await;
    assert_eq!(realm_res.status(), StatusCode::CREATED);
    let realm = body_json(realm_res).await;
    let realm_id = realm["id"].as_str().expect("realm id").to_owned();
    assert!(realm_id.starts_with("realm_"));

    let other_res = admin_post(
        &df.app,
        "/admin/v1/realms",
        Some(&df.bearer),
        serde_json::json!({ "name": "other" }),
    )
    .await;
    assert_eq!(other_res.status(), StatusCode::CREATED);
    let other_realm_id = body_json(other_res).await["id"]
        .as_str()
        .expect("other realm")
        .to_owned();

    let realm_id_typed: RealmId = realm_id.parse().expect("realm parse");
    let (seed_path, _kid) = df
        .store
        .with_uow(|uow| {
            let key = uow
                .get_active_signing_key(&realm_id_typed)?
                .expect("signing key after realm create");
            Ok((key.private_key_path, key.meta.kid))
        })
        .expect("load key");
    assert!(
        std::path::Path::new(&seed_path).exists(),
        "signing key seed must exist on disk"
    );
    let seed_bytes = std::fs::read(&seed_path).expect("read seed");
    let seed: [u8; 32] = seed_bytes
        .as_slice()
        .try_into()
        .expect("seed must be 32 bytes");
    let verifying = SigningKeypair::from_seed(&seed).verifying_key();

    let user_res = admin_post(
        &df.app,
        &format!("/admin/v1/realms/{realm_id}/users"),
        Some(&df.bearer),
        serde_json::json!({
            "username": USERNAME,
            "password": PASSWORD,
            "email": "alice@example.com"
        }),
    )
    .await;
    assert_eq!(user_res.status(), StatusCode::CREATED);
    let user = body_json(user_res).await;
    let user_id = user["id"].as_str().expect("user id").to_owned();
    assert!(user_id.starts_with("void_"));
    assert!(user.get("password").is_none());

    let client_res = admin_post(
        &df.app,
        &format!("/admin/v1/realms/{realm_id}/clients"),
        Some(&df.bearer),
        serde_json::json!({ "redirect_uris": [REDIRECT] }),
    )
    .await;
    assert_eq!(client_res.status(), StatusCode::CREATED);
    let client = body_json(client_res).await;
    let client_id = client["id"].as_str().expect("client id").to_owned();
    assert!(client_id.starts_with("client_"));
    assert_eq!(client["public"], true);

    Provisioned {
        realm_id,
        other_realm_id,
        user_id,
        client_id,
        verifying,
    }
}

async fn login_session(app: &Router, realm_id: &str, password: &str) -> Result<String, StatusCode> {
    let get = oneshot(
        app.clone(),
        Request::builder()
            .uri(format!("/{realm_id}/login"))
            .body(Body::empty())
            .expect("req"),
    )
    .await;
    assert_eq!(get.status(), StatusCode::OK);
    let csrf = cookie_value(&set_cookies(&get), CSRF_COOKIE);
    let body = format!(
        "csrf={csrf}&username={USERNAME}&password={}&return_to=%2F",
        url_encode(password)
    );
    let res = oneshot(
        app.clone(),
        Request::builder()
            .method("POST")
            .uri(format!("/{realm_id}/login"))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::COOKIE, format!("{CSRF_COOKIE}={csrf}"))
            .body(Body::from(body))
            .expect("req"),
    )
    .await;
    if res.status() != StatusCode::FOUND {
        return Err(res.status());
    }
    Ok(cookie_value(&set_cookies(&res), SESSION_COOKIE))
}

fn authorize_uri(
    realm_id: &str,
    client_id: &str,
    redirect: &str,
    challenge: Option<&str>,
    method: Option<&str>,
) -> String {
    let mut uri = format!(
        "/{realm_id}/authorize?response_type=code&client_id={client_id}&redirect_uri={}&scope=openid%20profile&state=xyz",
        url_encode(redirect)
    );
    if let Some(c) = challenge {
        uri.push_str(&format!("&code_challenge={}", url_encode(c)));
    }
    if let Some(m) = method {
        uri.push_str(&format!("&code_challenge_method={m}"));
    }
    uri
}

async fn authorize_for_code(
    app: &Router,
    realm_id: &str,
    client_id: &str,
    sess: &str,
    verifier: &str,
) -> Result<String, (StatusCode, String)> {
    let challenge = pkce_s256_challenge(verifier);
    let uri = authorize_uri(
        realm_id,
        client_id,
        REDIRECT,
        Some(&challenge),
        Some("S256"),
    );
    let res = oneshot(
        app.clone(),
        Request::builder()
            .uri(uri)
            .header(header::COOKIE, format!("{SESSION_COOKIE}={sess}"))
            .body(Body::empty())
            .expect("req"),
    )
    .await;
    let status = res.status();
    let loc = location(&res);
    if status != StatusCode::FOUND {
        return Err((status, loc));
    }
    query_param(&loc, "code").ok_or((status, loc))
}

async fn exchange_code(
    app: &Router,
    realm_id: &str,
    client_id: &str,
    code: &str,
    verifier: &str,
    redirect: &str,
) -> axum::response::Response {
    let body = format!(
        "grant_type=authorization_code&code={}&redirect_uri={}&client_id={client_id}&code_verifier={}",
        url_encode(code),
        url_encode(redirect),
        url_encode(verifier)
    );
    oneshot(
        app.clone(),
        Request::builder()
            .method("POST")
            .uri(format!("/{realm_id}/token"))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(body))
            .expect("req"),
    )
    .await
}

fn event_kinds(store: &SqliteStore) -> Vec<EventKind> {
    store
        .with_uow(|uow| {
            let events = uow.list_events(None, 200)?;
            Ok(events.into_iter().map(|e| e.kind).collect())
        })
        .expect("list events")
}

fn assert_kinds_contain(kinds: &[EventKind], required: &[EventKind]) {
    for kind in required {
        assert!(
            kinds.contains(kind),
            "missing event kind {kind:?} in {kinds:?}"
        );
    }
}

#[tokio::test]
async fn slice1_happy_path_bootstrap_admin_oidc() {
    let df = open_dogfood();
    assert!(df.ops_realm_id.as_str().starts_with("realm_"));

    let health = oneshot(
        df.app.clone(),
        Request::builder()
            .uri("/healthz")
            .body(Body::empty())
            .expect("req"),
    )
    .await;
    assert_eq!(health.status(), StatusCode::OK);

    let p = provision(&df).await;

    let discovery = oneshot(
        df.app.clone(),
        Request::builder()
            .uri(format!("/{}/.well-known/openid-configuration", p.realm_id))
            .body(Body::empty())
            .expect("req"),
    )
    .await;
    assert_eq!(discovery.status(), StatusCode::OK);
    let doc = body_json(discovery).await;
    let iss = format!("{BASE}/{}", p.realm_id);
    assert_eq!(doc["issuer"], iss);
    assert_eq!(doc["authorization_endpoint"], format!("{iss}/authorize"));
    assert_eq!(doc["token_endpoint"], format!("{iss}/token"));
    assert_eq!(doc["code_challenge_methods_supported"][0], "S256");

    let sess = login_session(&df.app, &p.realm_id, PASSWORD)
        .await
        .expect("login");
    assert!(sess.starts_with("sess_"));

    let code = authorize_for_code(&df.app, &p.realm_id, &p.client_id, &sess, PKCE_VERIFIER)
        .await
        .expect("code");

    let token_res = exchange_code(
        &df.app,
        &p.realm_id,
        &p.client_id,
        &code,
        PKCE_VERIFIER,
        REDIRECT,
    )
    .await;
    assert_eq!(token_res.status(), StatusCode::OK);
    let tokens = body_json(token_res).await;
    assert_eq!(tokens["token_type"], "Bearer");
    assert_eq!(tokens["expires_in"], 3600);
    let access = tokens["access_token"].as_str().expect("access").to_owned();
    let refresh = tokens["refresh_token"]
        .as_str()
        .expect("refresh")
        .to_owned();
    let id_token = tokens["id_token"].as_str().expect("id_token");

    let claims = verify_token(&access, &p.verifying).expect("verify access");
    assert_eq!(claims.sub, p.user_id);
    assert_eq!(claims.iss, iss);
    assert_eq!(claims.aud, p.client_id);
    let id_claims = verify_token(id_token, &p.verifying).expect("verify id");
    assert_eq!(id_claims.sub, p.user_id);
    assert_eq!(id_claims.iss, iss);

    let userinfo = oneshot(
        df.app.clone(),
        Request::builder()
            .uri(format!("/{}/userinfo", p.realm_id))
            .header(header::AUTHORIZATION, format!("Bearer {access}"))
            .body(Body::empty())
            .expect("req"),
    )
    .await;
    assert_eq!(userinfo.status(), StatusCode::OK);
    let info = body_json(userinfo).await;
    assert_eq!(info["sub"], p.user_id);
    assert_eq!(info["preferred_username"], USERNAME);

    let refresh_body = format!(
        "grant_type=refresh_token&refresh_token={}&client_id={}",
        url_encode(&refresh),
        p.client_id
    );
    let refreshed_res = oneshot(
        df.app.clone(),
        Request::builder()
            .method("POST")
            .uri(format!("/{}/token", p.realm_id))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(refresh_body))
            .expect("req"),
    )
    .await;
    assert_eq!(refreshed_res.status(), StatusCode::OK);
    let refreshed = body_json(refreshed_res).await;
    let new_refresh = refreshed["refresh_token"]
        .as_str()
        .expect("new refresh")
        .to_owned();
    assert_ne!(new_refresh, refresh);

    let logout = oneshot(
        df.app.clone(),
        Request::builder()
            .method("POST")
            .uri(format!("/{}/logout", p.realm_id))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::COOKIE, format!("{SESSION_COOKIE}={sess}"))
            .body(Body::from(format!(
                "refresh_token={}",
                url_encode(&new_refresh)
            )))
            .expect("req"),
    )
    .await;
    assert!(
        logout.status() == StatusCode::NO_CONTENT || logout.status() == StatusCode::FOUND,
        "logout status {}",
        logout.status()
    );
    let cookies = set_cookies(&logout);
    assert!(cookies.iter().any(|c| c.contains("Max-Age=0")));

    let kinds = event_kinds(df.store.as_ref());
    assert_kinds_contain(
        &kinds,
        &[
            EventKind::Bootstrap,
            EventKind::RealmCreated,
            EventKind::UserCreated,
            EventKind::ClientCreated,
            EventKind::LoginSucceeded,
            EventKind::CodeIssued,
            EventKind::TokenIssued,
            EventKind::TokenRefreshed,
            EventKind::Logout,
        ],
    );
}

#[derive(Debug, Clone, Copy)]
enum NegativeCase {
    BadPassword,
    MissingPkce,
    PlainMethod,
    PkceVerifierMismatch,
    RedirectMismatchAuthorize,
    TokenRedirectUriMismatch,
    CodeReplay,
    ExpiredCode,
    RevokedRefreshReuse,
    WrongRealmClientId,
    CrossRealmAdminDeny,
    AdminUnauthorized,
}

impl NegativeCase {
    const ALL: &'static [Self] = &[
        Self::BadPassword,
        Self::MissingPkce,
        Self::PlainMethod,
        Self::PkceVerifierMismatch,
        Self::RedirectMismatchAuthorize,
        Self::TokenRedirectUriMismatch,
        Self::CodeReplay,
        Self::ExpiredCode,
        Self::RevokedRefreshReuse,
        Self::WrongRealmClientId,
        Self::CrossRealmAdminDeny,
        Self::AdminUnauthorized,
    ];
}

#[tokio::test]
async fn slice1_negative_matrix() {
    for case in NegativeCase::ALL {
        run_negative(*case).await;
    }
}

async fn run_negative(case: NegativeCase) {
    let df = open_dogfood();
    match case {
        NegativeCase::AdminUnauthorized => {
            let missing = admin_post(
                &df.app,
                "/admin/v1/realms",
                None,
                serde_json::json!({ "name": "x" }),
            )
            .await;
            assert_eq!(
                missing.status(),
                StatusCode::UNAUTHORIZED,
                "{case:?} missing bearer"
            );
            assert_eq!(body_json(missing).await["error"], "unauthorized");

            let bad = admin_post(
                &df.app,
                "/admin/v1/realms",
                Some("not-the-bearer"),
                serde_json::json!({ "name": "x" }),
            )
            .await;
            assert_eq!(
                bad.status(),
                StatusCode::UNAUTHORIZED,
                "{case:?} bad bearer"
            );
            return;
        }
        NegativeCase::CrossRealmAdminDeny => {
            let p = provision(&df).await;
            let cross = admin_get(
                &df.app,
                &format!("/admin/v1/realms/{}/users/{}", p.other_realm_id, p.user_id),
                Some(&df.bearer),
            )
            .await;
            assert_eq!(cross.status(), StatusCode::NOT_FOUND, "{case:?}");
            assert_eq!(body_json(cross).await["error"], "not_found");
            return;
        }
        NegativeCase::BadPassword => {
            let p = provision(&df).await;
            let get = oneshot(
                df.app.clone(),
                Request::builder()
                    .uri(format!("/{}/login", p.realm_id))
                    .body(Body::empty())
                    .expect("req"),
            )
            .await;
            let csrf = cookie_value(&set_cookies(&get), CSRF_COOKIE);
            let body =
                format!("csrf={csrf}&username={USERNAME}&password=wrong-password&return_to=%2F");
            let res = oneshot(
                df.app.clone(),
                Request::builder()
                    .method("POST")
                    .uri(format!("/{}/login", p.realm_id))
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header(header::COOKIE, format!("{CSRF_COOKIE}={csrf}"))
                    .body(Body::from(body))
                    .expect("req"),
            )
            .await;
            assert_eq!(res.status(), StatusCode::OK, "{case:?}");
            let text = body_text(res).await;
            assert!(text.contains("Invalid username or password"), "{case:?}");
            let kinds = event_kinds(df.store.as_ref());
            assert!(kinds.contains(&EventKind::LoginFailed), "{case:?}");
            return;
        }
        _ => {}
    }

    let p = provision(&df).await;
    let sess = login_session(&df.app, &p.realm_id, PASSWORD)
        .await
        .expect("login");

    match case {
        NegativeCase::MissingPkce => {
            let uri = authorize_uri(&p.realm_id, &p.client_id, REDIRECT, None, None);
            let res = oneshot(
                df.app.clone(),
                Request::builder()
                    .uri(uri)
                    .header(header::COOKIE, format!("{SESSION_COOKIE}={sess}"))
                    .body(Body::empty())
                    .expect("req"),
            )
            .await;
            assert_eq!(res.status(), StatusCode::FOUND, "{case:?}");
            let loc = location(&res);
            assert_eq!(
                query_param(&loc, "error").as_deref(),
                Some("invalid_request"),
                "{case:?} loc={loc}"
            );
        }
        NegativeCase::PlainMethod => {
            let uri = authorize_uri(
                &p.realm_id,
                &p.client_id,
                REDIRECT,
                Some("challenge"),
                Some("plain"),
            );
            let res = oneshot(
                df.app.clone(),
                Request::builder()
                    .uri(uri)
                    .header(header::COOKIE, format!("{SESSION_COOKIE}={sess}"))
                    .body(Body::empty())
                    .expect("req"),
            )
            .await;
            assert_eq!(res.status(), StatusCode::FOUND, "{case:?}");
            let loc = location(&res);
            assert_eq!(
                query_param(&loc, "error").as_deref(),
                Some("invalid_request"),
                "{case:?}"
            );
        }
        NegativeCase::RedirectMismatchAuthorize => {
            let challenge = pkce_s256_challenge(PKCE_VERIFIER);
            let uri = authorize_uri(
                &p.realm_id,
                &p.client_id,
                "https://evil.example/cb",
                Some(&challenge),
                Some("S256"),
            );
            let res = oneshot(
                df.app.clone(),
                Request::builder()
                    .uri(uri)
                    .header(header::COOKIE, format!("{SESSION_COOKIE}={sess}"))
                    .body(Body::empty())
                    .expect("req"),
            )
            .await;
            assert_eq!(res.status(), StatusCode::BAD_REQUEST, "{case:?}");
            assert_eq!(body_json(res).await["error"], "invalid_request");
        }
        NegativeCase::WrongRealmClientId => {
            let challenge = pkce_s256_challenge(PKCE_VERIFIER);
            let uri = authorize_uri(
                &p.other_realm_id,
                &p.client_id,
                REDIRECT,
                Some(&challenge),
                Some("S256"),
            );
            let res = oneshot(
                df.app.clone(),
                Request::builder()
                    .uri(uri)
                    .header(header::COOKIE, format!("{SESSION_COOKIE}={sess}"))
                    .body(Body::empty())
                    .expect("req"),
            )
            .await;
            assert_eq!(res.status(), StatusCode::BAD_REQUEST, "{case:?}");
            assert_eq!(body_json(res).await["error"], "invalid_client");
        }
        NegativeCase::PkceVerifierMismatch
        | NegativeCase::TokenRedirectUriMismatch
        | NegativeCase::CodeReplay
        | NegativeCase::ExpiredCode
        | NegativeCase::RevokedRefreshReuse => {
            let code = authorize_for_code(&df.app, &p.realm_id, &p.client_id, &sess, PKCE_VERIFIER)
                .await
                .expect("code");

            match case {
                NegativeCase::PkceVerifierMismatch => {
                    let res = exchange_code(
                        &df.app,
                        &p.realm_id,
                        &p.client_id,
                        &code,
                        "bad-verifier-bbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                        REDIRECT,
                    )
                    .await;
                    assert_eq!(res.status(), StatusCode::BAD_REQUEST, "{case:?}");
                    assert_eq!(body_json(res).await["error"], "invalid_grant");
                }
                NegativeCase::TokenRedirectUriMismatch => {
                    let res = exchange_code(
                        &df.app,
                        &p.realm_id,
                        &p.client_id,
                        &code,
                        PKCE_VERIFIER,
                        "https://other.example/cb",
                    )
                    .await;
                    assert_eq!(res.status(), StatusCode::BAD_REQUEST, "{case:?}");
                    assert_eq!(body_json(res).await["error"], "invalid_grant");
                }
                NegativeCase::CodeReplay => {
                    let first = exchange_code(
                        &df.app,
                        &p.realm_id,
                        &p.client_id,
                        &code,
                        PKCE_VERIFIER,
                        REDIRECT,
                    )
                    .await;
                    assert_eq!(first.status(), StatusCode::OK, "{case:?} first");
                    let second = exchange_code(
                        &df.app,
                        &p.realm_id,
                        &p.client_id,
                        &code,
                        PKCE_VERIFIER,
                        REDIRECT,
                    )
                    .await;
                    assert_eq!(second.status(), StatusCode::BAD_REQUEST, "{case:?} replay");
                    assert_eq!(body_json(second).await["error"], "invalid_grant");
                }
                NegativeCase::ExpiredCode => {
                    df.fake_clock.advance(AUTH_CODE_TTL_PLUS);
                    let res = exchange_code(
                        &df.app,
                        &p.realm_id,
                        &p.client_id,
                        &code,
                        PKCE_VERIFIER,
                        REDIRECT,
                    )
                    .await;
                    assert_eq!(res.status(), StatusCode::BAD_REQUEST, "{case:?}");
                    assert_eq!(body_json(res).await["error"], "invalid_grant");
                }
                NegativeCase::RevokedRefreshReuse => {
                    let token_res = exchange_code(
                        &df.app,
                        &p.realm_id,
                        &p.client_id,
                        &code,
                        PKCE_VERIFIER,
                        REDIRECT,
                    )
                    .await;
                    assert_eq!(token_res.status(), StatusCode::OK, "{case:?}");
                    let tokens = body_json(token_res).await;
                    let refresh = tokens["refresh_token"]
                        .as_str()
                        .expect("refresh")
                        .to_owned();

                    let refresh_body = format!(
                        "grant_type=refresh_token&refresh_token={}&client_id={}",
                        url_encode(&refresh),
                        p.client_id
                    );
                    let ok = oneshot(
                        df.app.clone(),
                        Request::builder()
                            .method("POST")
                            .uri(format!("/{}/token", p.realm_id))
                            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                            .body(Body::from(refresh_body.clone()))
                            .expect("req"),
                    )
                    .await;
                    assert_eq!(ok.status(), StatusCode::OK, "{case:?} first refresh");

                    let reuse = oneshot(
                        df.app.clone(),
                        Request::builder()
                            .method("POST")
                            .uri(format!("/{}/token", p.realm_id))
                            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                            .body(Body::from(refresh_body))
                            .expect("req"),
                    )
                    .await;
                    assert_eq!(reuse.status(), StatusCode::BAD_REQUEST, "{case:?} reuse");
                    assert_eq!(body_json(reuse).await["error"], "invalid_grant");
                }
                _ => unreachable!(),
            }
        }
        NegativeCase::BadPassword
        | NegativeCase::CrossRealmAdminDeny
        | NegativeCase::AdminUnauthorized => unreachable!("handled above"),
    }
}
