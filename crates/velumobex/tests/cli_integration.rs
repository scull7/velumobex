//! CLI integration tests: happy path (exit 0) and unauthorized (non-zero).

use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};
use tempfile::TempDir;
use velumobex::bootstrap::{force_bootstrap, FreshBootstrap};
use velumobex::cli::{run_from_iter, CommandOutcome};
use velumobex::{app, serve_ephemeral};
use velumobex_admin::AdminState;
use velumobex_domain::time::{Clock, FakeClock};
use velumobex_protocol::ProtocolState;
use velumobex_store::SqliteStore;

struct TestServer {
    base_url: String,
    bearer: String,
    _dir: TempDir,
    _handle: tokio::task::JoinHandle<()>,
}

async fn start_server() -> TestServer {
    let dir = TempDir::new().expect("tempdir");
    let clock: Arc<dyn Clock + Send + Sync> = Arc::new(FakeClock::new(
        UNIX_EPOCH + Duration::from_secs(1_700_000_000),
    ));
    let store =
        Arc::new(SqliteStore::open(dir.path().join("cli.db"), Arc::clone(&clock)).expect("open"));
    let fresh: FreshBootstrap = force_bootstrap(store.as_ref(), dir.path()).expect("bootstrap");
    let admin_state = AdminState {
        store: Arc::clone(&store),
        data_dir: dir.path().to_path_buf(),
    };
    let protocol_state = ProtocolState {
        store,
        clock,
        public_base_url: "http://127.0.0.1:0".to_owned(),
        data_dir: dir.path().to_path_buf(),
    };
    let (addr, handle) = serve_ephemeral(admin_state, protocol_state)
        .await
        .expect("serve");
    // Brief yield so the accept loop is ready.
    tokio::task::yield_now().await;
    TestServer {
        base_url: format!("http://{addr}"),
        bearer: fresh.printed_bearer,
        _dir: dir,
        _handle: handle,
    }
}

fn assert_ok_json(outcome: CommandOutcome) -> serde_json::Value {
    match outcome {
        CommandOutcome::Ok(success) => {
            let rendered = success.render();
            assert!(!rendered.is_empty());
            serde_json::from_str(&rendered).unwrap_or_else(|e| {
                panic!("expected JSON stdout, got {rendered:?}: {e}");
            })
        }
        CommandOutcome::Err(e) => panic!("expected success, got error: {e}"),
    }
}

fn outcome_exit(outcome: &CommandOutcome) -> i32 {
    outcome.exit_code()
}

#[tokio::test]
async fn cli_happy_path_realm_user_client_json_parses() {
    let server = start_server().await;
    let base = &server.base_url;
    let bearer = &server.bearer;

    let status = run_from_iter([
        "velumobex",
        "bootstrap-status",
        "--base-url",
        base,
        "--json",
    ])
    .await;
    let status_json = assert_ok_json(status);
    assert_eq!(status_json["ok"], true);
    assert_eq!(status_json["body"], "ok");

    let whoami = run_from_iter([
        "velumobex",
        "admin",
        "whoami",
        "--base-url",
        base,
        "--bearer",
        bearer,
        "--json",
    ])
    .await;
    let whoami_json = assert_ok_json(whoami);
    assert_eq!(whoami_json["authenticated"], true);
    assert_eq!(whoami_json["auth"], "bootstrap_bearer");

    let realm = run_from_iter([
        "velumobex",
        "admin",
        "realm",
        "create",
        "--name",
        "app",
        "--base-url",
        base,
        "--bearer",
        bearer,
        "--json",
    ])
    .await;
    let realm_json = assert_ok_json(realm);
    assert_eq!(realm_json["name"], "app");
    let realm_id = realm_json["id"].as_str().expect("realm id").to_owned();
    assert!(realm_id.starts_with("realm_"));

    let get_realm = run_from_iter([
        "velumobex",
        "admin",
        "realm",
        "get",
        "--id",
        &realm_id,
        "--base-url",
        base,
        "--bearer",
        bearer,
        "--json",
    ])
    .await;
    let get_realm_json = assert_ok_json(get_realm);
    assert_eq!(get_realm_json["id"], realm_id);
    assert_eq!(get_realm_json["name"], "app");

    let user = run_from_iter([
        "velumobex",
        "admin",
        "user",
        "create",
        "--realm",
        &realm_id,
        "--username",
        "alice",
        "--password",
        "s3cret-password",
        "--base-url",
        base,
        "--bearer",
        bearer,
        "--json",
    ])
    .await;
    let user_json = assert_ok_json(user);
    assert_eq!(user_json["username"], "alice");
    assert_eq!(user_json["realm_id"], realm_id);
    let user_id = user_json["id"].as_str().expect("user id").to_owned();
    assert!(user_id.starts_with("void_"));
    let user_body = user_json.to_string();
    assert!(!user_body.contains("s3cret-password"));
    assert!(!user_body.contains("password"));

    let get_user = run_from_iter([
        "velumobex",
        "admin",
        "user",
        "get",
        "--realm",
        &realm_id,
        "--id",
        &user_id,
        "--base-url",
        base,
        "--bearer",
        bearer,
        "--json",
    ])
    .await;
    assert_eq!(assert_ok_json(get_user)["id"], user_id);

    let client = run_from_iter([
        "velumobex",
        "admin",
        "client",
        "create",
        "--realm",
        &realm_id,
        "--redirect-uri",
        "https://app.example/cb",
        "--redirect-uri",
        "https://app.example/cb2",
        "--base-url",
        base,
        "--bearer",
        bearer,
        "--json",
    ])
    .await;
    let client_json = assert_ok_json(client);
    assert_eq!(client_json["public"], true);
    assert_eq!(client_json["realm_id"], realm_id);
    let client_id = client_json["id"].as_str().expect("client id").to_owned();
    assert!(client_id.starts_with("client_"));
    assert!(client_json.get("secret").is_none());

    let get_client = run_from_iter([
        "velumobex",
        "admin",
        "client",
        "get",
        "--realm",
        &realm_id,
        "--id",
        &client_id,
        "--base-url",
        base,
        "--bearer",
        bearer,
        "--json",
    ])
    .await;
    let get_client_json = assert_ok_json(get_client);
    assert_eq!(get_client_json["id"], client_id);
    assert_eq!(
        get_client_json["redirect_uris"],
        serde_json::json!(["https://app.example/cb", "https://app.example/cb2"])
    );

    let list_realms = run_from_iter([
        "velumobex",
        "admin",
        "realm",
        "list",
        "--base-url",
        base,
        "--bearer",
        bearer,
        "--json",
    ])
    .await;
    let list_realms_json = assert_ok_json(list_realms);
    assert!(list_realms_json
        .as_array()
        .expect("realms array")
        .iter()
        .any(|r| r["id"] == realm_id));

    let list_users = run_from_iter([
        "velumobex",
        "admin",
        "user",
        "list",
        "--realm",
        &realm_id,
        "--base-url",
        base,
        "--bearer",
        bearer,
        "--json",
    ])
    .await;
    let list_users_json = assert_ok_json(list_users);
    assert!(list_users_json
        .as_array()
        .expect("users array")
        .iter()
        .any(|u| u["id"] == user_id));

    let list_clients = run_from_iter([
        "velumobex",
        "admin",
        "client",
        "list",
        "--realm",
        &realm_id,
        "--base-url",
        base,
        "--bearer",
        bearer,
        "--json",
    ])
    .await;
    let list_clients_json = assert_ok_json(list_clients);
    assert!(list_clients_json
        .as_array()
        .expect("clients array")
        .iter()
        .any(|c| c["id"] == client_id));
}

#[tokio::test]
async fn cli_unauthorized_exits_nonzero() {
    let server = start_server().await;
    let base = &server.base_url;

    let missing = run_from_iter([
        "velumobex",
        "admin",
        "realm",
        "create",
        "--name",
        "x",
        "--base-url",
        base,
        "--json",
    ])
    .await;
    assert_ne!(outcome_exit(&missing), 0);
    assert!(matches!(missing, CommandOutcome::Err(_)));
    if let CommandOutcome::Err(e) = &missing {
        assert!(e.is_unauthorized(), "expected unauthorized, got {e}");
    }

    let bad = run_from_iter([
        "velumobex",
        "admin",
        "realm",
        "create",
        "--name",
        "x",
        "--base-url",
        base,
        "--bearer",
        "totally-wrong-token",
        "--json",
    ])
    .await;
    assert_ne!(outcome_exit(&bad), 0);
    if let CommandOutcome::Err(e) = &bad {
        assert!(e.is_unauthorized(), "expected unauthorized, got {e}");
        assert_eq!(e.exit_code(), 2);
    } else {
        panic!("expected error");
    }

    let whoami_bad = run_from_iter([
        "velumobex",
        "admin",
        "whoami",
        "--base-url",
        base,
        "--bearer",
        "nope",
        "--json",
    ])
    .await;
    assert_ne!(outcome_exit(&whoami_bad), 0);

    let list_unauth = run_from_iter([
        "velumobex",
        "admin",
        "realm",
        "list",
        "--base-url",
        base,
        "--bearer",
        "totally-wrong-token",
        "--json",
    ])
    .await;
    assert_ne!(outcome_exit(&list_unauth), 0);
    if let CommandOutcome::Err(e) = &list_unauth {
        assert!(e.is_unauthorized(), "expected unauthorized, got {e}");
    } else {
        panic!("expected error");
    }
}

#[tokio::test]
async fn cli_login_writes_credentials_used_by_later_command() {
    let server = start_server().await;
    let base = &server.base_url;
    let dir = TempDir::new().expect("creds dir");
    let creds = dir.path().join("credentials");

    let login = run_from_iter([
        "velumobex",
        "admin",
        "login",
        "--bearer",
        &server.bearer,
        "--credentials-file",
        creds.to_str().expect("utf8 path"),
        "--json",
    ])
    .await;
    let login_json = assert_ok_json(login);
    assert_eq!(login_json["ok"], true);

    let whoami = run_from_iter([
        "velumobex",
        "admin",
        "whoami",
        "--base-url",
        base,
        "--credentials-file",
        creds.to_str().expect("utf8 path"),
        "--json",
    ])
    .await;
    assert_eq!(assert_ok_json(whoami)["authenticated"], true);
}

#[tokio::test]
async fn healthz_still_reachable_via_app_router() {
    // Smoke that moving `app` into the lib did not break the public surface.
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    let dir = TempDir::new().expect("tempdir");
    let clock: Arc<dyn Clock + Send + Sync> = Arc::new(FakeClock::new(
        UNIX_EPOCH + Duration::from_secs(1_700_000_000),
    ));
    let store =
        Arc::new(SqliteStore::open(dir.path().join("h.db"), Arc::clone(&clock)).expect("open"));
    let admin = AdminState {
        store: Arc::clone(&store),
        data_dir: dir.path().to_path_buf(),
    };
    let protocol = ProtocolState {
        store,
        clock,
        public_base_url: "http://127.0.0.1:8080".to_owned(),
        data_dir: dir.path().to_path_buf(),
    };
    let response = app(admin, protocol)
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let body = response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    assert_eq!(&body[..], b"ok");
}
