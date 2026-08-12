//! Admin HTTP surface for Velumobex (create/get realms, users, public clients).

mod auth;
mod dto;
mod error;
mod handlers;
mod keys;
mod service;
mod state;

pub use auth::{verify_bootstrap_bearer, BOOTSTRAP_BEARER_HANDLE};
pub use dto::{
    ClientResponse, CreateClientRequest, CreateRealmRequest, CreateUserRequest, RealmResponse,
    UserResponse,
};
pub use error::{AdminError, ErrorBody};
pub use state::AdminState;

use axum::middleware;
use axum::routing::{get, post};
use axum::Router;

/// Builds the admin REST router (`/admin/v1/...`) with bootstrap bearer auth.
pub fn router(state: AdminState) -> Router {
    Router::new()
        .route(
            "/admin/v1/realms",
            post(handlers::create_realm).get(handlers::list_realms),
        )
        .route("/admin/v1/realms/{realm_id}", get(handlers::get_realm))
        .route(
            "/admin/v1/realms/{realm_id}/users",
            post(handlers::create_user).get(handlers::list_users),
        )
        .route(
            "/admin/v1/realms/{realm_id}/users/{user_id}",
            get(handlers::get_user),
        )
        .route(
            "/admin/v1/realms/{realm_id}/clients",
            post(handlers::create_client).get(handlers::list_clients),
        )
        .route(
            "/admin/v1/realms/{realm_id}/clients/{client_id}",
            get(handlers::get_client),
        )
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth::require_bootstrap_bearer,
        ))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use http_body_util::BodyExt;
    use serde_json::{json, Value};
    use std::sync::Arc;
    use std::time::{Duration, UNIX_EPOCH};
    use tempfile::TempDir;
    use tower::ServiceExt;
    use velumobex_crypto::hash_refresh_token;
    use velumobex_domain::time::{Clock, FakeClock};
    use velumobex_domain::{Credential, EventKind, EventPayload};
    use velumobex_store::{SqliteStore, Store};

    const BEARER: &str = "test-bootstrap-bearer-token";

    fn open_store(dir: &TempDir) -> SqliteStore {
        let clock: Arc<dyn Clock + Send + Sync> = Arc::new(FakeClock::new(
            UNIX_EPOCH + Duration::from_secs(1_700_000_000),
        ));
        SqliteStore::open(dir.path().join("admin.db"), clock).expect("open store")
    }

    fn seed_bearer(store: &SqliteStore) {
        let hash = hash_refresh_token(BEARER);
        store
            .with_uow(|uow| {
                uow.put_credential(Credential {
                    handle: BOOTSTRAP_BEARER_HANDLE.to_owned(),
                    password_hash: hash,
                })?;
                // Event required for dirty UoW — use bootstrap kind with dummy realm.
                use velumobex_domain::{Actor, NewEvent, RealmId};
                let realm_id = RealmId::generate().expect("id");
                uow.append_event(NewEvent {
                    kind: EventKind::Bootstrap,
                    realm_id: Some(realm_id.clone()),
                    actor: Actor::System,
                    payload: EventPayload::Bootstrap {
                        ops_realm_id: realm_id,
                    },
                })?;
                Ok(())
            })
            .expect("seed bearer");
    }

    fn state(dir: &TempDir, store: SqliteStore) -> AdminState {
        AdminState {
            store: Arc::new(store),
            data_dir: dir.path().to_path_buf(),
        }
    }

    async fn json_body(response: axum::response::Response) -> Value {
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        serde_json::from_slice(&bytes).expect("json")
    }

    async fn post_json(
        app: &Router,
        uri: &str,
        bearer: Option<&str>,
        body: Value,
    ) -> axum::response::Response {
        let mut builder = Request::builder()
            .method("POST")
            .uri(uri)
            .header("content-type", "application/json");
        if let Some(token) = bearer {
            builder = builder.header("authorization", format!("Bearer {token}"));
        }
        app.clone()
            .oneshot(builder.body(Body::from(body.to_string())).expect("request"))
            .await
            .expect("response")
    }

    async fn get_auth(app: &Router, uri: &str, bearer: Option<&str>) -> axum::response::Response {
        let mut builder = Request::builder().method("GET").uri(uri);
        if let Some(token) = bearer {
            builder = builder.header("authorization", format!("Bearer {token}"));
        }
        app.clone()
            .oneshot(builder.body(Body::empty()).expect("request"))
            .await
            .expect("response")
    }

    #[tokio::test]
    async fn create_realm_user_client_happy_201() {
        let dir = TempDir::new().expect("tempdir");
        let store = open_store(&dir);
        seed_bearer(&store);
        let app = router(state(&dir, store));

        let realm_res = post_json(
            &app,
            "/admin/v1/realms",
            Some(BEARER),
            json!({ "name": "app" }),
        )
        .await;
        assert_eq!(realm_res.status(), StatusCode::CREATED);
        let realm = json_body(realm_res).await;
        assert_eq!(realm["name"], "app");
        let realm_id = realm["id"].as_str().expect("id").to_owned();
        assert!(realm_id.starts_with("realm_"));

        let get_realm = get_auth(&app, &format!("/admin/v1/realms/{realm_id}"), Some(BEARER)).await;
        assert_eq!(get_realm.status(), StatusCode::OK);
        assert_eq!(json_body(get_realm).await["name"], "app");

        let user_res = post_json(
            &app,
            &format!("/admin/v1/realms/{realm_id}/users"),
            Some(BEARER),
            json!({
                "username": "alice",
                "password": "s3cret-password"
            }),
        )
        .await;
        assert_eq!(user_res.status(), StatusCode::CREATED);
        let user = json_body(user_res).await;
        assert_eq!(user["username"], "alice");
        assert_eq!(user["realm_id"], realm_id);
        assert!(user["id"].as_str().unwrap().starts_with("void_"));
        assert!(user.get("password").is_none());
        let user_body = serde_json::to_string(&user).expect("ser");
        assert!(!user_body.contains("s3cret-password"));
        assert!(!user_body.contains("password"));

        let user_id = user["id"].as_str().unwrap().to_owned();
        let get_user = get_auth(
            &app,
            &format!("/admin/v1/realms/{realm_id}/users/{user_id}"),
            Some(BEARER),
        )
        .await;
        assert_eq!(get_user.status(), StatusCode::OK);

        let client_res = post_json(
            &app,
            &format!("/admin/v1/realms/{realm_id}/clients"),
            Some(BEARER),
            json!({ "redirect_uris": ["https://app.example/cb"] }),
        )
        .await;
        assert_eq!(client_res.status(), StatusCode::CREATED);
        let client = json_body(client_res).await;
        assert_eq!(client["public"], true);
        assert!(client["id"].as_str().unwrap().starts_with("client_"));
        assert!(client.get("secret").is_none());
        let client_id = client["id"].as_str().unwrap().to_owned();

        let get_client = get_auth(
            &app,
            &format!("/admin/v1/realms/{realm_id}/clients/{client_id}"),
            Some(BEARER),
        )
        .await;
        assert_eq!(get_client.status(), StatusCode::OK);

        let list_realms = get_auth(&app, "/admin/v1/realms", Some(BEARER)).await;
        assert_eq!(list_realms.status(), StatusCode::OK);
        let realms = json_body(list_realms).await;
        assert!(realms
            .as_array()
            .expect("array")
            .iter()
            .any(|r| r["id"] == realm_id));

        let list_users = get_auth(
            &app,
            &format!("/admin/v1/realms/{realm_id}/users"),
            Some(BEARER),
        )
        .await;
        assert_eq!(list_users.status(), StatusCode::OK);
        let users = json_body(list_users).await;
        assert!(users
            .as_array()
            .expect("array")
            .iter()
            .any(|u| u["id"] == user_id));

        let list_clients = get_auth(
            &app,
            &format!("/admin/v1/realms/{realm_id}/clients"),
            Some(BEARER),
        )
        .await;
        assert_eq!(list_clients.status(), StatusCode::OK);
        let clients = json_body(list_clients).await;
        assert!(clients
            .as_array()
            .expect("array")
            .iter()
            .any(|c| c["id"] == client_id));

        // Signing key seed exists under data_dir/keys
        let keys_dir = dir.path().join("keys");
        let seeds: Vec<_> = std::fs::read_dir(&keys_dir)
            .expect("keys dir")
            .map(|e| e.expect("entry").path())
            .filter(|p| p.extension().is_some_and(|e| e == "seed"))
            .collect();
        assert_eq!(seeds.len(), 1);
    }

    #[tokio::test]
    async fn missing_or_bad_bearer_returns_401() {
        let dir = TempDir::new().expect("tempdir");
        let store = open_store(&dir);
        seed_bearer(&store);
        let app = router(state(&dir, store));

        let missing = post_json(&app, "/admin/v1/realms", None, json!({ "name": "x" })).await;
        assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);
        let body = json_body(missing).await;
        assert_eq!(body["error"], "unauthorized");

        let bad = post_json(
            &app,
            "/admin/v1/realms",
            Some("wrong-token"),
            json!({ "name": "x" }),
        )
        .await;
        assert_eq!(bad.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(json_body(bad).await["error"], "unauthorized");
    }

    #[tokio::test]
    async fn cross_realm_get_returns_404() {
        let dir = TempDir::new().expect("tempdir");
        let store = open_store(&dir);
        seed_bearer(&store);
        let app = router(state(&dir, store));

        let r1 = post_json(
            &app,
            "/admin/v1/realms",
            Some(BEARER),
            json!({ "name": "one" }),
        )
        .await;
        let realm_a = json_body(r1).await["id"].as_str().unwrap().to_owned();

        let r2 = post_json(
            &app,
            "/admin/v1/realms",
            Some(BEARER),
            json!({ "name": "two" }),
        )
        .await;
        let realm_b = json_body(r2).await["id"].as_str().unwrap().to_owned();

        let user_res = post_json(
            &app,
            &format!("/admin/v1/realms/{realm_a}/users"),
            Some(BEARER),
            json!({ "password": "pw-long-enough" }),
        )
        .await;
        let user_id = json_body(user_res).await["id"].as_str().unwrap().to_owned();

        let client_res = post_json(
            &app,
            &format!("/admin/v1/realms/{realm_a}/clients"),
            Some(BEARER),
            json!({ "redirect_uris": ["https://a.example/cb"] }),
        )
        .await;
        let client_id = json_body(client_res).await["id"]
            .as_str()
            .unwrap()
            .to_owned();

        let cross_user = get_auth(
            &app,
            &format!("/admin/v1/realms/{realm_b}/users/{user_id}"),
            Some(BEARER),
        )
        .await;
        assert_eq!(cross_user.status(), StatusCode::NOT_FOUND);
        assert_eq!(json_body(cross_user).await["error"], "not_found");

        let cross_client = get_auth(
            &app,
            &format!("/admin/v1/realms/{realm_b}/clients/{client_id}"),
            Some(BEARER),
        )
        .await;
        assert_eq!(cross_client.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn create_emits_domain_events() {
        let dir = TempDir::new().expect("tempdir");
        let store = open_store(&dir);
        seed_bearer(&store);
        let app_state = state(&dir, store);
        let store = Arc::clone(&app_state.store);
        let app = router(app_state);

        let realm = json_body(
            post_json(
                &app,
                "/admin/v1/realms",
                Some(BEARER),
                json!({ "name": "events" }),
            )
            .await,
        )
        .await;
        let realm_id = realm["id"].as_str().unwrap().to_owned();

        let _ = post_json(
            &app,
            &format!("/admin/v1/realms/{realm_id}/users"),
            Some(BEARER),
            json!({ "password": "pw" }),
        )
        .await;
        let _ = post_json(
            &app,
            &format!("/admin/v1/realms/{realm_id}/clients"),
            Some(BEARER),
            json!({ "redirect_uris": ["https://e.example/cb"] }),
        )
        .await;

        store
            .with_uow(|uow| {
                let events = uow.list_events(None, 50)?;
                let kinds: Vec<_> = events.iter().map(|e| e.kind).collect();
                assert!(kinds.contains(&EventKind::RealmCreated));
                assert!(kinds.contains(&EventKind::UserCreated));
                assert!(kinds.contains(&EventKind::ClientCreated));
                Ok(())
            })
            .expect("events");
    }
}
