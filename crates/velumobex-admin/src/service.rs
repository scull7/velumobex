//! Admin create/get use-cases (sync; called from handlers via `spawn_blocking`).

use crate::dto::{
    ClientResponse, CreateClientRequest, CreateRealmRequest, CreateUserRequest, RealmResponse,
    UserResponse,
};
use crate::error::AdminError;
use crate::keys::write_private_seed;
use crate::state::AdminState;
use std::str::FromStr;
use velumobex_crypto::{hash_password, SigningKeypair};
use velumobex_domain::{
    Actor, Client, ClientId, Credential, EventKind, EventPayload, KeyId, NewEvent, Realm, RealmId,
    SigningKeyMeta, SigningKeyRecord, User, VoidId,
};
use velumobex_store::{Store, StoreError};

/// Creates a realm and provisions a per-realm signing key + seed file.
pub fn create_realm(
    state: &AdminState,
    body: CreateRealmRequest,
) -> Result<RealmResponse, AdminError> {
    let name = body.name.trim().to_owned();
    if name.is_empty() {
        return Err(AdminError::BadRequest("name is required".to_owned()));
    }

    let realm_id = RealmId::generate()?;
    let signing_key_id = KeyId::generate()?;
    let kid = signing_key_id.as_str().to_owned();

    let keypair = SigningKeypair::generate()?;
    let public_jwk = keypair.public_jwk(&kid)?;
    let private_key_path =
        write_private_seed(&state.data_dir, &signing_key_id, &keypair.to_seed())?;

    let realm = Realm {
        id: realm_id.clone(),
        name: name.clone(),
    };
    let signing_key = SigningKeyRecord {
        meta: SigningKeyMeta {
            id: signing_key_id,
            realm_id: realm_id.clone(),
            kid,
        },
        public_jwk,
        private_key_path: private_key_path.to_string_lossy().into_owned(),
    };
    let event = NewEvent {
        kind: EventKind::RealmCreated,
        realm_id: Some(realm_id.clone()),
        actor: Actor::System,
        payload: EventPayload::RealmCreated {
            realm_id: realm_id.clone(),
            name: name.clone(),
        },
    };

    flatten_uow(state.store.with_uow(|uow| {
        if uow.get_realm_by_name(&name)?.is_some() {
            return Ok(Err(AdminError::Conflict(format!(
                "realm name `{name}` already exists"
            ))));
        }
        uow.put_realm(realm)?;
        uow.put_signing_key(signing_key)?;
        uow.append_event(event)?;
        Ok(Ok(()))
    }))?;

    Ok(RealmResponse {
        id: realm_id.to_string(),
        name,
    })
}

/// Loads a realm by id.
pub fn get_realm(state: &AdminState, realm_id: &str) -> Result<RealmResponse, AdminError> {
    let id = parse_realm_id(realm_id)?;
    let realm = state
        .store
        .with_uow(|uow| uow.get_realm(&id))?
        .ok_or(AdminError::NotFound)?;
    Ok(RealmResponse {
        id: realm.id.to_string(),
        name: realm.name,
    })
}

/// Lists all realms (name ascending).
pub fn list_realms(state: &AdminState) -> Result<Vec<RealmResponse>, AdminError> {
    let realms = state.store.with_uow(|uow| uow.list_realms())?;
    Ok(realms
        .into_iter()
        .map(|r| RealmResponse {
            id: r.id.to_string(),
            name: r.name,
        })
        .collect())
}

/// Creates a user with an initial password (hash only at rest).
pub fn create_user(
    state: &AdminState,
    realm_id: &str,
    body: CreateUserRequest,
) -> Result<UserResponse, AdminError> {
    let realm_id = parse_realm_id(realm_id)?;
    if body.password.is_empty() {
        return Err(AdminError::BadRequest("password is required".to_owned()));
    }
    let username = normalize_optional(body.username);
    let email = normalize_optional(body.email);

    let user_id = VoidId::generate()?;
    let handle = format!("user:{}", user_id.as_str());
    let password_hash = hash_password(&body.password)?;

    let user = User {
        id: user_id.clone(),
        realm_id: realm_id.clone(),
        username: username.clone(),
        email: email.clone(),
        credential_handle: Some(handle.clone()),
        disabled: false,
    };
    let credential = Credential {
        handle,
        password_hash,
    };
    let event = NewEvent {
        kind: EventKind::UserCreated,
        realm_id: Some(realm_id.clone()),
        actor: Actor::System,
        payload: EventPayload::UserCreated {
            user_id: user_id.clone(),
            realm_id: realm_id.clone(),
        },
    };

    flatten_uow(state.store.with_uow(|uow| {
        if uow.get_realm(&realm_id)?.is_none() {
            return Ok(Err(AdminError::NotFound));
        }
        if let Some(ref uname) = username {
            if uow.find_user_by_username(&realm_id, uname)?.is_some() {
                return Ok(Err(AdminError::Conflict(format!(
                    "username `{uname}` already exists in realm"
                ))));
            }
        }
        uow.put_user(user)?;
        uow.put_credential(credential)?;
        uow.append_event(event)?;
        Ok(Ok(()))
    }))?;

    Ok(UserResponse {
        id: user_id.to_string(),
        realm_id: realm_id.to_string(),
        username,
        email,
        disabled: false,
    })
}

/// Loads a user; wrong realm yields 404 (IDOR-safe).
pub fn get_user(
    state: &AdminState,
    realm_id: &str,
    user_id: &str,
) -> Result<UserResponse, AdminError> {
    let realm_id = parse_realm_id(realm_id)?;
    let user_id = parse_void_id(user_id)?;
    let user = state
        .store
        .with_uow(|uow| uow.get_user(&user_id))?
        .ok_or(AdminError::NotFound)?;
    if user.realm_id != realm_id {
        return Err(AdminError::NotFound);
    }
    Ok(UserResponse {
        id: user.id.to_string(),
        realm_id: user.realm_id.to_string(),
        username: user.username,
        email: user.email,
        disabled: user.disabled,
    })
}

/// Lists users in a realm; missing realm yields 404.
pub fn list_users(state: &AdminState, realm_id: &str) -> Result<Vec<UserResponse>, AdminError> {
    let realm_id = parse_realm_id(realm_id)?;
    let users = state.store.with_uow(|uow| {
        if uow.get_realm(&realm_id)?.is_none() {
            return Ok(Err(AdminError::NotFound));
        }
        Ok(Ok(uow.list_users(&realm_id)?))
    });
    let users = flatten_uow(users)?;
    Ok(users
        .into_iter()
        .map(|u| UserResponse {
            id: u.id.to_string(),
            realm_id: u.realm_id.to_string(),
            username: u.username,
            email: u.email,
            disabled: u.disabled,
        })
        .collect())
}

/// Creates a public client with required redirect URIs.
pub fn create_client(
    state: &AdminState,
    realm_id: &str,
    body: CreateClientRequest,
) -> Result<ClientResponse, AdminError> {
    let realm_id = parse_realm_id(realm_id)?;
    let redirect_uris = body
        .redirect_uris
        .into_iter()
        .map(|u| u.trim().to_owned())
        .filter(|u| !u.is_empty())
        .collect::<Vec<_>>();
    if redirect_uris.is_empty() {
        return Err(AdminError::BadRequest(
            "redirect_uris must be a non-empty array".to_owned(),
        ));
    }

    let client_id = ClientId::generate()?;
    let client = Client::public(client_id.clone(), realm_id.clone(), redirect_uris.clone());
    let event = NewEvent {
        kind: EventKind::ClientCreated,
        realm_id: Some(realm_id.clone()),
        actor: Actor::System,
        payload: EventPayload::ClientCreated {
            client_id: client_id.clone(),
            realm_id: realm_id.clone(),
        },
    };

    flatten_uow(state.store.with_uow(|uow| {
        if uow.get_realm(&realm_id)?.is_none() {
            return Ok(Err(AdminError::NotFound));
        }
        uow.put_client(client)?;
        uow.append_event(event)?;
        Ok(Ok(()))
    }))?;

    Ok(ClientResponse {
        id: client_id.to_string(),
        realm_id: realm_id.to_string(),
        redirect_uris,
        public: true,
    })
}

/// Loads a client; wrong realm yields 404 (IDOR-safe).
pub fn get_client(
    state: &AdminState,
    realm_id: &str,
    client_id: &str,
) -> Result<ClientResponse, AdminError> {
    let realm_id = parse_realm_id(realm_id)?;
    let client_id = parse_client_id(client_id)?;
    let client = state
        .store
        .with_uow(|uow| uow.get_client(&client_id))?
        .ok_or(AdminError::NotFound)?;
    if client.realm_id != realm_id {
        return Err(AdminError::NotFound);
    }
    Ok(ClientResponse {
        id: client.id.to_string(),
        realm_id: client.realm_id.to_string(),
        redirect_uris: client.redirect_uris,
        public: client.public,
    })
}

/// Lists clients in a realm; missing realm yields 404.
pub fn list_clients(state: &AdminState, realm_id: &str) -> Result<Vec<ClientResponse>, AdminError> {
    let realm_id = parse_realm_id(realm_id)?;
    let clients = state.store.with_uow(|uow| {
        if uow.get_realm(&realm_id)?.is_none() {
            return Ok(Err(AdminError::NotFound));
        }
        Ok(Ok(uow.list_clients(&realm_id)?))
    });
    let clients = flatten_uow(clients)?;
    Ok(clients
        .into_iter()
        .map(|c| ClientResponse {
            id: c.id.to_string(),
            realm_id: c.realm_id.to_string(),
            redirect_uris: c.redirect_uris,
            public: c.public,
        })
        .collect())
}

fn flatten_uow<T>(result: Result<Result<T, AdminError>, StoreError>) -> Result<T, AdminError> {
    match result {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(err)) => Err(err),
        Err(err) => Err(AdminError::from(err)),
    }
}

fn parse_realm_id(raw: &str) -> Result<RealmId, AdminError> {
    RealmId::from_str(raw).map_err(|_| AdminError::NotFound)
}

fn parse_void_id(raw: &str) -> Result<VoidId, AdminError> {
    VoidId::from_str(raw).map_err(|_| AdminError::NotFound)
}

fn parse_client_id(raw: &str) -> Result<ClientId, AdminError> {
    ClientId::from_str(raw).map_err(|_| AdminError::NotFound)
}

fn normalize_optional(value: Option<String>) -> Option<String> {
    value.and_then(|s| {
        let trimmed = s.trim().to_owned();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        }
    })
}
