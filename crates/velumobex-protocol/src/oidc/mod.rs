//! Realm-scoped OIDC Authorization Code + PKCE endpoints.

mod authorize;
mod discovery;
mod issuer;
mod jwks;
mod logout;
mod token;
mod userinfo;
mod validate;

pub use authorize::{authorize_get, authorize_post};
pub use discovery::discovery;
pub use jwks::jwks;
pub use logout::{logout_get, logout_post};
pub use token::token;
pub use userinfo::userinfo;

pub(crate) use issuer::{issuer_url, unix_secs};
pub(crate) use validate::{parse_client_id, parse_realm_id};

use crate::error::ProtocolError;
use crate::state::ProtocolState;
use velumobex_store::Store;

pub(crate) async fn run_blocking<T, F>(f: F) -> Result<T, ProtocolError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, ProtocolError> + Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| ProtocolError::Internal(e.to_string()))?
}

pub(crate) fn ensure_realm_exists(
    state: &ProtocolState,
    realm_id: &velumobex_domain::RealmId,
) -> Result<(), ProtocolError> {
    let found = state
        .store
        .with_uow(|uow| uow.get_realm(realm_id))
        .map_err(ProtocolError::from)?;
    if found.is_none() {
        return Err(ProtocolError::NotFound);
    }
    Ok(())
}
