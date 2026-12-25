use crate::{error::ApiError, security::authentication::AuthenticatedAccount};
use axum::{
    Extension,
    body::Body,
    http::Request,
    middleware::Next,
    response::{IntoResponse, Response},
};

#[derive(Clone, Debug)]
pub struct ResourceOwnerId(pub String);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthorizationError {
    NotOwner,
}

/// Route middleware for account-owned resources. A route-specific server-side
/// extractor must insert `ResourceOwnerId` from the resource record, never from
/// an untrusted owner-id request field.
pub async fn require_resource_owner(
    Extension(account): Extension<AuthenticatedAccount>,
    Extension(owner): Extension<ResourceOwnerId>,
    request: Request<Body>,
    next: Next,
) -> Response {
    if require_owner(&account.id, &owner.0).is_err() {
        return ApiError::forbidden().into_response();
    }
    next.run(request).await
}

/// Enforces the owner boundary for APIs that operate on account-owned data.
///
/// This is intentionally limited to ownership checks. Profile sharing permissions
/// remain unimplemented until the dedicated sharing roadmap task.
pub fn require_owner(
    authenticated_account_id: &str,
    resource_owner_id: &str,
) -> Result<(), AuthorizationError> {
    if authenticated_account_id == resource_owner_id {
        Ok(())
    } else {
        Err(AuthorizationError::NotOwner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owner_authorization_requires_exact_account_identity() {
        assert_eq!(require_owner("account-a", "account-a"), Ok(()));
        assert_eq!(
            require_owner("account-a", "account-b"),
            Err(AuthorizationError::NotOwner)
        );
    }
}
