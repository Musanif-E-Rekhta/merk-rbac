//! Storage-agnostic RBAC core.
//!
//! Defines a `RbacStore` trait that returns roles + permissions for a user.
//! Concrete impls live in your storage crate (SurrealDB, Postgres, …). The
//! `Authorizer` builds on the store to provide ergonomic permission checks.
//!
//! Permission strings follow the convention `domain:action` (e.g.
//! `admin:jobs`, `books:publish`). `Authorizer::require_any` is a coarse
//! gate — pass any admin permission to check role membership.

use async_trait::async_trait;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum RbacError {
    #[error("storage: {0}")]
    Storage(String),
    #[error("required permission not granted: {0}")]
    Forbidden(String),
}

/// User → role and permission lookups. Implement against your DB.
#[async_trait]
pub trait RbacStore: Send + Sync {
    /// Role names assigned to this user.
    async fn user_roles(&self, user_id: &str) -> Result<Vec<String>, RbacError>;

    /// Permission strings granted to this user transitively through roles.
    async fn user_permissions(&self, user_id: &str) -> Result<Vec<String>, RbacError>;
}

pub struct Authorizer<S: RbacStore> {
    store: S,
}

impl<S: RbacStore> Authorizer<S> {
    pub fn new(store: S) -> Self {
        Self { store }
    }

    pub fn store(&self) -> &S {
        &self.store
    }

    pub async fn user_roles(&self, user_id: &str) -> Result<Vec<String>, RbacError> {
        self.store.user_roles(user_id).await
    }

    /// Return Ok if the user has the given permission, otherwise `Forbidden`.
    pub async fn require(&self, user_id: &str, permission: &str) -> Result<(), RbacError> {
        let perms = self.store.user_permissions(user_id).await?;
        if perms.iter().any(|p| p == permission) {
            Ok(())
        } else {
            Err(RbacError::Forbidden(permission.to_string()))
        }
    }

    /// Return Ok if the user has any of the listed permissions.
    pub async fn require_any(
        &self,
        user_id: &str,
        permissions: &[&str],
    ) -> Result<(), RbacError> {
        let perms = self.store.user_permissions(user_id).await?;
        if perms.iter().any(|p| permissions.contains(&p.as_str())) {
            Ok(())
        } else {
            Err(RbacError::Forbidden(permissions.join(",")))
        }
    }

    /// Convenience: check `admin:jobs` (the coarse admin gate used by the
    /// merk admin UI).
    pub async fn require_admin(&self, user_id: &str) -> Result<(), RbacError> {
        self.require(user_id, "admin:jobs").await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Stub {
        perms: Vec<String>,
    }

    #[async_trait]
    impl RbacStore for Stub {
        async fn user_roles(&self, _: &str) -> Result<Vec<String>, RbacError> {
            Ok(vec!["editor".into()])
        }
        async fn user_permissions(&self, _: &str) -> Result<Vec<String>, RbacError> {
            Ok(self.perms.clone())
        }
    }

    #[tokio::test]
    async fn require_succeeds_when_perm_present() {
        let auth = Authorizer::new(Stub {
            perms: vec!["admin:jobs".into()],
        });
        assert!(auth.require("u1", "admin:jobs").await.is_ok());
    }

    #[tokio::test]
    async fn require_fails_when_perm_absent() {
        let auth = Authorizer::new(Stub { perms: vec![] });
        assert!(matches!(
            auth.require("u1", "admin:jobs").await,
            Err(RbacError::Forbidden(_))
        ));
    }
}
