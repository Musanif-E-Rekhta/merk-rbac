# merk-rbac

Storage-agnostic RBAC core. Implement `RbacStore` for your DB; wrap it in `Authorizer` for permission checks.

```rust
use merk_rbac::{Authorizer, RbacStore};

let auth = Authorizer::new(MyStore::new(db));
auth.require_admin("user:abc").await?;          // Ok or RbacError::Forbidden
auth.require_any("user:abc", &["books:publish", "admin:jobs"]).await?;
```

Permission strings are `domain:action`. The library has no opinion on storage — SurrealDB graph traversal, a Postgres join, an in-memory map all work.

## License

CC0-1.0
