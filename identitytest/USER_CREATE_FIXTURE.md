# Explicit ordinary user creation

`IdentitytestUserCreate` submits one existing `identity.UserCreateRequest`
through the disposable fixture's configured `*identity.UserCreationService`.
Convert that original request to `identitytest.UserCreateRequest`; its native
underlying structure preserves every supported field, including optional
trusted metadata supplied by a compatible core version.

The caller supplies the original command/user IDs, tenant, schema, fields and
trusted `ActorScope`. The helper creates no authority, credentials or identity
defaults. `NewUserFixtureData` can supply synthetic name/email inputs when the
fixture's schema supports them; these strings neither verify an email nor
select a user state. Native creation owns the initial active-user state,
normalization, authorization, required effects, version and redaction.

```go
result, err := identitytest.IdentitytestUserCreate(t, t.Context(), creation,
    identitytest.UserCreateRequest(original))
```

Inspect the native result/error unchanged. Keep the entire original request
for an intentional exact retry. An unknown outcome is not rollback: use the
native service's existing `RecoverUserCreate` with its exact original scope;
the helper does not retry, recover or allocate another command. Request
formatting is redacted and implicit JSON/text serialization is denied. Do not
log a raw conversion back to the native request or caller-owned copies.

Provision each isolated service/store using its existing supported fixture
setup and register cleanup before subsequent fallible work. Cleanup needs a
bounded lifetime independent of a canceled operation. This helper acquires no
resource, clears no shared namespace and performs no per-user teardown.
Parallel tests need independent IDs and store namespaces; borrowed request
fields/context must not be mutated concurrently.

The external-package unit tests call the actual core service but record its
deliberate durable UnitOfWork port; they do not prove PostgreSQL persistence.
Native acceptance must use the real Coordinator/CreationUnitOfWork and public
repository reads; a published-helper consumer run remains required. Native
test audit/lifecycle seams establish only the fixture's transactional effects,
not production audit/outbox interoperability.
No signup, email verification, password, session, user deletion or organization
deletion profile is selected by this operation.
