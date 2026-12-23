# Administrative user deletion

`IdentitytestUserDelete` submits one existing `identity.AdminUserDeleteRequest`
through the disposable fixture's native deletion owner, any value with
`AdminUserDelete(ctx, identity.AdminUserDeleteRequest)`, such as the fixture's
postgres `AdminUserDeleteService`. Convert the original request to
`identitytest.UserDeleteRequest`; the underlying type preserves every field.

The caller supplies the idempotency key, the acting administrator, the target,
the reason and the target's current expected versions. The helper creates no
administrator, policy decision or version; native deletion owns authorization,
the version and fence checks, the sole-owner and last-administrator refusals,
and the receipt.

```go
result, err := identitytest.IdentitytestUserDelete(t, t.Context(), service,
    identitytest.UserDeleteRequest(original))
```

The result is the committed pending admission: the target is suspended and
deletion-pending, its authority is denied, and every deletion consumer starts
pending. The helper does not drain consumers, erase data or report terminal
deletion. Inspect the native result or `identity.AdminUserDeleteError`
unchanged. A repeat with the same request returns the original receipt; an
unknown commit is recovered by retrying the same request, which the helper does
not do for you.

This is a reviewed deviation from the v1 catalog, which describes the
operation as a key-forbidden repeat over a test identity ID. Deletion is only
admitted through the native keyed, version-fenced command, and the helper does
not invent an administrator, reason or versions, so it takes the native
request. Repeat is met by exact same-request replay; a fresh request for a
target that is already deletion-pending returns `AdminUserDeleteConflict`.

Pass a deleter bound to the test's own isolated fixture store; the helper
cannot check that. Provision each isolated owner and store with its existing fixture setup and
register cleanup before later fallible work. The helper acquires no resource and
clears no shared namespace. Parallel tests need independent targets, keys and
store namespaces. Request formatting is redacted and implicit JSON/text
serialization is denied.

The unit tests use a recording owner and prove only that the helper forwards
the request and returns the native outcome. PostgreSQL acceptance runs the real
`AdminUserDeleteService` in the postgres module.
