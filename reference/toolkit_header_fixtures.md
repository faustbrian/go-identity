# Reusable native credential header fixtures

The test-only `identitytest` module exposes three catalog operations:

- `IdentitytestAuthHeaders` returns one `Authorization: Bearer` header for an
  original canonical session token or modern `idk_` key.
- `IdentitytestCookieCreate` returns one native host-only browser cookie with
  the original opaque token, not a newly issued or signed credential.
- `IdentitytestCookieHeaders` returns one request `Cookie` header, without
  response attributes or ambient browser state.

Each call takes a `testing.TB` owner and context. It performs no IO, grants no
authority and registers cleanup for its independent result collection. Never
log a raw result collection or send it to an untrusted origin. Disable redirects
on a manually driven client; raw headers do not have a cookie jar's origin fence.
Copied strings, cloned headers and native server records remain caller-owned.

`CookieProfileReferenceDefault` uses the catalog's
`__Host-identity_session; Path=/; Secure; HttpOnly; SameSite=Lax` profile.
`CookieProfileBrowserSession` uses the runnable baseline's
`__Host-session; Path=/; Secure; HttpOnly; SameSite=Strict` profile.
Both omit persistent expiry and companion cookies. A nonempty `Domain` is
rejected because these native `__Host-` profiles prohibit parent-domain scope.
Native session validation and expiry remain unchanged.

For example, after a real native sign-in:

```go
headers, err := identitytest.IdentitytestCookieHeaders(t, ctx, identitytest.IdentitytestCookieHeadersRequest{
    SessionToken: originalCookie.Value,
    CookieProfile: identitytest.CookieProfileBrowserSession,
})
// Check err, then assign headers.Headers.Clone() to a request for the exact
// trusted fixture origin. Close the native response and assert its outcome.
```

## Genuine native consumers

Build the `identitytest` test binary using Go 1.27:

```sh
go test -p 1 -c -o /absolute/task-owned/path/identitytest.test .
```

Select a task-owned PostgreSQL 18 instance with UTF-8, loopback-only trust
authentication, user `postgres` and database `identity_test`. From Reference,
run the two native profiles sequentially:

```sh
IDENTITY_REFERENCE_POSTGRES_PORT=<task-owned-port> \
IDENTITYTEST_REFERENCE_COOKIE_BINARY=/absolute/task-owned/path/identitytest.test \
go test -p 1 -tags=integration -run '^TestBaselineRunnableHTTPSConsumerAndShutdown$' -count=1 ./cmd/identity-baseline

IDENTITY_REFERENCE_POSTGRES_PORT=<task-owned-port> \
IDENTITYTEST_REFERENCE_ORGANIZATION_LIST_BINARY=/absolute/task-owned/path/identitytest.test \
go test -p 1 -tags=integration -run '^TestReferencePostgresToolkitAuthHeaders$' -count=1 .
```

The first profile creates a genuine verified user and ordinary password
session, exercises both cookie fixtures against the original native session,
checks that adding a bearer header cannot bypass the cookie-only route and
finishes native logout. The second uses a genuine registered organization
owner's issued bearer, checks authorized bounded listing through the reusable
header fixture and verifies the native anonymous `400 invalid_request` denial
for a missing required bearer. The API-key header shape is
covered by focused fixture tests; this change does not add a native API-key
issuance or verification profile.

## Remaining W2 toolkit scope

This profile does not close the unit. The exact catalog still requires
`IdentitytestOrganizationDelete`, which waits for native organization
deletion; the OTP clear, reset, store conformance, user save and user delete
helpers now exist. Existing verified-user creation and native
organization create/update/member-add helpers cover selected public workflows,
not every factory state, lifecycle scenario or catalog variant. Broader
scenario/lifecycle coverage and standalone namespace fixture ownership remain
separate work; qualification gates are W3, not part of this profile.
