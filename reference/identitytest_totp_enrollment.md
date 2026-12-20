# External TOTP enrollment consumer

The optional `identitytest` profile consumes the existing native password/TOTP
enrollment graph. It does not add a production route or import a testing module
into Reference. Select the existing `MFAEnrollment` and `HTTPMFAEnrollment`
configurations with `ProvisioningURI` and `Confirmation` enabled. The native
signup, verified email, ordinary password session, reauthentication proof and
pending enable operation remain prerequisites; the helpers do not manufacture
them.

An owning test can call the public helpers after adopting its original genuine
ordinary session:

```go
response, err := identitytest.IdentitytestMFATOTPURI(t, ctx, identitytest.MFATOTPURIRequest{
    Client: client, Origin: origin, Session: originalSession, CSRF: originalCSRF,
    CommandID: uriCommandID, EnrollmentID: pendingEnrollmentID,
})
// Inspect the bounded native result and close response.Body. Only a fresh
// successful disclosure supplies URI material for the disposable authenticator.

response, err = identitytest.IdentitytestMFATOTPConfirm(t, ctx, identitytest.MFATOTPConfirmRequest{
    Client: client, Origin: origin, Session: originalSession, CSRF: originalCSRF,
    CommandID: confirmationCommandID, FactorID: pendingEnrollmentID, Code: authenticatorCode,
})
// Inspect the native activation result and promptly close response.Body.
```

Use distinct original URI and confirmation commands. Neither helper uses the
client's jar, follows redirects, automatically retries or upgrades the ordinary
session. Do not log request/response data or place credentials in arguments or
environment variables.

To exercise the genuine native consumer, first build this repository's
`identitytest` module as a test binary with Go 1.27:

```sh
go test -p 1 -c -o /absolute/task-owned/path/identitytest.test .
```

From the Reference module, select a task-owned local disposable PostgreSQL
instance with the existing `postgresBaseline` fixture: PostgreSQL 18, UTF-8,
loopback-only trust authentication, user `postgres` and database `identity_test`.
Pass its exact port using `IDENTITY_REFERENCE_POSTGRES_PORT` and run:

```sh
IDENTITYTEST_REFERENCE_TOTP_ENROLLMENT_BINARY=/absolute/task-owned/path/identitytest.test \
IDENTITY_REFERENCE_POSTGRES_PORT=<task-owned-loopback-port> \
go test -p 1 -tags=integration -run '^TestReferencePostgresIdentitytestTOTPEnrollment$' -count=1 .
```

The existing graph creates its own isolated database and genuine pending factor.
It passes the original session header, synchronizer, pending ID and commands
through the established bounded private-stdin seam. The external test verifies
wrong-CSRF denials, fresh one-time URI delivery, no URI redelivery on explicit
retry, genuine authenticator confirmation and stable exact-command recovery.
The parent checks native active-factor listing and that the ordinary session
was not promoted. Only a fixed success marker is emitted; sensitive subprocess
output is never published. Transport-unit fixtures alone are not this proof.
