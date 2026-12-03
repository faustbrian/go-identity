# Identity test toolkit

Use Go 1.27 and import `github.com/faustbrian/go-identity/identitytest` from
tests. The first profile adopts the ordinary session cookie from a real HTTPS
sign-in response. It neither signs in a user nor creates a credential.
Reference does not depend on this module.

## Adopt a real browser session

After verifying that the response represents a fresh, committed sign-in, pass
that same response and the selected native `session.CookiePolicy` to
`NewSessionFixture`. The caller still owns the response body and transport.

```go
fixture, err := identitytest.NewSessionFixture(t, signInResponse, cookiePolicy)
if err != nil {
    t.Fatal("could not adopt the original session")
}
result, err := identitytest.IdentitytestCookies(ctx, identitytest.IdentitytestCookiesRequest{
    Session: fixture,
})
if err != nil {
    t.Fatal("could not build the session jar")
}
client := *verifiedTLSClient
client.Jar = result.Jar
```

Use the copied client for the authenticated public request. A new call gets an
independent jar for the exact HTTPS origin, including its port. The helper
preserves the original cookie policy and expiry, does not expose credentials in
diagnostic formatting, and invalidates the fixture and its jars at test cleanup.
That cleanup does not sign out on the server; call the normal signout endpoint
with the synchronizer from the original response. The helper does not emulate
browser navigation, support multiple active accounts, or bypass authentication.

## Capture an actual verification email

Adopt the private, task-owned file mailbox already used by the Reference
baseline. The helper only reads that mailbox; it does not create another
sender/store or remove mail at cleanup.

```go
capture, err := identitytest.NewVerificationMailCapture(t, mailboxDirectory)
if err != nil {
    t.Fatal("could not adopt the fixture mailbox")
}
verification, err := capture.Wait(ctx, identitytest.VerificationMailRequest{
    Recipient: address,
    CallbackURL: referenceOrigin + "/email/confirm",
})
if err != nil {
    t.Fatal("verification delivery was not captured")
}
token, err := verification.Token()
if err != nil {
    t.Fatal("captured verification is no longer current")
}
// Submit token to the normal public verification-confirm endpoint.
```

`CallbackURL` is the canonical HTTPS origin and verification-link path, not
the post-confirmation redirect supplied at signup. The exact host, port and
path must match; only one canonical `token` query parameter is accepted.
Recipients are byte-exact. Wrong-recipient and expired deliveries are ignored,
as is recognized baseline sign-in code mail. Multiple current verification links
for the selected recipient fail closed rather than choosing one by directory
order. Malformed files or unsafe custody also fail.

Waits stop at the earlier caller deadline or five seconds. Each scan retains
the existing mailbox limits of 1024 entries and 8192 bytes per private regular
file. Non-JSON pending files are ignored but count toward the entry bound.
The mailbox directory must be private and not a symlink; its opened identity
is pinned. Only the selected task-owned Reference runtime may publish into it.
Concurrent waits for distinct recipients do not share credentials. Test cleanup
closes the capture, cancels waits and invalidates captured results without
changing caller-owned mail or server verification state. The delivered expiry
is never renewed. Formatting is redacted, but the explicit `Token` return is a
credential and must not be logged. This helper does not cover reset mail.

## Capture an actual sign-in code

Use the same capture and private Reference mailbox for the native baseline's
email OTP sign-in profile:

```go
captured, err := capture.WaitOTP(ctx, identitytest.OTPMailRequest{
    Recipient: address,
    VerificationCallbackURL: referenceOrigin + "/email/confirm",
})
if err != nil {
    t.Fatal("sign-in code delivery was not captured")
}
code, err := captured.Code()
if err != nil {
    t.Fatal("captured sign-in code is no longer current")
}
// Submit code to the normal public email OTP sign-in endpoint.
```

This is the finite profile pinned in the Reference baseline's
`cmd/identity-baseline/graph.go`: native `PurposeSignin`, six ASCII decimal
digits (including leading zeroes), a five-minute native lifetime, subject
`Verification`, and a `text/plain` body containing only the rendered code.
The capture does not offer a custom numeric-mail profile. It reads the exact
delivered expiry and never renews it.

`VerificationCallbackURL` identifies the canonical registration-link endpoint
for coexistence, not an OTP callback or post-sign-in redirect. An empty-subject
message containing exactly that valid verification link is ignored by
`WaitOTP`; recognized sign-in code mail is ignored by `Wait`. Malformed or
unexpected current exact-recipient mail still fails closed, and two live code
deliveries are ambiguous even when their codes match. Zero live code candidates
wait until the earlier caller deadline or the shared five-second bound.

The same filesystem limits, test-only adoption, cleanup, concurrency and
cancellation rules apply to both credential types. `Code` is the only OTP
credential accessor; its return value must not be logged. Formatting capture
requests and results is redacted. The existing mailbox records recipient,
subject, body and expiry, not a purpose, challenge or command identity. Capture
therefore proves only current rendered fixture delivery, not server acceptance,
purpose binding, challenge selection or one-time use. Submit the code through
the public endpoint to prove those outcomes.

## Run the external Reference consumer

The focused package tests run without a server. To also run the external
consumer, start an isolated loopback [Reference baseline](../reference/README.md)
with a disposable database and captured mail, then supply its actual origin,
trust certificate, and private mailbox directory:

```sh
GOWORK=off \
IDENTITYTEST_REFERENCE_ORIGIN=https://127.0.0.1:8443 \
IDENTITYTEST_REFERENCE_TRUST_PEM=/path/to/fixture-trust.pem \
IDENTITYTEST_REFERENCE_MAIL=/path/to/fixture/mail \
go test -race -count=1 -run '^TestReferenceCookieConsumerLoopback$' .
```

With `IDENTITYTEST_REFERENCE_EMAIL_OTP` unset, this keeps the default password
sign-in journey. The test provisions its own synthetic account through public
signup and delivered verification, uses the original sign-in response to
authenticate the exact expected principal and session, verifies no cookie
reaches a second HTTPS origin, and signs out through the native endpoint.
An unconfigured run skips this test. The loopback server and its data belong
to the caller.

For the email OTP journey, use a **fresh dedicated database**, not a database
already migrated for the default password-only graph. Initialize the private
fixture as before, without `--email-otp`, then select `--email-otp` on **both**
migration and serving. For the built `identity-baseline` command:

```sh
identity-baseline init --directory /path/to/fixture --local-capture
identity-baseline migrate --directory /path/to/fixture --dsn-file /path/to/private-dsn \
  --origin https://127.0.0.1:8443 --local-capture --email-otp
identity-baseline serve --directory /path/to/fixture --dsn-file /path/to/private-dsn \
  --origin https://127.0.0.1:8443 --local-capture --email-otp
```

While that isolated server runs, select exactly `IDENTITYTEST_REFERENCE_EMAIL_OTP=1`:

```sh
GOWORK=off \
IDENTITYTEST_REFERENCE_EMAIL_OTP=1 \
IDENTITYTEST_REFERENCE_ORIGIN=https://127.0.0.1:8443 \
IDENTITYTEST_REFERENCE_TRUST_PEM=/path/to/fixture-trust.pem \
IDENTITYTEST_REFERENCE_MAIL=/path/to/fixture/mail \
go test -race -count=1 -run '^TestReferenceCookieConsumerLoopback$' .
```

Other selection values fail rather than falling back to password. This branch
keeps public signup and verification, then requests native preauth with `method`
omitted, submits a keyed OTP Send using the original browser cookies and origin,
and captures the genuinely delivered code with `WaitOTP`. It submits that code
with the original flow and Send command ID to `/v1/otp/signin`. The same adoption
assertion validates the exact selected route and untouched TLS response before
reading the exact expected session and principal and completing native logout.
Without the configured real fixture, focused driver/profile unit tests prove
selection and route validation only, not this external journey.
