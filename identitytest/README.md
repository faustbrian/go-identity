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

The test provisions its own synthetic account through the public HTTP routes.
It uses the original sign-in response to authenticate a session, verifies no
cookie reaches a second HTTPS origin, and signs out. An unconfigured run skips
this test. The loopback server and its data belong to the caller.
