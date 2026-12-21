# Synthetic public-client metadata

`NewPublicClientFixtureData` creates ordinary metadata for a test-owned native
OAuth client fixture. It returns an `oauthserver.Client`, not a private client
model, registration result or authorization decision. Import the toolkit only
from tests. The helper requires a live test process and a `testing.TB` owner.

```go
func TestPublicClientMetadata(t *testing.T) {
    t.Parallel()
    data, err := identitytest.NewPublicClientFixtureData(t,
        identitytest.PublicClientFixtureOptions{Name: "Synthetic browser scenario"})
    if err != nil {
        t.Fatal(err)
    }
    client, err := oauthserver.ValidateClient(data.Client)
    if err != nil || !client.Public || client.AuthenticationMethod != "none" {
        t.Fatal("invalid public metadata", err)
    }
}
```

The external-package tests and compiling `ExampleNewPublicClientFixtureData`
use only public types. Defaults independently generate a display name, client ID
and platform owner ID. There is no global counter, fixture registry or domain
store. Each result owns its slices. An explicit `Name`, `ID` or `OwnerID` is
preserved verbatim; specifying all three makes the result reproducible. The
caller owns uniqueness when overriding identifiers. Names accept 1–256
printable ASCII bytes, matching the native client-name metadata bound; IDs use
the native 1–128 byte identifier contract. Empty options select defaults.

The profile is fixed to public method `none`, version one, scope
`identity:read`, redirect `https://client.example.invalid/callback` and resource
`https://resource.example.invalid`. Other client capabilities remain unselected.
These are inert reserved-domain metadata, never URLs this helper requests.
Invalid owners or overrides return zero data and `identity.InvalidInputError`.
The helper does not accept or return credentials, tokens or secrets.

## Native adoption boundary

This constructor creates no registered client or external resource, so it has
no cleanup to register. Native `go-oauth-server` and its PostgreSQL adapter
remain the owners of client validation, persistence and registration. A later
consumer can pass `data.Client` into its existing disposable native fixture
construction path, supplying its own genuine configured platform owner via
`OwnerID` when required. That fixture must acquire any required authority
normally, validate its policy and register resource cleanup immediately with
its owning test. No metadata value from this helper supplies that authority.

Actual native adoption and registration are not exercised by this profile.
There are no registration requests, authentication flows, network calls,
production routes or runtime configuration changes. The test-only toolkit
depends on the native OAuth root module; the native owner and Reference do not
depend on identitytest, preserving the one-way test dependency.
