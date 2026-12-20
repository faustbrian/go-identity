# OAuth proxy initiation across processes

This opt-in control protocol connects one enrolled preview application to its
production OAuth proxy over HTTPS. The production proxy keeps its dedicated
database and restricted runtime login. The preview keeps its own browser and
session database. The protocol does not accept a browser request or an arbitrary
preview target.

## Production process

Configure the existing `OAuthProxyProductionConfiguration.Start.Preview` with
the exact preview tenant, actor, issuer, audience and target. Its authenticator
must verify the deployment's bearer credential and establish the
`identity.oauth.proxy-start` scope. Keep this credential separate from browser
cookies and provider credentials.

Separately select the control endpoint before constructing the production owner:

```go
configuration.Initiation = &reference.HTTPOAuthProxyInitiationConfiguration{
    Endpoint: "https://production.example/oauth2/proxy/start",
}
production, err := reference.NewOAuthProxyProduction(productionPool, configuration)
if err != nil {
    return err
}
controlMux.Handle(reference.OAuthProxyInitiationPath, production.InitiationHandler())
```

Serve this handler with TLS at that exact public host and path. It rejects
browser Origin, Cookie, Referer and Fetch Metadata headers. A TLS-terminating
deployment must preserve an authenticated TLS transport to this handler; adding
forwarded headers does not establish TLS authority. The ordinary `Handler()`
still serves only the separately selected provider callback. An omitted
`Initiation` leaves the control handler closed. The control response and its
authorization parameters must never be logged or cached.

## Preview process

Select the existing `OAuthProxyPreview` graph and its browser HTTP opt-in,
apply its migrations, and construct one frozen production peer:

```go
remote, err := reference.NewOAuthProxyRemote(reference.OAuthProxyRemoteConfiguration{
    Endpoint: "https://production.example/oauth2/proxy/start",
    TenantID: tenant, ProductionDeployment: "production-a", Target: previewTarget,
    Provider: productionProviderProfile, ClaimsProfile: "minimum", ClaimsVersion: 1,
    Clock: clock, MaximumDuration: 5*time.Second, HTTPClient: controlClient,
})
if err != nil {
    return err
}
authorization, err := features.StartOAuthProxyPreviewRemote(ctx, remote, originalBrowserRequest)
if err != nil {
    return err
}
// Only now may the trusted preview transport redirect the original browser.
```

The provider profile uses the registered production callback, not the preview
handoff URL. `originalBrowserRequest` carries the deployment credential and
original command, preauth flow, fingerprint and unchanged remember policy;
its flow cookie, canonical network address and signed device ID come from the
trusted preview transport, never browser-supplied JSON. They are bound locally
and are not sent to production.

The borrowed HTTP transport must validate the production certificate, honor
context cancellation and support concurrent calls. The client value is copied;
cookie jars and redirects are disabled. Keep ownership of transport shutdown in
the application. The peer validates the returned tenant, deployments, provider,
recipient, claims mapping, original request, state, PKCE and deadline before
the native preview owner commits the browser binding. Only then is the provider
authorization released. Production never receives the browser cookie or issues
the preview session, and no provider tokens cross the control protocol.

An authentication denial, mismatched response, timeout, lost response or local
binding failure withholds the authorization. There is no automatic retry: do
not retry an uncertain initiation or treat a returned binding as permission to
skip the native preview owner. Reconcile retained command state before deciding
whether to begin a fresh browser flow.

`TestReferencePostgresOAuthProxyRemotePreviewSignin` exercises this selected TLS
control path, denied deployment authentication without consumption, and the
existing two-database sign-in and wrong-original-browser denial. Its issuer is
local; this is not live-provider interoperability evidence.

For a globally bound production peer, select the matching
`ProductionGlobalAuthority` and the preview's production-primary reader as
described in [production-global compromise](oauth_proxy_global.md). This selects
control version 2; version 1 remains the unchanged legacy profile.
