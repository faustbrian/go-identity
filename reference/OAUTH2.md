# Generic OAuth2 UserInfo signin

Use the existing password, session, preauth, risk and PostgreSQL graph described
in the [Reference guide](README.md#optional-oidc-account-linking). Configure one
generic provider rather than a named integration:

```go
provider, err := oauth.NewOAuth2UserInfoProvider(oauth.OAuth2UserInfoConfig{
    ID: "configured-oauth2", Version: 1,
    Issuer: "https://identity.example",
    AuthorizationEndpoint: "https://identity.example/authorize",
    TokenEndpoint: "https://identity.example/token",
    UserInfoEndpoint: "https://identity.example/user",
    RedirectURI: "https://app.example/v1/oauth/callback",
    ClientID: "configured-client", ClientSecret: clientSecret,
    ClientAuthentication: oauth.ClientSecretPost,
    Scopes: []string{"profile"}, SubjectClaim: "id",
    SubjectEncoding: oauth.OAuth2PositiveIntegerSubject,
})
if err != nil {
    return err
}
defer provider.Close() // after all admitted calls have finished
configuration.SocialOAuth.Providers = []oauth.Provider{provider}
configuration.HTTPSocialOAuth = &reference.HTTPSocialOAuthConfiguration{
    LinkStart: true, SigninStart: true, Callback: true,
}
```

The surrounding graph supplies `SocialOAuth.Signin`, original Lax flow/device
cookies, the matching session/CSRF policies, `HTTPPreAuth` and `HTTPRate`.
Apply the selected graph's migrations before startup. Reference derives the
same immutable UserInfo facts from this configured provider; applications do
not write another callback engine or token-policy adapter. No named driver,
discovery, implicit signup or email-based linking is enabled.

First link the provider subject to an existing verified user through
`POST /v1/account/link-start` with the current session cookie, synchronizer,
exact Origin and a stable Idempotency-Key. Use `signupDisabled:true`, exactly
the configured `profile` scope and original allowlisted success/error URLs.
Navigate the same browser to the returned authorization URL. The provider
returns a code and original state to the exact callback, without `iss`.
The callback must be unique among configured providers: this profile uses
distinct redirects for mix-up defense rather than an OIDC issuer assertion.

To sign in, create an OAuth preauth flow with
`POST /v1/session/preauth-issue` and `{"method":"oauth","remember":false}`.
Retain its original flow/device cookies and send the returned `flowID` to
`POST /v1/oauth/signin-start` with the same provider/scopes/callbacks,
`signupDisabled:true`, `remember:false`, exact Origin and a stable request key.
Navigate to its authorization URL in that browser. A fresh exact committed
callback returns the original success URL and separate session/CSRF cookies;
the common session read verifies the local user. An unlinked provider subject
cannot select a local account even when the identity resource reports a
matching email. Provider denial redirects only to the original error URL.
Exact callback retries never exchange again or recreate credentials.

`TestReferencePostgresGenericOAuth2HTTP` in
[social_oauth2_http_integration_test.go](social_oauth2_http_integration_test.go)
exercises the real PostgreSQL Reference graph with a controlled generic HTTPS
authorization/token/UserInfo server, including S256 verification, linked
signin, unlinked-subject denial, provider denial, issuer injection and retries.
This is protocol/composition evidence, not live third-party interoperability.
