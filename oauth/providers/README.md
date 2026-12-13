# Built-in OAuth profiles and direct operations

This experimental module supplies explicitly configured Auth0, Discord, Google, Keycloak,
GitLab and GitHub code/query/S256 providers through the existing OAuth owners and
`identity.oauth.provider-apple-client-secret-sign`, which signs an Apple
client-secret JWT using an explicitly configured, preprovisioned encrypted
P-256 key. It does **not** implement Apple authentication, hybrid/form-post
callbacks, implicit signup, a complete provider catalog or whole-unit qualification.

## Google existing-account browser flow

```go
provider, err := providers.NewGoogle(providers.GoogleConfig{
    Version: 1,
    ClientID: clientID,
    ClientSecret: loadedSecret,
    RedirectURI: "https://application.example/google/callback",
    KeySet: trustedGoogleKeys,
    Clock: clock,
    HTTPClient: httpClient,
})
if err != nil {
    return err
}
// The caller clears loadedSecret after construction.
defer provider.Close()
// Supply provider to the existing native OAuth link/signin configuration.
```

`NewGoogle` fixes the stable ID, reviewed issuer/endpoints, RS256,
`client_secret_post`, code/query/S256 and required nonce. Nil `Scopes` selects
`openid`, `email`, `profile`; an explicit unique subset must retain `openid`.
Unlisted scopes, aliases and endpoint/algorithm/authentication overrides are
not selected. `Profile()` is the existing defensive, secret-free facts
projection, not a second catalog or proof owner. See [the Google profile and
source pins](docs/google.md) for bounds, supported behavior and remaining scope.

Construction performs no discovery, key fetch, clock read or network exchange.
Trusted keys, clock and standard HTTP transport remain caller-owned. The
returned `*oauth.OIDCProvider` owns its copied secret and cloned transport;
close it when admitted operations finish. Native state admission, exact callback
binding, account selection, current authority and session issuance remain owned
by the existing OAuth/native services. Configuring this builder does not grant
any of those authorities or expose a route by itself.

The two documented signed Google issuer forms project to one canonical
issuer/exact-subject account after full verification. Raw callback `iss` remains
required and exactly canonical, as declared by the pinned Google metadata.
There is no email matching, automatic signup, direct/native-token signin,
UserInfo enrichment, refresh, revocation, unlink, provider logout or One Tap
operation in this finite builder. Controlled TLS/signature/native tests do not
claim live Google interoperability. The full 43-row provider matrix and all
unimplemented Google cells remain binding and unverified.

## Auth0 existing-account browser flow

`NewAuth0(Auth0Config{...})` selects a canonical hosted `.auth0.com` tenant,
exact trailing-slash issuer, reviewed pinned metadata and trusted signing keys.
Its sealed `*Auth0Provider` forwards the existing `oauth.Provider` contract and
`Close`; it does not expose a generic profile-injection hook. Metadata must
explicitly advertise code/query, Basic authentication, S256, RS256 and RFC 9207
issuer responses; nonce is required and verified. Missing issuer-response support
rejects rather than falling back. See the [profile and trust inputs](docs/auth0.md)
and [official references and synthetic fixture limits](docs/auth0-sources.md).
Custom domains, signup, native-token, UserInfo enrichment, refresh, remote
logout and HTTP/Reference wiring are not selected, and no live tenant is qualified.

## Keycloak existing-account browser flow

`NewKeycloak(KeycloakConfig{...})` selects the existing OAuth owner using an
explicit exact realm issuer, reviewed pinned discovery bytes, credentials and
trusted signing keys. It derives endpoints without defaults and fixes stable
ID `keycloak`, Basic client authentication, code/query/S256/nonce/RS256 and closed
`openid`/`profile`/`email` scopes. Exact callback issuer remains mandatory;
disable Keycloak's issuer-exclusion compatibility switch. See the
[profile, trust boundary and limits](docs/keycloak.md) and
[official source/image pins](docs/keycloak-sources.md). This is not enterprise
SSO, signup, direct-token, refresh or remote-logout support.

## GitLab existing-account browser flow

`NewGitLab(GitLabConfig{Version: 1, ClientID: clientID, ClientSecret: secret,
RedirectURI: "https://application.example/gitlab/callback"})` selects exactly
`read_user`, `client_secret_post` and bearer HTTPS `/api/v4/user`. Empty issuer
selects `https://gitlab.com`; self-managed deployments use an exact HTTPS base.
The stable subject is the positive integer REST `id`, not email or username.

The returned `*oauth.OAuth2UserInfoProvider` composes with the native link and
existing-account signin owners. Register one distinct callback URI per issuer
and parse it with `oauth.ParseOAuth2QueryCallback`, passing the actual trusted
transport route. Existing strict OIDC HTTP/Reference routes do not select this
variant automatically. See [the profile](docs/gitlab.md) and
[official contracts and independent test oracle](docs/gitlab-sources.md).

## GitHub existing-account browser flow

`NewGitHub(GitHubConfig{Version: 1, ClientID: clientID, ClientSecret: secret,
RedirectURI: "https://application.example/github/callback"})` fixes GitHub.com
authorization/token endpoints, POST credentials, S256, `read:user`, `user:email`
and bearer `https://api.github.com/user` integer ID. Its explicit closed token
policy supports ordinary non-expiring responses without inventing a TTL; fresh
UserInfo evidence remains bounded to twenty seconds. Native callers apply the
forward optional-expiry vault migration before enabling the profile and use the
policy-bound callback parser at a distinct registered route. See
[adoption, rollout and unsupported operations](docs/github.md) and
[official source pins and oracle boundary](docs/github-sources.md).

## Discord existing-account browser flow

`NewDiscord(DiscordConfig{Version: 1, ClientID: clientID, ClientSecret: secret,
RedirectURI: "https://application.example/discord/callback"})` fixes the metadata
authorization/token endpoints, `client_secret_post`, code/query/S256, only
`identify`, and bearer HTTPS `https://discord.com/api/v10/users/@me`.
Its stable subject is the exact canonical positive uint64 decimal JSON string
`id`, not a JSON number, username or email. Both success and denial require
`iss=https://discord.com` through the policy-bound callback parser at the exact
registered distinct route. Positive token expiry and twenty-second original
UserInfo evidence remain separate. See [the profile and native adoption](docs/discord.md)
and [official source pins and evidence limits](docs/discord-sources.md).
This adds no email/claim projection, signup, native-token, refresh/revocation,
enterprise or HTTP/Reference operation and does not claim live interoperability.

## Safe configured-provider enumeration

`NewCatalog(CatalogConfig{Providers: selectedOwners, CursorKey: deploymentKey})`
snapshots the same configured `oauth.Provider` owners used by native composition.
The finite current selection is `NewAuth0`, `NewDiscord`, `NewGoogle`, `NewGitHub`,
`NewGitLab` and `NewKeycloak`; nil, duplicate, unknown and unsupported variants reject rather
than inheriting support from the planned 43-provider matrix. Supply only the
actual enabled built-in owners, not a synthetic provider or a caller-provided
profile. The catalog neither authenticates providers nor selects native services.
Discord additionally requires the concrete native OAuth2 owner with the exact
closed Discord policy and full profile; a generic owner labeled `discord` or a
wrapper does not acquire catalog support.
Auth0 additionally requires the sealed `*Auth0Provider` returned by `NewAuth0`;
an ordinary OIDC instance with identical public facts or any wrapper rejects.

```go
limit, err := providers.NewPageLimit(2) // 1..100; zero is invalid.
// Handle err. Catalog construction uses a 32-byte random deployment-secret key.
catalog, err := providers.NewCatalog(providers.CatalogConfig{
    Providers: selectedOwners,
    CursorKey: deploymentKey,
})
// Handle err. A zero cursor selects the first page.
page, err := catalog.ProviderList(ctx, providers.ProviderListRequest{Limit: limit})
// Handle err before accessing the safe results.
for _, provider := range page.Page.Providers() {
    show(provider.ID(), provider.DisplayName(), provider.SupportedModes())
}
// Pass page.NextCursor unchanged with the same limit until it is empty.
```

The direct `Catalog.ProviderList` operation returns only canonical IDs, built-in
display names and actual selected modes. Currently `authorization_code` means
the existing browser code/query/S256 variant, not native ID/access-token signin,
signup, refresh or remote logout. Unselected providers and modes are absent.
There are no endpoint, client ID, scope, credential, tenant or raw-profile
fields. Result accessors return independent slices; startup providers, key
bytes and configuration slices are not borrowed. Provider shutdown remains with
their original owner; the catalog performs no protocol calls or network IO.

Pages sort by exact provider ID. Cursors are bounded canonical opaque base64url
values authenticated for this operation, the sorted full configured profile
snapshot and page size. Keep the same randomly generated 32-byte deployment key
across equivalent restarted/scaled instances. Changed configuration, page size
or key rotation rejects old cursors; restart pagination with a zero cursor.
Configuration `Version` must change for supplier inputs not represented in
`ProviderProfile`, including trusted signing-key changes. The cursor encodes no
provider/client/endpoint/credential data and grants no authentication authority.
Construct a wire cursor with `ParseCursor`; only `ProviderList` authenticates it.
Keep the deployment key secret, clear its source after construction, and never
log startup configuration. The catalog retains its copied key for its lifetime.

This adds no HTTP/Reference wiring or live-provider/catalog qualification.
Malformed requests return `ProviderListInvalidRequestError`, uninitialized
catalogs return `ProviderListUnavailableError`, and canceled contexts retain
their standard context error. Every operation failure returns a zero result.

## Provision and use the Apple signer

The application owns key provisioning, authorizes the operation, and retains
the actual `secret-envelope/v2` service and its concurrent-safe wrapping-key
provider. During provisioning, decode the Apple `.p8` PEM to PKCS8 DER, encrypt
that DER using `AppleSigningKeyContext(handle)`, persist only the envelope, and
clear plaintext input. Provisioning is separate from the runtime operation;
the runtime constructor/request accepts neither raw keys nor caller claims.

```go
handle, err := providers.NewAppleSigningKeyHandle("vault:apple/team/key-v1")
// Handle err. Load the preprovisioned envelope through your configuration owner.
signer, err := providers.NewAppleClientSecretSigner(providers.AppleClientSecretSignerConfig{
    Envelope: envelopeService,
    Keys: []providers.AppleSigningKeyEnvelope{{Handle: handle, Envelope: encryptedKey}},
    Clock: clock,
    Timeout: 5 * time.Second,
})
// Handle err. The caller authorizes the exact team/client/key combination.
result, err := signer.Sign(ctx, providers.AppleClientSecretRequest{
    TeamID: "TEAMID1234", ClientID: "com.example.apple", KeyID: "KEYID12345",
    SigningKey: handle, Lifetime: 5 * time.Minute,
})
// Handle err before accessing result metadata.
defer result.Secret.Destroy()
err = result.Secret.Use(func(jwt []byte) error {
    // Synchronously encode jwt into the intended token request; do not retain
    // the borrowed slice, log it or copy it for later use.
    return encodeTokenRequest(jwt)
})
```

The complete executable external consumer in `apple_test.go` uses the actual
envelope service/keyring, independently verifies the resulting ECDSA signature
with its public key, checks exact header/claim bytes and performs synchronous
form encoding. It does not contact Apple or establish live-provider acceptance.

## Contract and ownership

- Key handles preserve exact ASCII bytes in `[A-Za-z0-9._:/-]+`, length 1..256.
  They perform no lookup or authorization and redact diagnostics/serialization.
- Team/key IDs are ten uppercase ASCII alphanumerics. The selected local
  client-ID boundary is 1..255 ASCII alphanumerics, periods and hyphens, with
  no normalization. The actual registered App/Services ID remains authoritative.
- Keys are an immutable construction-time set of 1..64 encrypted bindings. A
  key envelope must be bound to this operation/version/exact handle. The
  selected payload is PKCS8 DER at most 4096 bytes; only ECDSA P-256 is admitted.
  Reconstruct the signer when installing different immutable key configuration.
- Clock is read once per syntactically valid call. Zero or fractional-second
  values deny. Lifetime is an integral 1..15,777,000 seconds; expiry arithmetic
  is checked and metadata is UTC. Use only before the original `ExpiresAt`.
- Timeout defaults to 10s, with explicit 1ms..30s bounds, never extending the
  caller context. Trusted clocks must return promptly. The envelope provider
  must honor cancellation; local cryptography cannot be forcibly interrupted.
- `Sign` returns a zero result on failure. Its stable error `Code()` is
  `invalid_bounds`, `canceled` or `signer_failure`; collaborator diagnostics and
  panics are discarded. There are no automatic retries or durable effects.
- `Use` supports serial synchronous borrows until `Destroy`; aliases share
  custody. Overlapping/reentrant borrows deny. Each private callback copy is
  cleared even on callback error/panic, and callback diagnostics become only
  `AppleClientSecretUseError`. No custody lock is held during a callback.
- `Destroy` clears retained JWT bytes for every alias. Already-admitted private
  borrows can finish, then clear independently. Go, crypto internals and encoder
  copies prevent a claim of complete process-memory erasure.

Constructors start no goroutine and open no network or other resources. The
caller keeps envelope/clock collaborators alive and owns their shutdown. Never
log requests, configuration, JWTs, private keys or envelopes. There is no HTTP
route, OpenAPI registration, token exchange, Apple server validation or login.

## Sources and verification

[Official protocol pins and repository decisions](docs/protocol-sources.md)
distinguish Apple requirements from the stricter selected serialization contract.
The parent repository owns module registration, integration, independent review
and delivery. Run the focused module tests, race and vet under the repository's
serialized task-owned cache policy. Passing these checks is not provider-catalog
or release qualification.
