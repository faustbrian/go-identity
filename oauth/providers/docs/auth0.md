# Auth0 existing-account browser profile

`NewAuth0` selects one explicitly configured hosted Auth0 tenant and returns a
sealed `*providers.Auth0Provider` implementing the existing `oauth.Provider`
interface. The private OAuth owner performs authorization and exchange; the
seal lets configured-provider enumeration distinguish a metadata-reviewed
built-in from an arbitrary OIDC instance bearing the same label.

```go
provider, err := providers.NewAuth0(providers.Auth0Config{
    Version: 1,
    Domain: configuredHostedTenantDomain,
    Issuer: exactConfiguredIssuer,
    ClientID: registeredClientID,
    ClientSecret: loadedSecret,
    RedirectURI: exactRegisteredCallback,
    Metadata: reviewedDiscoveryBytes,
    MetadataSHA256: configuredDiscoveryPin,
    KeySet: trustedTenantSigningKeys,
    HTTPClient: httpClient,
})
if err != nil {
    return err
}
clear(loadedSecret)
defer provider.Close()
// Supply provider to the existing native OAuth link/signin composition.
```

## Explicit trust inputs

`Domain` is an exact lowercase ASCII DNS hostname ending in `.auth0.com`,
with a nonempty tenant prefix. Regional hosted domains are permitted. It is
not a URL: ports, paths, trailing dots, credentials, empty labels and noncanonical
labels reject. `Issuer` must equal `https://` plus that domain plus `/`, including
the trailing slash; there are no issuer aliases. Custom domains are withheld
until a separate profile establishes their authority and independent metadata
pinning. This does not claim that arbitrary matching DNS names identify a
configured or reachable Auth0 tenant.

The deployment owner obtains the tenant's
`https://{domain}/.well-known/openid-configuration` over authenticated HTTPS,
reviews its issuer, endpoints and capabilities, and separately configures the
SHA-256 of those exact bytes. A hash proves byte identity, not authenticity.
Never select the domain, issuer, metadata, keys or pin from callback input.
Construction does not fetch discovery, JWKS or UserInfo and starts no worker.
Changed metadata or trusted keys require review and a new configuration version.

Metadata is limited to 64 KiB and 128 top-level members. The parser rejects
duplicate decoded member names, invalid UTF-8, malformed/trailing JSON and
malformed or duplicate capability values. All four endpoint values must be
present in the pinned document and equal these exact same-tenant URLs:

| Metadata member | Required endpoint |
| --- | --- |
| `authorization_endpoint` | `https://{domain}/authorize` |
| `token_endpoint` | `https://{domain}/oauth/token` |
| `userinfo_endpoint` | `https://{domain}/userinfo` |
| `jwks_uri` | `https://{domain}/.well-known/jwks.json` |

These are constraints on reviewed metadata, not defaults filled into missing
fields. Alternate paths, cross-host endpoints, queries and encoded equivalents
reject. The caller provisions the trusted concurrency-safe `KeySet` from the
reviewed JWKS authority; a metadata pin does not prove supplied key provenance.

## Selected protocol

| Decision | Finite contract |
| --- | --- |
| Stable ID and alias policy | `auth0`; no aliases or runtime provider-ID override |
| Browser response | `code`, `query`; advertised authorization-code grant required |
| Client authentication | Confidential `client_secret_basic` only |
| Scopes | Nil selects `openid`, `profile`, `email`; an explicit unique subset must retain `openid` |
| PKCE and nonce | Advertised S256 required; nonce required and verified |
| ID token | Advertised RS256 and public subject type; strict signature, time, issuer, audience and authorized-party validation |
| Callback issuer | Explicit metadata boolean `authorization_response_iss_parameter_supported=true`; exact `iss` on success and denial |
| Account selection | Explicit authenticated linking, then exact pre-existing issuer/subject signin |
| Safe enumeration | Sealed configured owner only; ID `auth0`, name `Auth0`, mode `authorization_code` |

The Auth0 tenant setting for authorization-response issuer support is
conditional. The builder does not assume it is enabled or infer support from
unrelated OIDC capability. A missing, false or string-valued metadata capability
rejects construction; an actual response missing `iss` rejects before exchange
even if discovery advertised support. Configure the confidential application for
Basic authentication, authorization code, RS256, S256 and the exact HTTPS
callback. Other metadata advertisements do not widen this selected profile.

The returned owner copies credentials and scopes and owns its cloned, hardened
HTTP transport. Caller-owned keys, clock and source transport remain caller-owned.
Nil clock/client and zero limits use the existing OAuth owner's defaults.
`Close` is idempotent and clears the owned credential; callers first finish
admitted operations and continue to own their cancellation. Configuration errors
return only `ErrAuth0Configuration`; configuration and owner diagnostics redact.
Nil/zero owners cannot authorize, exchange or enter the catalog.

## Claims and unsupported operations

The verified identity key is the exact issuer plus the exact signed `sub`, not
an email address, username or mutable display claim. There is no email-based
automatic linking or email-verification decision, raw-profile field retention,
UserInfo enrichment, signup, native ID/access-token signin, refresh operation,
revocation, unlink, remote logout, enterprise routing or HTTP/Reference wiring
in this leaf. Existing native state, callback, linking, current-authority and
session owners remain mandatory; this provider grants none of their authority.
Generic encrypted token custody does not enable a refresh operation.

## Evidence and updates

[Source references and fixture identity](auth0-sources.md) distinguish official
protocol evidence from the synthetic signed/TLS contract fixture. The fixture
does not contact Auth0 and is not tenant metadata or live interoperability.
Tenant-specific evidence and every unimplemented catalog cell remain required
and unverified. This finite leaf does not qualify the complete provider unit.

For updates, obtain and review the current official sources and the selected
tenant's authenticated metadata, pin their exact bytes, review signing keys and
application settings, and rerun the affected provider/native-consumer tests.
Do not silently rehash a document, broaden the hosted-domain constraint or
replace a missing issuer response with a generic success default.
