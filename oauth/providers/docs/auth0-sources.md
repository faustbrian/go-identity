# Auth0 source references and fixture identity

Reviewed 2026-12-13 for the finite existing-account hosted-tenant browser
profile. These are official documentation references, not embedded copies,
immutable Auth0 server revisions or tenant discovery pins.

| Source | Selected fact and limit |
| --- | --- |
| [Auth0: PKCE in web applications with Spring Security](https://auth0.com/blog/pkce-in-web-applications-with-spring-security/) | Confidential web applications can use S256 with a client secret; Auth0 supports Basic client authentication and uses an exact issuer with its trailing slash. This does not establish a selected tenant's metadata. |
| [Auth0 support: combining PKCE and a client secret](https://support.auth0.com/center/s/article/combining-pkce-and-a-client-secret-for-auth0-applications) | PKCE and confidential-client authentication are complementary. This builder selects both rather than inferring a public client from S256. |
| [Auth0 Management tenant settings response](https://auth0.github.io/node-auth0/interfaces/index.Management.GetTenantSettingsResponseContent.html) | Authorization-response issuer support is a conditional tenant setting, not a universal default. The builder requires explicit true discovery advertisement. |
| [RFC 9207, sections 2 and 2.4](https://www.rfc-editor.org/rfc/rfc9207.html) | Authorization responses identify the issuer, including error responses, and the client compares the received issuer with its expected issuer. The existing query parser remains exact. |

The provider catalog's `auth0` row fixes OIDC, `code`, `query`, confidential
`client_secret_basic`, default `openid`/`profile`/`email`, conditional advertised
S256, required nonce and no native-token modes. The narrower implemented profile
also requires advertised authorization-code grant, RS256 and public subjects.
It accepts only reviewed same-tenant `/authorize`, `/oauth/token`, `/userinfo`
and `/.well-known/jwks.json` values from pinned metadata. Those path constraints
do not replace tenant-specific documentation and metadata authority or supply
missing endpoint defaults. Custom domains remain outside this finite profile.

## Controlled contract fixture

Fixture ID: `auth0-hosted-conditional-code-query-basic-s256-v1`.

`auth0_test.go:auth0Metadata` is a deterministic synthetic metadata document,
with SHA-256 of its exact UTF-8 bytes:

```text
e2254fd52f46ea715a565ea50930b1a8fdd412c6866e6d7a26a5fc2c12b24dcb
```

The synthetic domain `controlled-fixture.eu.auth0.com` is only a parser and
signed-proof fixture identifier. No request resolves or contacts that domain:
the TLS fixture accepts only that exact destination and dials its own loopback
listener with a locally generated, trusted certificate for the fixture name.
Tokens are signed by generated test keys and contain a fixed clock, exact
synthetic issuer and subject. This exercises the real existing OAuth owner,
Basic credentials, original code/verifier, callback parsing, signature and
issuer/audience/azp/nonce/time/subject validation and scope refusal. It is not
an independently implemented Auth0 server or live-provider interoperability.
Generated keys and certificates are ephemeral test-only material; their bytes
are neither source pins nor retained fixtures.

The fixture's issuer-response capability is deliberately set to true to test
the conditional selected mode. This is not a claim that Auth0 universally
advertises it or that a real tenant has enabled it. Missing/false/wrong-typed
capability and missing/wrong/duplicate callback issuer are separate refusals.
Malformed metadata, pin mismatch, domain/endpoint substitution, unselected
scopes, generic OIDC label substitution and wrapper/zero-owner admission also
have focused defensive cases and bounded fuzz seeds.

## Unverified boundaries and update procedure

No live Auth0 tenant discovery response, registered application, user login,
native link/session outcome, refresh, revocation or logout result is claimed by
this fixture. In particular it cannot replace the catalog row's
`tenant-metadata-pin-required` or `not-run` evidence states. The full required
provider unit and unimplemented cells remain unverified.

For a deployment, retrieve the tenant's authenticated discovery response,
review it against the selected contract, save and separately configure its
exact SHA-256 pin, provision the reviewed signing keys, configure the matching
confidential application and require issuer responses. Recheck the official
references on changes, review the profile version and rerun affected provider
and native-consumer tests. Never copy the synthetic digest as a tenant pin.
