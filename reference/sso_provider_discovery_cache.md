# Optional approved-provider discovery cache

The existing OIDC registration profile continues to resolve metadata without a
cache unless explicitly selected. To reuse validated endpoint configuration for
the configured issuer and discovery source, set:

```go
config.SSOProviderRegisterOIDC.Discovery.Cache =
    &reference.SSOProviderRegisterOIDCDiscoveryCacheConfiguration{}
```

The empty configuration selects the catalog's one-hour TTL. A positive `TTL`
may select five minutes through 24 hours. Nil `Cache` preserves the previous
behavior. Discovery still requires the exact deployment-approved issuer/source;
the default resolver retains bounded public-HTTPS retrieval without credentials,
redirects or proxies. A trusted `Resolver` override retains the same obligations
and is wrapped only when the cache is selected.

One StoreSet retains one validated metadata snapshot for that exact pairing.
Hits do not renew its age. An expired snapshot triggers one synchronous refresh
shared with concurrent callers, bounded by the original resolver's five-second
budget and each caller's context. A failed refresh returns unavailable with no
stale fallback, retained failure or automatic retry. There is no background
worker, cleanup process, database migration or new HTTP route.

This is configuration reuse, not another registration or replay owner. Every
registration still passes the existing current password-session, organization,
policy, CSRF, origin and administrative quota owners. Native keyed preparation
retains the original metadata for exact retries and does not resolve it again.
Neither a hit nor a refresh changes an installed provider, credentials, signing
keys or provider enablement. No browser parameter selects the cache, pair or TTL.
