# Enterprise SSO discovery

This opt-in profile advertises the one installed static OIDC provider selected
by `EnterpriseOIDC`. It does not configure a named identity provider or enable
social login. The provider must already be enabled with a current credential
and an authoritative organization domain proof.

Build the graph's shared counter policy with `risk.NewSSODiscoveryPolicy`
instead of `risk.NewPolicy`, using the same policy configuration and keys for
the native counter and evaluator owners. The existing Reference graph supplies
the durable counter store and fail-closed decision audit; an ordinary policy,
missing counter owner or missing audit owner cannot select discovery.

Select the native profile before calling `ComposeStores`:

```go
stores.EnterpriseOIDC.Discovery = &reference.EnterpriseSSODiscoveryConfiguration{
    RequiresConfirmation: true,
}
```

The selected login profile supplies the exact tenant, organization, domain and
provider. Browser input cannot replace that advertisement. Apply the existing
enterprise migration plan and initialize the graph as usual; discovery adds no
migration or separate persistent owner.

After initialization, a trusted Go consumer can call the native port:

```go
choice, err := features.DiscoverSSO(ctx, reference.SSODiscoveryRequest{
    TenantID: tenant,
    Peer:     verifiedClientIP,
    DeviceID: verifiedBrowserDevice.DeviceID(),
    Input:    sso.DiscoverRequest{EmailOrDomain: "member@example.com"},
})
```

`verifiedClientIP` must come from the trusted transport and the device value
from the existing protected browser-device codec, not arbitrary request fields.
Only the exact domain is used. A successful no-match has no provider or
organization data. A match includes only the provider ID, protocol and configured
confirmation requirement; it grants no authentication or sign-in authority.

To mount `GET /v1/sso/discover?emailOrDomain=member%40example.com`, separately
set `HTTPEnterpriseOIDC.Discovery = true`. It uses the existing HTTPS tenant
mapping, protected browser-device cookie, shared authentication IP limiter,
native discovery counters and decision audit. Missing or cross-origin device
custody denies the request. Leaving the HTTP flag false preserves the Go port
without mounting discovery. Leaving the native selection nil keeps discovery
unselected; selecting HTTP without it is a configuration error.

Every attempt reads current provider and organization domain-proof authority.
Disabled, ineligible or unadvertised providers return no match. A previous match
is not cached or renewed and cannot bypass native sign-in admission. Graph
shutdown denies both the native port and HTTP operation.
