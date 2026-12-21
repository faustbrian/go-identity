# Enterprise OIDC with rotating discovery-backed signing keys

The existing `EnterpriseOIDCConfiguration.Completion.Profiles[].Keys` accepts
the public `authentication/oidc/v2.NewRemoteKeySet` collaborator. Select it
explicitly at deployment startup, before composing Reference; no new native
login owner, automatic discovery, alternate callback, or provider driver is
installed. Leaving the existing key collaborator unchanged preserves the
static-key profile.

Use the exact installed issuer, client and permitted signing algorithms, the
deployment's trusted clock, and a bounded HTTPS client. Build that client's
transport with the existing `http-client/v2` egress and TLS policies: exact
approved origin/host/port allowlists, direct connections without environment
proxies, normal certificate verification, and no private/loopback/metadata
addresses in production. Discovery's metadata and advertised JWKS must remain
inside that approved egress policy. The controlled integration fixture alone
permits its exact loopback TLS origin and trusts its generated certificate.

```go
keys, err := authoidc.NewRemoteKeySet(ctx, authoidc.Config{
	Issuer: installed.Metadata.Issuer, ClientID: installedClientID,
	Algorithms: installed.Algorithms, Clock: trustedClock,
	HTTPClient: approvedDiscoveryClient,
	DiscoveryTimeout: 5 * time.Second,
	MaxHTTPBodyBytes: 1 << 20, MaxTokenBytes: 16 << 10,
	MaxKeys: 64, MaxRefreshWaiters: 64,
	MinRefreshInterval: time.Minute, MaxRefreshInterval: time.Hour,
})
if err != nil {
	return err
}
config.EnterpriseOIDC.Completion.Profiles[0].Keys = keys
```

`installed` is the selected native `StaticOIDCCompletionProfile`; all values
above come from trusted deployment configuration, never the browser callback.
The protocol's existing static issuer, authorization/token endpoints and exact
registered callback remain installed. Only signing-key acquisition comes from
the exact issuer's validated discovery metadata. The existing native and
standalone callback owners still validate all ID-token claims, nonce, original
PKCE/state and current credential generation before session effects.

Construct one collaborator per selected trust profile and retain it across
callbacks. The existing authentication owner performs bounded synchronized
metadata/key refresh, clamps freshness, retires removed key material and refuses
stale keys after a failed refresh. It starts no background worker and has no
close method. Recreating it per callback discards that cache and retirement
history. The returned interface verifies signatures only; it is not an
identity or authorization decision.

The selected Reference PostgreSQL fixture proves initial and rotated signing
material through genuine browser login/session/signout and original-callback
replay. It also proves stale-key outage and changed metadata issuer denial,
without session cookies, continuation or authorization-code resubmission.
This local generic profile is not external-IdP interoperability qualification.
