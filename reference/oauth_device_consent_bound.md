# Device issuance bound to existing consent

Select the normal optional native device graph, then independently enable:

```go
configuration.OAuthDevice.ConsentBoundSessions = true
```

After the graph is initialized, obtain its trusted Go-only companion:

```go
owner, err := features.OAuthDeviceConsentBoundSessions()
if err != nil {
    return err
}
pending, err := owner.Authorize(ctx, device.DeviceRequest{
    ClientID: registeredClientID,
    Resource: registeredResource,
    Scopes: requestedScopes,
    Network: trustedNetwork,
}, originalPasswordSession)
```

The native owner derives the existing exact consent from the genuine subject,
tenant, authenticated client and scopes. There is no subject or consent selector.
Missing or withdrawn consent denies without creating a replacement or falling
back to unbound issuance. This finite profile uses ordinary non-expiring consent;
silent OIDC reuse is a separate profile.

Issuance stays pending. Return reveal-once device custody only through its
intended trusted transport; do not log it. The user must still inspect and
explicitly compare the canonical code before approving with their real session,
origin and CSRF token. Approval retains the same consent ID and generation.
Polling obeys the original interval and expiry; only one token result can win.

`ConsentBoundSessions` selects no route, metadata or UI by itself and does not
enable `SubjectBoundSessions`. Select `HTTPOAuthDevice` separately to use the
existing inspect/approve/deny and standard device-grant token routes. Base OAuth
PostgreSQL remains device-free when this feature is not selected.

The configured verification URI must be the canonical registered
[`/v1/oauth-server/device-inspect` endpoint](oauth_device_verification.md), not a
separate unmounted UI path.

The executable PostgreSQL/HTTPS consumer is
[`TestReferencePostgresOAuthDeviceConsentBoundSessionHTTPS`](oauth_device_consent_bound_integration_test.go).
