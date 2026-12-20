# Device verification URLs

The Reference device profile advertises the registered inspection operation:

```go
configuration.OAuthDevice.Device.Policy.VerificationURI =
    configuration.OAuthDevice.Protocol.Issuer.String() + "/v1/oauth-server/device-inspect"
```

Reference construction rejects another verification path or origin, including
an unmounted `/device` UI path. The generic device library still permits a
consumer-owned verification UI; Reference itself supplies no separate UI.

With `HTTPOAuthDevice` selected, `verification_uri_complete` is the canonical
inspection URL with its bounded `user_code` query. An authenticated HTTPS GET
returns the safe client/scope prompt. A user entering the code manually sends
the same GET to `verification_uri` with a `user_code` query. A missing code,
missing real session, body-form submission or wrong method denies; no bearer
device code is part of either URL.

Opening the complete URI is read-only. The request remains pending until the
same browser explicitly compares the displayed canonical code and submits the
normal origin/CSRF-protected approval. Turning off `HTTPOAuthDevice` leaves both
verification URL forms unregistered and omits the HTTP metadata; native device
selection does not implicitly enable them.

Existing requests retain their original immutable URI binding. This change
does not rewrite an old pending request or accept it under a different policy.

The PostgreSQL/HTTPS regression follows both original returned URLs in
[`TestReferencePostgresOAuthDeviceHTTPS`](oauth_device_integration_test.go).
