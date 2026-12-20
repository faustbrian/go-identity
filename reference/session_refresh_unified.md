# One refresh endpoint for password/TOTP and email OTP

Select `ComposeStoresWithUnifiedSessionRefresh` when one application admits
both completed password/TOTP sessions and single-factor verified-email OTP
sessions. Ordinary password refresh remains available. This is a fixed opt-in
profile, not automatic method discovery or a fallback between methods.

```go
config.HTTPEmailOTPSessionRefresh = true
stores, err := reference.ComposeStoresWithUnifiedSessionRefresh(config, deps)
```

Keep the native `PasswordSignin.MFA`, `PasswordSignin.TOTP`, `OTP.Signin`,
`Session` and `HTTPSession.Refresh` configurations selected. They must use the
same deployment, policy namespace, audience, session repository and cookie
keys. The graph validates the consuming issuers against its primary reader.
Install the selected graph's migrations before initializing the server.
Borrowed dependencies stay caller-owned. Magic-link and passkey refresh flags
must be false; phone OTP, secondary OTP and recovery refresh are not included.

After the original login, retain that response's session cookie and
`X-CSRF-Token`. Read `GET /v1/session/get` without mutating the session. Once
`needsRefresh` is true, use the returned `X-Session-Version` as the exact
`expectedVersion` on `POST /v1/session/refresh`, with the current cookie, exact
configured Origin and `X-CSRF-Token`. The endpoint is unchanged for both methods.

Accept replacement session and readable synchronizer cookies only from a new
committed response. Replace both together. The old session cookie stops
authenticating, and its synchronizer cannot operate on the successor. A stale
version or premature refresh returns a conflict without credentials; invalid
origin or synchronizer denies. Do not retry an uncertain operation to obtain
credentials; retained outcome recovery never redelivers them.

Refresh preserves the source's method, password/TOTP factor or email identifier
provenance, remember choice, authentication time and absolute expiry. It changes
only lookup custody, synchronizer, accepted activity and session version.
Ordinary refresh does not create a fresh login. Current primary owner fences
remain mandatory, and neither copies nor rotation renew the original admission
deadline or allow stale cached authority.

The focused PostgreSQL consumer test is
`TestReferencePostgresUnifiedSessionRefreshHTTPS`. It runs real registration,
password/TOTP enrollment and completion, and persistent email-OTP signin through
the public HTTPS graph. Each uses the same fixed combined selection and checks
genuine refresh eligibility, successor provenance, retired-cookie denial and
old-synchronizer denial, without rewriting stored authority or trusted clocks.
