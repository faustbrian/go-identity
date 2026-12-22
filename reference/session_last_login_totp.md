# Durable last method after password and TOTP

The existing `Session.LastLoginMethod` policy can explicitly select ordinary
password fallback and genuine password/TOTP completion on the same Reference
graph. Keep `LastLoginMethodHistory` enabled, apply the existing migration catalog,
and allow both method IDs in the original policy:

```go
policy, err := session.NewLastLoginMethodPolicy(session.LastLoginMethodPolicyConfig{
    Namespace: "application.login-method", NoticeVersion: "explicit-v1",
    Methods: []session.LoginMethodID{"password", "totp"}, Retention: 72 * time.Hour,
})
```

Assign the validated policy to `Session.LastLoginMethod` and select the existing
`PasswordSignin.MFA` and `PasswordSignin.TOTP` owners. Empty MFA AllowedMethods
retains the original TOTP default; an explicit list must be exactly `totp` for
this profile. Missing history/writer/method selection, username/phone/bearer,
additional factors and remembered-device bypass remain closed. No new root API,
store, signing, transaction, replay engine or HTTP route is introduced.

Explicit user consent is still required through `features.SessionLastLoginMethods()`
and its original preference Change owner. This selected profile mounts the
explicit native password/TOTP preference executor for current-MFA-session privacy
changes. The separately optional [durable HTTP preference profile](session_last_login_totp_http.md)
uses the original selected keyed command owner for current password/TOTP cookies;
ordinary password-only construction remains unchanged. Consent must predate the
successful authentication; it cannot retrospectively record a previous login.

Known-empty factor authority may complete ordinary password signin. Its original
native final-session effect records `password` at the trusted password proof
time. A committed password challenge is not final and records nothing. Only real
native same-Work TOTP completion records `totp`, using the actual factor
`VerifiedAt` and the configured original retention, not partial password time.
Session, observation, factor, audit and lifecycle effects retain their one Work
commit/rollback. Wrong codes, failed transactions, replay and historical recovery
do not replace or renew the previous successful observation.

The existing authenticated `SessionLastLoginMethods().Read` returns the configured
display resolution. `Resolution.Matches("totp")` checks only an observed value,
never a static default. Current session authority, explicit self-read policy,
namespace/notice and original ValidUntil remain mandatory. Tracking supplies no
authentication authority. Clearing/withdrawing through the existing preference
owner retains its privacy semantics; withdrawal leaves no method row.

Nil LastLoginMethod preserves the ordinary untracked password/MFA profile even
when optional storage history is retained. Cookie hints and durable preference
HTTP endpoints remain independent opt-ins.

`TestReferencePostgresPasswordTOTPDurableLastMethodHTTPS` reuses genuine
signup, password signin, enrollment, TOTP verification, lifecycle rollback,
replay and recovery. Default and selected profiles run in private fixture
databases. It also proves ordinary pre-enrollment fallback, distinct native
verified-factor time/retention, current-MFA-session get/check and withdrawal.
The existing Reference owned-cluster preflight requires mode0700 root/data/socket,
PG18 and the explicit `IDENTITY_REFERENCE_POSTGRES_ROOT` and
`IDENTITY_REFERENCE_POSTGRES_PORT`; no Valkey or external provider is used.
