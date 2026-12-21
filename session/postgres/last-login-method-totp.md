# Durable password/TOTP observation

`NewMFAPasswordTOTPCompletionEffectWithLastLoginMethod(config, profile, policy)`
selects the existing native password/TOTP completion effect and the original
durable `last_login_methods` store. The policy must allow `totp`; zero and foreign
methods fail construction. Install the existing last-login-method history before
selection. This does not select other MFA origins or factors, create a writer
service, grant consent, add an HTTP endpoint, or change ordinary defaults.

Only actual same-Work recorded native TOTP completion may update the observation.
The recorded method is exactly `totp` and its authentication/retention origin is
`Session.MFAAuthentication().Bindings().VerifiedAt`, not incomplete password
primary time. The existing conditional UPDATE checks the same namespace/notice,
consent before that authentication, withdrawal and monotonic observation time.
Missing consent remains a zero-row no-op and cannot create residual tracking.

The UPDATE follows provisional session persistence within the sole original Work
and precedes the existing session, recorded-factor, credential and final-time
rechecks. A wait on the consent row cannot bypass those original fences. Factor,
session, observation, audit and lifecycle effects commit or roll back together.
Challenges, wrong codes, failed transactions, replay and original outcome-only
recovery never write or renew an observation.

An MFA-aware password service may still complete ordinary signin when current
policy and known-empty factor authority allow it. Select the corresponding
existing password observation through
`passwordpostgres.NewMFASigninServiceWithLastLoginMethod` using a policy that also
allows `password`; this retains success tracking without recording a non-final
password challenge. The final TOTP effect must be separately selected by the
composition that owns actual MFA completion. No root contract or migration is
added. Native factories are additive and perform no I/O.

Constructor/protected-custody unit tests cover explicit scope and unchanged
default closure. Actual password comparison, enrollment, factor completion,
observation read and failure/rollback/replay behavior require the finite real
Reference HTTPS/PostgreSQL consumer; unit tests do not establish that runtime
acceptance on their own.
