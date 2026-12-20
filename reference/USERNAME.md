# Optional username composition

The reference library composes the public username and native password owners;
applications supply configuration, current policy and the declared external
sender/provider seams, not a domain store or orchestration implementation.
The baseline CLI does not implicitly enable this optional profile.

## Select the owned services

Set `StoreConfiguration.Username` with a frozen `username.Policy` and the
independent native selections. Signup reuses `PasswordSignup` configuration with
the distinct username operation; it still requires email verification. Signin
reuses `PasswordSignin` configuration without replacing the email login owner.
Their original pre-authentication handles are `UsernameSignupPreAuth` and
`UsernameSigninPreAuth`. Availability and Rename require their explicit native
configurations; nil exposes no corresponding handle.

For native signup, use `UsernameRegistrationVerification` to confirm the
delivered original proof and recover its outcome. This is independent of HTTP
and never substitutes the email registration owner or automatically signs in.

Use the fixed versioned normalization profile. Rename's native domain selects
that same profile, retained identifier keys and the thirty-day reuse cooldown.
Its action-specific primary must select `identity.username.update`, its exact
signed audience, cookie transport and retained issued CSRF keys. Configure that
target in `PasswordVerification.Native.Targets` before composition. Protected
counters must enable lockouts and retain the **same policy value** used by the
graph's risk evaluator, not a separately constructed equivalent. Signup HIBP
screening must admit `identity.username.signup` and retain that risk revision.
Authorization and risk revisions are separate contracts.

Availability uses its actual durable PostgreSQL counters and canonical audit
owner. Every request is separately metered before occupancy is disclosed. A
positive result is advisory, never a reservation; unavailable authority cannot
be interpreted as an available name.
Its configured counter schema is installed independently of the graph's selected
counter lane. Availability and rename install the native identifier cooldown
history even when signup and managed email are unselected.

For configured lengths, construct `Username.Policy` with
`username.NewPolicyWithEnrollmentBounds(username.ReferencePolicySpec(),
username.EnrollmentBounds{MinimumCodepoints: 4, MaximumCodepoints: 40})` and set
both availability/rename domains' `NormalizationProfile` to
`string(policy.ProfileID())`, retaining `username.ProfileVersion`. No route or
workflow is implicitly selected. This bounded profile has a distinct persisted
identity but the same canonical bytes; migration from an existing Latin-v1
tenant must be explicit and collision-aware. Narrowing enrollment within the
bounded profile preserves existing name lookup. New registration and rename
still apply the current before/after-normalization enrollment limits.

## Select transport independently

Set `StoreConfiguration.HTTPUsername` only for the desired routes:

| Selection | Route | Original flow method |
| --- | --- | --- |
| `Signup` | `POST /v1/username/signup` | `username-signup` |
| `Signin` | `POST /v1/username/signin` | `username` |
| `Availability` | `GET /v1/username/available?username=…` | none |
| `Rename` | `POST /v1/username/update` | fresh action-bound password proof |

Signup/signin require the original browser-device and HTTP rate owners. Their
trusted actor/revision come from deployment policy, not request input. Rename
requires explicit cookie-only protection, trusted HTTPS origins and a separate
keyed rate namespace/key. Disabled operations expose neither routes nor method
metadata. Selected operations with missing native dependencies fail composition.

For one-use CAPTCHA on username sign-in, opt into
`ComposeStoresWithUsernameSigninCaptcha` with the original username sign-in
selection and `PasswordSigninCaptchaConfiguration`. This alone mounts no
route. If `HTTPUsername.Signin` is also selected, include the provider response
as `captchaToken` on the existing request. The native owner enforces the
original username pre-authentication and finalizes evidence with the session.
Use original recovery after uncertainty; it does not reissue credentials.
This option does not change signup, availability or rename, and cannot be
combined with username TOTP continuation.

Use `ComposeStoresWithUsernameSignupCaptcha` to protect verification-only
username registration. Enable `HTTPUsername.Signup` separately to require
the write-only `captchaToken` on `POST /v1/username/signup`. Keep the original
pre-auth cookies and retry key: the native service checks CAPTCHA before HIBP
and hashing, then consumes the evidence with registration. Neither signup nor
verification issues a session. This graph uses one CAPTCHA custody history;
email signup stays ordinary.

When username signup and HTTP registration confirmation are selected, the
existing canonical email confirmation route authenticates signed issuance
provenance and chooses the persisted original email or username registration
owner. It never tries another owner after a failure. Managed-address confirmation
remains an independent selection. Automatic verification-signin cannot be
combined with this selected username-registration profile; composition rejects
that unsupported combination rather than substituting email custody.

## Consumer journey

1. Apply the graph's selected native migration plan, initialize features and
   confirm readiness. Original installed migration bytes remain unchanged.
   Registration's retained purpose predecessors install before username's
   supersets; session purpose extensions preserve the actually selected password,
   magic-link, MFA and verification lineage. Rename also installs the existing
   counted-preparation, lockout and action-proof consumption suffixes.
2. Initiate `username-signup` through `POST /v1/session/preauth-issue`. Retain
   its original flow and signed browser-device cookies. Submit username, email,
   password, original flow ID and its configured callback with one stable
   `Idempotency-Key`. Neutral collisions reveal no existing account or session.
3. Schedule `WorkerSet.ProcessDeliveryOne` through the existing worker owner.
   The external sender receives the real encrypted-queue verification delivery.
   Confirm its original token at `POST /v1/email/verification-confirm`. Signup
   and confirmation do not issue a session. Unverified username signin denies.
4. Initiate the separate `username` flow, retaining its cookies. Submit the
   original flow ID, username, password and the **signin** callback configured
   by `PasswordSignin.PreAuth` (which may differ from signup's callback).
   Retain the actual issued session cookie and `X-CSRF-Token`, plus the existing
   browser-device cookie required for password reauthentication.
5. Read the authenticated session. Trusted backend composition may use the
   existing public native `identity/postgres.Repository.GetIdentifierState` for
   that exact current self principal to obtain username ID and identifier/
   verification versions. This storage port is not browser authorization; never
   accept an arbitrary client-selected user/tenant for that read. No application
   SQL or replacement store is required. Generic directory HTTP composition is
   separate from the selected username transport.
6. Obtain fresh proof through `POST /v1/password/verify` for purpose
   `identity.password.verify`, action `identity.username.update` and the exact
   configured audience. Send original session/device cookies and issued CSRF.
   Submit the proof ID, username ID, both expected versions and replacement name
   to `/v1/username/update` with original CSRF and a stable idempotency key.
7. A canonical rename retires the old name and invalidates identifier-bound
   sessions. Its exact retry retains original cookie/proof/key/input and returns
   committed metadata after that session invalidation; it issues no credentials
   or renewed proof. Changed input under the same key conflicts. Sign in under
   the new canonical name, read that session and sign out with issued CSRF.

Without the TOTP selection below, enrolled or unknown MFA state denies this
username signin/rename profile. There is no password-only fallback. Username-only
registration and automatic confirmation-signin are not enabled by this profile.
Native contracts retain their broader ownership; this document
does not claim complete platform or release qualification.

`TestReferencePostgresUsernameHTTPS` runs this journey through the actual
reference HTTPS server and PostgreSQL/native owners, including coexisting email
confirmation, unverified signin denial, canonical occupancy, CSRF denial,
original rename recovery, old-session/old-name denial and logout. Only external
HIBP IO and the application's email sender are controlled. With the disposable
PostgreSQL fixture described in [the baseline guide](BASELINE.md), run from this
module with task-owned Go caches:

```sh
go test -race -tags=integration -run '^TestReferencePostgresUsernameHTTPS$' -count=1 .
```

## Explicit username/password TOTP

Set `Username.TOTP` to `UsernameTOTPConfiguration{Challenge: ..., Completion: ...}`
alongside `Username.Signin`. Challenge retains `MFAChallengeConfig`'s actual
issuer/custody keys, original expiry and TOTP-only methods. Completion retains
`PasswordTOTPConfiguration`'s real native counters, policy identity and envelope
keys. This selection supplies native `FeatureSet.UsernameTOTP()` independently
of email-password TOTP; it selects no HTTP route or enrollment by itself.

To select HTTPS, set `HTTPUsername.Signin` and
`HTTPMFA.UsernameTOTPVerify`. Initiate the original `username` pre-auth method,
then submit its real username/password/browser intent, retaining the same
`remember` choice on signin. An enrolled user receives
only challenge metadata and `X-MFA-Token`, not a session or CSRF token. Send the
original child/browser plus enrolled factor/code to `/v1/mfa/totp-verify` with
exact singleton `X-MFA-Variant: username`. Missing, duplicate or another origin's
selector never falls back to username. Successful committed completion issues
the original remember-policy session and CSRF token; ambiguity and historical
recovery disclose no credentials.

Apply the graph's additional `identity_username_mfa_primary` and
`identity_username_mfa_continuation` histories before serving. These append
constraints after the actual installed predecessors without changing legacy
records or migration bytes. Readiness requires their live successor constraints.
TOTP enrollment remains a separately selected genuine MFA workflow. Unknown
authority, stale primary/child, current identifier/account/factor withdrawal or
wrong browser/code denies; no secondary OTP, recovery, trusted-device or weaker
factor fallback follows. Rename's known-empty-factor profile is unchanged.

The focused PostgreSQL/HTTPS tests cover normal completion, wrong origin/browser/
code, rollback and lost-acknowledgement recovery, and current authority withdrawal:

```sh
go test -race -tags=integration -run '^TestReferencePostgresUsernameTOTP.*HTTPS$' -count=1 .
```
