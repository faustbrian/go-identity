# W1+: 67/67 · W2+: 4/67 · W3: 0/67 · slots busy: 10/12

## Unit table

Recount from verified `origin/main`: identity `407b5a0b`; authentication `ea9b7da1`; authorization `71a3189b`; capability `43ce4669`; identifier `b0bb880e`; password `485645cb`; webauthn `7c002adb`; passkey `292c6885`; organization `ba67674a`; sso `29846443`; scim `c8d0e9df`; oauth-server `82ecd93f`. Source/test inspection, not fresh execution. W1 is a working-path lower bound; all 67 meet it, so Phase 2 begins. The +8 W1 checkpoint is already at its numerical ceiling.

| Unit | Level | Owner | Next step |
|---|---|---|---|
| primitive/authentication-identity-contracts | W2 | — | W3 after Phase 2 API review |
| primitive/authorization-identity-contracts | W1 | a01_authorization | B1 role/permission contract profile |
| primitive/capability-identity-contracts | W2 | — | W3 after Phase 2 API review |
| primitive/capability-postgres-identity-contracts | W1 | a02_capability | B1 public protected mutation profile beyond account-link |
| primitive/identifier-identity-contracts | W2 | — | W3 after Phase 2 API review |
| primitive/password-secret-contracts | W2 | — | W3 after Phase 2 API review |
| identity | W1 | a03_identity | B1 first unproven non-privacy identity lifecycle operation |
| identity/postgres | W1 | a04_kernel_pg | B1 native creation/recovery profile, public owner tests |
| identity/session | W1 | a05_session | B1/B3 session issue/read/logout/freshness profile |
| identity/session/postgres | W1 | — | Required-CI repair tested/reviewed; integrating |
| identity/session/valkey | W1 | — | M38 cache projection profile |
| identity/delivery | W1 | — | Locale availability implemented/tested; independent review pending |
| identity/delivery/postgres | W1 | a08_delivery_pg | B1 native retry and recovery profile |
| identity/risk | W1 | — | M35 admission policy profile |
| identity/risk/postgres | W1 | — | M35 native admission recovery |
| identity/risk/valkey | W1 | — | M35 Valkey topology profile |
| identity/risk/captcha | W1 | — | M35 neutral CAPTCHA policy profile |
| identity/risk/captcha/recaptcha | W1 | — | M35 reCAPTCHA provider profile |
| identity/risk/captcha/turnstile | W1 | — | M35 Turnstile provider profile |
| identity/risk/captcha/hcaptcha | W1 | — | M35 hCaptcha provider profile |
| identity/risk/captcha/captchafox | W1 | — | M35 CAPTCHAfox provider profile |
| identity/risk/hibp | W1 | a12_hibp | B2/B3 required signup/reset/change HIBP profile |
| identity/password | W1 | a10_password | B2/B3 public reset/change/reauthentication profile |
| identity/password/postgres | W1 | a11_password_pg | B2/B3 native reset and password change profile |
| identity/username | W1 | — | M05 username availability/signin/rename |
| identity/email | W1 | — | M04 address list/get/remove/change |
| identity/magiclink | W1 | — | M06 delivered signin and passwordless signup profile |
| identity/otp | W1 | — | M07 email OTP purpose profile |
| identity/otp/postgres | W1 | — | M07 native OTP reserved completion |
| identity/phone | W1 | — | M08 phone verification/signin/change/reset profile |
| identity/anonymous | W1 | — | M09 anonymous upgrade profile |
| identity/anonymous/postgres | W1 | — | M09 native anonymous upgrade profile |
| identity/mfa | W1 | — | M10 TOTP enrollment/signin profile |
| identity/mfa/postgres | W1 | — | M10 native TOTP enrollment/signin profile |
| webauthn | W1 | — | M15 registration/assertion profile |
| webauthn/postgres | W1 | — | M15 native credential profile |
| passkey | W1 | — | M16 signup/signin/manage profile |
| passkey/postgres | W1 | — | M16 reproduce CI commit-disconnect failure |
| identity/oauth | W1 | — | M17 social callback and first-link profile |
| identity/oauth/postgres | W1 | — | M17 native social signup/link/session profile |
| identity/oauth/providers | W1 | — | M17 Microsoft, Apple, GitHub HTTP, then remaining providers |
| identity/oauth/onetap | W1 | — | M19 One Tap selected signup/link profile |
| identity/oauth/proxy | W1 | — | M20 proxy initiation/tenant profile |
| identity/apikey | W1 | — | M21 user/organization key profile |
| identity/apikey/postgres | W1 | — | M21 durable key profile |
| identity/apikey/valkey | W1 | — | M21 cache profile |
| identity/impersonation | W1 | — | M24 bounded audited impersonation profile |
| identity/impersonation/postgres | W1 | — | M24 native impersonation profile |
| organization | W1 | — | M22 organization create/invite/roles/last-owner profile |
| organization/postgres | W1 | — | M22 native membership/invitation profile |
| sso | W1 | — | M25 domain/provider registration profile |
| sso/domain-verification | W1 | — | M25 public domain challenge/verify composition |
| sso/oidc | W1 | — | M26 OIDC federation profile |
| sso/oauth2 | W1 | — | M26 OAuth2 federation profile |
| sso/saml | W1 | — | M27 SAML selected profile |
| sso/postgres | W1 | — | M25 native domain/provider profile |
| scim | W1 | — | M28 user lifecycle/discovery/filter profile |
| scim/postgres | W1 | — | M28 native SCIM user profile; existing CI timeout |
| scim/organization | W1 | — | M29 directory reconciliation profile |
| oauth-server | W1 | — | M30 authorization code/consent profile |
| oauth-server/oidc | W1 | — | M31 OIDC protocol profile |
| oauth-server/device | W1 | — | M34 subject-bound device profile |
| oauth-server/postgres | W1 | — | M30 native grant/refresh profile |
| identity/i18n | W1 | — | M36 locale profiles |
| identity/http | W1 | a09_http | B1 typed operation/opt-in OpenAPI profile |
| identity/reference | W1 | — | B1 runnable quick-start; M39 full launch consumer |
| identity/identitytest | W1 | — | M39 reusable consumer contract profile |

## Running

- a01_authorization → A01: primitive/authorization-identity-contracts, B1 role/permission contract profile
- a02_capability → A02: primitive/capability-postgres-identity-contracts, B1 public protected mutation profile beyond account-link
- a03_identity → A03: identity, B1 first unproven non-privacy identity lifecycle operation
- a04_kernel_pg → A04: identity/postgres, B1 native creation/recovery profile, public owner tests
- a05_session → A05: identity/session, B1/B3 session issue/read/logout/freshness profile
- a08_delivery_pg → A08: identity/delivery/postgres, B1 native retry and recovery profile
- a09_http → A09: identity/http, B1 typed operation/opt-in OpenAPI profile
- a10_password → A10: identity/password, B2/B3 public reset/change/reauthentication profile
- a11_password_pg → A11: identity/password/postgres, B2/B3 native reset and password change profile
- a12_hibp → A12: identity/risk/hibp, B2/B3 required signup/reset/change HIBP profile

## Ready

| Assignment | Unit → W2 | Next profile | Writable paths |
|---|---|---|---|
| A13 | identity/email | M04 address list/get/remove/change profile | go-identity/email/**; http/email; reference/email* |
| A14 | identity/username | M05 profile availability/signin/rename | go-identity/username/**; username native and reference files |
| A15 | identity/magiclink | M06 delivered signin/signup | go-identity/magiclink/**; http/magiclink; reference/magiclink* |
| A16 | identity/otp | M07 public purpose-bound email challenge profile | go-identity/otp root; http/otp; reference/otp* |
| A17 | identity/otp/postgres | M07 native reserved challenge completion | go-identity/otp/postgres/**; reference email-OTP tests |
| A18 | identity/phone | M08 verified phone enrollment and change profile | go-identity/phone/**; http/phone; reference/phone* |
| A19 | identity/anonymous | M09 public collision-safe upgrade profile | go-identity/anonymous root; http/anonymous; reference/anonymous* |
| A20 | identity/anonymous/postgres | M09 native atomic upgrade/collision profile | go-identity/anonymous/postgres/** |
| A21 | identity/mfa | M10 TOTP enrollment/signin profile | go-identity/mfa root; http/mfa; reference/mfa_totp* |
| A22 | identity/mfa/postgres | M10 native TOTP profile | go-identity/mfa/postgres/** |
| A23 | webauthn | M15 public registration/assertion profile | go-webauthn root *.go; docs |
| A24 | webauthn/postgres | M15 native durable credential profile | go-webauthn/postgres/** |
| A25 | passkey/postgres | M16 CI failing keyed options actual-commit disconnect | go-passkey/postgres/**; matching targeted tests |
| A26 | passkey | M16 passkey signup/signin management profile | go-passkey root *.go; go-identity/reference/passkey* |
| A27 | identity/oauth/providers | M17 Microsoft browser profile | go-identity/oauth/providers/microsoft* and narrow Microsoft reference/HTTP wiring |
| A28 | identity/oauth/providers | M17 Apple browser profile | go-identity/oauth/providers/apple* and narrow Apple reference/HTTP wiring |
| A29 | identity/oauth | M17 GitHub OAuth2 HTTP callback/link profile | go-identity/http/oauth OAuth2 files; reference GitHub wiring; oauth native API as needed |
| A30 | identity/oauth/postgres | M17 generic OIDC first-time signup/link profile | go-identity/oauth/postgres selected OIDC; reference matching tests |
| A31 | identity/reference | M39 runnable clean-consumer quick-start (start B1 baseline) | go-identity/reference/examples; README Quick start; dedicated tests |

## Open deferred Linear issues per unit

All 67 units: 0 open deferred issues (no matching open unit parents in the Golib identity platform project).
