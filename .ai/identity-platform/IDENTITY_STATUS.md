# W1+: 67/67 · W2+: 6/67 · W3: 0/67 · slots busy: 12/12

Overall launch-scope estimate: ~67–72%, comparable to the earlier v1 60–65% estimate. Delivered username, cache, OTP CAPTCHA and other working profiles advance this estimate. Both cache adapter core assessments were provisionally complete but their required canonical lifecycle foundation remains open; W2 counts include shared composition.

## Unit table

Recount from verified `origin/main`: identity `407b5a0b`; authentication `ea9b7da1`; authorization `71a3189b`; capability `43ce4669`; identifier `b0bb880e`; password `485645cb`; webauthn `7c002adb`; passkey `292c6885`; organization `ba67674a`; sso `29846443`; scim `c8d0e9df`; oauth-server `82ecd93f`. Source/test inspection, not fresh execution. W1 is a working-path lower bound; all 67 meet it, so Phase 2 begins. The +8 W1 checkpoint is already at its numerical ceiling.

| Unit | Level | Owner | Next step |
|---|---|---|---|
| primitive/authentication-identity-contracts | W2 | — | W3 after Phase 2 API review |
| primitive/authorization-identity-contracts | W1 | — | Role/permission profile reviewed; protected-main carrier CI running |
| primitive/capability-identity-contracts | W2 | — | W3 after Phase 2 API review |
| primitive/capability-postgres-identity-contracts | W1 | — | Authenticated expiry and exact deletion adapter public c8fb13e; provider-bound SSO adapter pending |
| primitive/identifier-identity-contracts | W2 | — | W3 after Phase 2 API review |
| primitive/password-secret-contracts | W2 | — | W3 after Phase 2 API review |
| identity | W1 | primary | Canonical lifecycle root d7eae711 and Kernel b832a8b1 public; outbox adapter corrected fixture, exact Required CI pending |
| identity/postgres | W1 | v2_username_w2_close | Native pending deletion and exact proof public c5ac6a05/c38decfa; selected locale cleanup tested, review pending |
| identity/session | W1 | — | Recovered password/code refresh native and HTTPS public 139d8dc1/f49221bd |
| identity/session/postgres | W1 | — | Native rotation real PG passed and public composition delivered |
| identity/session/valkey | W1 | — | Cache product profiles and cutoff complete; selected canonical lifecycle foundation/consumer composition remains |
| identity/delivery | W1 | — | Locale availability 7e14f554 pushed; exact CI running |
| identity/delivery/postgres | W1 | — | Pinned resubmit 0ee8211f pushed; CI unconfirmed |
| identity/risk | W1 | — | M35 exact OTP CAPTCHA admission and audited denial pushed 42ca4fe8 |
| identity/risk/postgres | W1 | primary | Native canonical unavailable audit/rollback PG passed and review approved; ordered delivery pending |
| identity/risk/valkey | W1 | — | M35 missing configured root restore passed real TLS Valkey and pushed 9615b06e |
| identity/risk/captcha | W1 | — | Observed provider attribution and safe audit failure delivered 13bc2598; native denial receipt/site lifecycle remains |
| identity/risk/captcha/recaptcha | W1 | — | Selected v3 protocol complete, deterministic tests pass; shared configuration publication remains |
| identity/risk/captcha/turnstile | W1 | v2_a44_capability_consumer | Exact selected profile W2 closure/gap under review |
| identity/risk/captcha/hcaptcha | W2 | — | Exact Publisher/Pro Siteverify profile and Reference composition mapped at 7f164801; standalone tests/vet pass; W3 pending |
| identity/risk/captcha/captchafox | W1 | v2_auth_fixture_compat | Exact selected profile W2 closure/gap under review |
| identity/risk/hibp | W1 | — | Protocol, breach and error outcomes complete; canonical configuration/cache-reset lifecycle remains |
| identity/password | W1 | — | Reset-inspection proof reviewed; integration pending |
| identity/password/postgres | W1 | — | Native email TOTP reset reviewed; split source publication and HTTP remain |
| identity/username | W2 | — | Existing and configured username catalog composed; actual PG native/HTTPS passed, published 73aae354; W3 pending |
| identity/email | W1 | — | Ordinary operations composed; W2 lifecycle checkpoint/deletion dependency |
| identity/magiclink | W1 | — | Authenticated expiry native/HTTP and Reference public af26f09d/014f6874/f225f6a5 |
| identity/otp | W1 | — | Atomic CAPTCHA signin actual PG/HTTPS passed; native/HTTP/Reference pushed 771b9a95 |
| identity/otp/postgres | W1 | — | Native OTP CAPTCHA consumption/recovery PG passed; pushed c7567a6f |
| identity/phone | W1 | — | Ordinary eight operations composed; W2 lifecycle/export contributor remains |
| identity/anonymous | W1 | — | Four-field HTTP/Reference tested; paired publication pending |
| identity/anonymous/postgres | W1 | — | Four-field native upgrade reviewed; source delivery pending |
| identity/mfa | W1 | — | Phone TOTP HTTPS reviewed; HTTP/reference publication pending |
| identity/mfa/postgres | W1 | — | SHA256 native PG profile reviewed; integration pending |
| webauthn | W1 | — | Packed-self root d68f8af publicly delivered, exact Required green |
| webauthn/postgres | W1 | primary | Public-root pin, exact PG tests and review pass; carrier b9ef9a4 CI pending |
| passkey | W1 | — | RS256 native/Reference tested; review/publication pending |
| passkey/postgres | W1 | primary | Keyed-options exact combined carrier 6f15359 in Required CI; protected-main publication pending |
| identity/oauth | W1 | — | Generic OAuth2 and OIDC Reference delivered; native fixture corrected 81217fdb |
| identity/oauth/postgres | W1 | — | Generic OIDC first-account and terminal refusal composed on main |
| identity/oauth/providers | W1 | — | Named third-party drivers deferred until explicitly requested; A28 Apple work preserved |
| identity/oauth/onetap | W1 | v2_a34_otp_captcha | Neutral linked profile ready for ordered push; first-account real PG/HTTPS passed, co-enabled readiness fix active |
| identity/oauth/proxy | W1 | — | Production-global binding and exact two-origin ack native/Reference public cac6ed18 |
| identity/apikey | W1 | v2_m37_deletion_core | Explicit administrator metadata public f225f6a5; target-key revoke native and HTTP next |
| identity/apikey/postgres | W1 | v2_m37_deletion_core | Native/HTTP/admin metadata 313eb0d0; selected administrator revoke active |
| identity/apikey/valkey | W1 | — | Bare SHA-256/modern coexistence real PG+TLS Valkey passed; fdb9220d/d5db696e pushed; required lifecycle foundation remains |
| identity/impersonation | W1 | — | Ordinary seven operations composed; shared lifecycle checkpoint seam remains |
| identity/impersonation/postgres | W1 | — | M24 native approved Start quota PG passed and pushed af0efcf3 |
| organization | W1 | — | Selected membership root/HTTP/Reference pushed; claim fence b01c11d |
| organization/postgres | W1 | — | Public bootstrap pin fixed and genuine team-list/nonmember PG proved; d9b33c5 pushed |
| sso | W1 | — | Opt-in discovery actual PG/HTTPS passed and Reference composed |
| sso/domain-verification | W1 | v2_a44_domain_verification | Provider-bound selected native+HTTP actual PG passed, DNS bound correction approved; ordered delivery prep |
| sso/oidc | W1 | — | Typed RP logout error pushed and consumer composed |
| sso/oauth2 | W1 | — | Explicit generic ClientSecretBasic native and Reference pushed |
| sso/saml | W1 | — | AuthnContext plus selected native logout-denial projection public 318e222 |
| sso/postgres | W1 | v2_a44_domain_verification | Selected issuer 278bb72 and provider-bound candidate approved; delivery patches next |
| scim | W1 | v2_a41_organization_pg | Bulk User extension correction e559e71; standard address schema profile active |
| scim/postgres | W1 | — | Legacy and selected Bulk User extension native correction 3b24ac0 public, Required CI pending |
| scim/organization | W1 | — | Group-role exact observation actual PG passed/reviewed; native be418ef and Reference d8c56ad7 pushed |
| oauth-server | W1 | — | Email claims update, phone guard and Reference composed |
| oauth-server/oidc | W1 | v2_proxy_w2_close | Combined login/consent profile approved with delivery patches ready; select_account native bridge active |
| oauth-server/device | W1 | — | Device collision recovery root/device/native e3ca79b and Reference f225f6a5 public |
| oauth-server/postgres | W1 | — | Device recovery and refresh public; combined OIDC profile queued for ordered delivery |
| identity/i18n | W1 | v2_a60_risk_captcha | Same-Work locale deletion/proved absence actual PG and independent review passed; delivery prep |
| identity/http | W1 | — | New admin API-key and MagicLink expiry public; additional OneTap profile in review |
| identity/reference | W1 | primary | New administrator metadata, exact MagicLink expiry and device pin f225f6a5 delivered |
| identity/identitytest | W1 | primary | Header/cookie public and reviewed native OTP-clear ready for ordered push |

## Running

- primary → original session; integration, delivery, review and refill
- v2_a34_otp_captcha → OneTap co-enabled MFA readiness correction
- v2_a44_domain_verification → approved provider-bound SSO publication patches
- v2_a44_capability_consumer → Turnstile exact provider-binding constructor correction
- v2_a56_oauth_server_device → exact OAuth-server Required CI failure diagnosis/fix
- v2_a68_identitytest → genuine administrative password-set profile
- v2_a60_risk_captcha → approved i18n native deletion publication prep
- v2_username_w2_close → reCAPTCHA exact selected profile W2 closure/gap
- v2_auth_fixture_compat → CAPTCHAfox selected W2 closure/gap
- v2_m37_deletion_core → modern administrative API-key revoke
- v2_a41_organization_pg → SCIM standard User addresses
- v2_proxy_w2_close → OIDC select_account native bridge

Linear backfill complete and independently refetched: [project](https://linear.app/shipit-oy-ab/project/golib-identity-platform-e4df128f4daf/issues), 282 issues, 67 canonical parents; 59 completed child scopes, 98 Ready, 51 In Progress, 66 Blocked, 8 Deferred; no completed unit parent. Incremental delivery batch in progress.

## Ready

| Assignment | Unit → W2 | Next profile | Writable paths |
|---|---|---|---|

| P2-oidc-combined | oauth-server/oidc | Deliver approved login+consent profile and native pins | go-oauth-server root, oidc, postgres; dedicated identity HTTP/Reference files |
| P2-onetap-linked | identity/oauth/onetap | Deliver approved neutral linked-account slice through native+HTTP+Reference | Ordered nine reviewed module patches, preserve shared fixture hooks |
| P2-key-management | identity/apikey | Remaining owner/organization rotation and import management catalog | apikey root; http/apikey; dedicated Reference management files |
| P2-otp-reset | identity/otp | Email OTP password reset protected profile after atomic sign-in publication | otp/**; password OTP-specific owners; http/otp |
| P2-sso-postgres | sso/postgres | Native provider registry/lifecycle profile independent of domain claim | go-sso/postgres provider paths excluding domain claim |
| P2-sso-oidc | sso/oidc | RP logout/discovery/replay and provider configuration coverage | go-sso/oidc; reference enterprise_oidc* |
| P2-saml | sso/saml | Remaining federation assertion/response and signed-request profile | go-sso/saml; reference enterprise_saml* |
| P2-scim | scim | Remaining protocol operations and explicit extension/patch profiles | go-scim root; reference scim protocol-specific files |
| P2-scim-membership | scim/postgres | Remaining connection-wide user membership/organization observation profiles | go-scim/postgres dedicated connection/group owners |
| P2-organization | organization | Remaining team/invitation/member custom-role management catalog | go-organization root + dedicated organization HTTP/Reference files |
| P2-password | identity/password | Remaining password reset/reauth/change profile independent of deletion | password root, password/postgres dedicated reset files, http/password |
| P2-anonymous | identity/anonymous | Complete remaining anonymous upgrade/result profile | anonymous/**; dedicated HTTP/Reference anonymous files |
| P2-mfa | identity/mfa | Remaining MFA factor/confirmation/backup/recovery profile excluding session rotation | mfa/**; dedicated Reference MFA files |
| P2-delivery | identity/delivery | Remaining native provider-neutral notice/custody and resubmit profile | delivery/**; dedicated HTTP/Reference delivery files |
| P2-recaptcha | identity/risk/captcha/recaptcha | Verify exact selected v3 complete profile and composition | risk/captcha/recaptcha/** |
| P2-otp-toolkit | identity/identitytest | Deliver reviewed typed OTP-clear helper and native purpose projection | delivery, delivery/postgres, identitytest, dedicated Reference docs |
| P2-packed-passkey | passkey | Compose packed-self policy with genuine downstream selected consumer after native pin | go-passkey; dedicated Reference passkey files |
| P2-risk-cache | identity/risk/valkey | Remaining native recovery/topology catalog after journal-fenced delivery | risk/valkey/**; dedicated reference admission-cache files |

## Open deferred Linear issues per unit

identity/postgres: 1; scim/postgres: 1; sso/domain-verification: 1; all other units 0 recorded.

Launch scope decision: all named third-party OAuth provider integrations are parked until explicitly requested, including Apple and GitHub candidates A28/A29. Generic OAuth/OIDC, One Tap, proxy, OAuth server, SSO, SCIM, and all other core work remain required; the 67-unit inventory and full qualification target remain retained. Do not count named-driver implementation as a launch prerequisite or use it as parallel filler.
