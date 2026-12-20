# W1+: 67/67 · W2+: 9/67 · W3: 0/67 · slots busy: 12/12

Overall launch-scope estimate: ~69–74%, not a measured percentage. Four CAPTCHA leaves are W2; neutral OneTap signup/login, combined OIDC prompts, provider-bound SSO, administrator key revoke, ordinary SCIM addresses and canonical creation outbox are delivered. Shared lifecycle and W3 work remain substantial.

## Unit table

Recount from verified `origin/main`: identity `407b5a0b`; authentication `ea9b7da1`; authorization `71a3189b`; capability `43ce4669`; identifier `b0bb880e`; password `485645cb`; webauthn `7c002adb`; passkey `292c6885`; organization `ba67674a`; sso `29846443`; scim `c8d0e9df`; oauth-server `82ecd93f`. Source/test inspection, not fresh execution. W1 is a working-path lower bound; all 67 meet it, so Phase 2 begins. The +8 W1 checkpoint is already at its numerical ceiling.

| Unit | Level | Owner | Next step |
|---|---|---|---|
| primitive/authentication-identity-contracts | W2 | — | W3 after Phase 2 API review |
| primitive/authorization-identity-contracts | W1 | v2_auth_fixture_compat | Typed role/permission contracts 0a75cfa main Required green; administrative typed interface active |
| primitive/capability-identity-contracts | W2 | — | W3 after Phase 2 API review |
| primitive/capability-postgres-identity-contracts | W1 | — | Exact provider-bound SSO adapter be7d744 main Required green; consumer composed |
| primitive/identifier-identity-contracts | W2 | — | W3 after Phase 2 API review |
| primitive/password-secret-contracts | W2 | — | W3 after Phase 2 API review |
| identity | W1 | v2_a34_review | Canonical creation outbox d636e02 main Required green; CAPTCHA site-disable owner actual PG passed, review active |
| identity/postgres | W1 | — | Native deletion/locale ack, SSO evidence, OneTap and administrator password kernel prerequisites public bc822cb9 |
| identity/session | W1 | v2_a68_identitytest | Exact admin revoke-policy typed prerequisite and keyed HTTP profile active |
| identity/session/postgres | W1 | — | Admin actor/complete target session revoke native 2902fe81 public |
| identity/session/valkey | W1 | — | Cache product profiles and cutoff complete; selected canonical lifecycle foundation/consumer composition remains |
| identity/delivery | W1 | — | Original typed message purpose and exact OTP capture-clear public ec0e8a0f |
| identity/delivery/postgres | W1 | — | Authenticated native attempt-purpose projection public 4a6eeb77 |
| identity/risk | W1 | — | M35 exact OTP CAPTCHA admission and audited denial pushed 42ca4fe8 |
| identity/risk/postgres | W1 | v2_a60_risk_captcha | Unavailable/publication/per-record replay native public2cb15068; exhaustion PG/review passed; canonical epoch lifecycle next |
| identity/risk/valkey | W1 | — | M35 missing configured root restore passed real TLS Valkey and pushed 9615b06e |
| identity/risk/captcha | W1 | v2_a34_review | Explicit native site-disable and actual audit/outbox rollback PG passed; final independent review |
| identity/risk/captcha/recaptcha | W2 | — | Exact classic Siteverify v3 policy and consumer composition confirmed; public-pin tests/vet pass |
| identity/risk/captcha/turnstile | W2 | — | Exact v0/free policy complete; foreign-profile constructor correction public a361a304 |
| identity/risk/captcha/hcaptcha | W2 | — | Exact Publisher/Pro Siteverify profile and Reference composition mapped at 7f164801; standalone tests/vet pass; W3 pending |
| identity/risk/captcha/captchafox | W2 | — | Exact selected Free Siteverify profile and consumer composition confirmed; public-pin tests/vet pass |
| identity/risk/hibp | W1 | — | Protocol, breach and error outcomes complete; canonical configuration/cache-reset lifecycle remains |
| identity/password | W1 | v2_a68_identitytest | Admin replacement root/Kernel and session/risk/MFA producers public; keyed/HTTP real PG active |
| identity/password/postgres | W1 | v2_a68_identitytest | Admin outbox prerequisite draft80 eligible checks; native explicit and keyed composition queued |
| identity/username | W2 | — | Existing and configured username catalog composed; actual PG native/HTTPS passed, published 73aae354; W3 pending |
| identity/email | W1 | — | Ordinary operations composed; W2 lifecycle checkpoint/deletion dependency |
| identity/magiclink | W1 | — | Authenticated expiry native/HTTP and Reference public af26f09d/014f6874/f225f6a5 |
| identity/otp | W1 | — | Atomic CAPTCHA signin actual PG/HTTPS passed; native/HTTP/Reference pushed 771b9a95 |
| identity/otp/postgres | W1 | — | Native OTP CAPTCHA consumption/recovery PG passed; pushed c7567a6f |
| identity/phone | W1 | — | Ordinary eight operations composed; W2 lifecycle/export contributor remains |
| identity/anonymous | W1 | — | Four-field HTTP/Reference tested; paired publication pending |
| identity/anonymous/postgres | W1 | — | Four-field native upgrade reviewed; source delivery pending |
| identity/mfa | W1 | primary | Email-OTP recovery-code regeneration genuine PG/unknown-ack and review passed; publication active |
| identity/mfa/postgres | W1 | primary | Neutral OneTap first-account and admin actor fence public; native OTP regeneration approved |
| webauthn | W1 | — | Packed-self root d68f8af publicly delivered, exact Required green |
| webauthn/postgres | W1 | — | Packed-self native three-algorithm PG, review and Required passed; public b9ef9a4 |
| passkey | W1 | v2_a34_otp_captcha | Packed-self native/HTTP/Reference actual PG and review pass; publication prep |
| passkey/postgres | W1 | — | Keyed-options 6f15359 main Required green; packed-self downstream reviewed |
| identity/oauth | W1 | — | Generic OAuth2 and OIDC Reference delivered; native fixture corrected 81217fdb |
| identity/oauth/postgres | W1 | — | Generic OIDC first-account and terminal refusal composed on main |
| identity/oauth/providers | W1 | — | Named third-party drivers deferred until explicitly requested; A28 Apple work preserved |
| identity/oauth/onetap | W1 | — | Neutral linked and first-account signup/co-enabled MFA readiness composed on main98370c83; other catalog lifecycle scopes remain |
| identity/oauth/proxy | W1 | — | Production-global binding and exact two-origin ack native/Reference public cac6ed18 |
| identity/apikey | W1 | v2_m37_deletion_core | Administrator Get/List and revoke composed0a713c3f; modern uncached USER quota reduction active |
| identity/apikey/postgres | W1 | v2_m37_deletion_core | Real quota clamp/debit/old-reader fail-closed PG passed, Reference selected next |
| identity/apikey/valkey | W1 | — | Bare SHA-256/modern coexistence real PG+TLS Valkey passed; fdb9220d/d5db696e pushed; required lifecycle foundation remains |
| identity/impersonation | W1 | — | Ordinary seven operations composed; shared lifecycle checkpoint seam remains |
| identity/impersonation/postgres | W1 | — | M24 native approved Start quota PG passed and pushed af0efcf3 |
| organization | W1 | v2_a44_capability_consumer | Exact invitation-list status selector/effective expiry/paging active |
| organization/postgres | W1 | v2_a44_capability_consumer | Provider-bound proof native a6c4864 public; invitation status selector actual PG passed |
| sso | W1 | — | Opt-in discovery actual PG/HTTPS passed and Reference composed |
| sso/domain-verification | W1 | — | Provider-bound selected proof native187d32c and Reference0a713c3f public |
| sso/oidc | W1 | v2_a56_oauth_server_device | Explicit optional bounded same-subject UserInfo policy/provenance active |
| sso/oauth2 | W1 | — | Explicit generic ClientSecretBasic native and Reference pushed |
| sso/saml | W1 | primary | Exact selected NameID policy leaf88f98a7/native0005ef1 public, Reference public-pin compile passes |
| sso/postgres | W1 | v2_a56_oauth_server_device | Provider-bound proof + selected SAML native public; optional OIDC UserInfo mixed provenance correction review |
| scim | W1 | v2_a60_review | Ordinary addresses and frozen legacy Bulk public5c46365; fresh versioned Schema4 actual PG passed, review |
| scim/postgres | W1 | v2_a60_review | Ordinary addresses native878ce26 public; selected fresh Bulk profile under review |
| scim/organization | W1 | — | Group-role exact observation actual PG passed/reviewed; native be418ef and Reference d8c56ad7 pushed |
| oauth-server | W1 | — | Email claims update, phone guard and Reference composed |
| oauth-server/oidc | W1 | v2_proxy_w2_close | Combined prompts public; standalone select_account exact native and HTTPS actual PG passed, final freeze next |
| oauth-server/device | W1 | — | Device collision recovery public; exact native lint correction967be99 Required green |
| oauth-server/postgres | W1 | v2_proxy_w2_close | Combined prompts and Required green967be99; selected distinct-account bridge active |
| identity/i18n | W1 | v2_a44_domain_verification | Locale deletion/proved absence composed d29855ff; exact storage-neutral lifecycle contributor contract active |
| identity/http | W1 | — | OneTap signup, combined prompts, provider-bound SSO and admin key revoke composed on main |
| identity/reference | W1 | primary | Neutral signup, provider-bound proof, admin revoke, ordinary SCIM pin and locale deletion composed |
| identity/identitytest | W1 | — | Typed native OTP-clear helper and exact purpose projection public4a6eeb77; consumer guidance5e77b8bf |

## Running

- primary → original session; integration, delivery, review and refill
- v2_a34_otp_captcha → approved packed-self passkey publication patches
- v2_a44_domain_verification → typed i18n lifecycle contributor contract
- v2_a39_review → organization invitation status/cursor independent review
- v2_a56_oauth_server_device → selected SSO OIDC UserInfo corrected profile
- v2_a68_identitytest → keyed administrative password-set + HTTP/Reference
- v2_a60_risk_captcha → canonical risk epoch publication lifecycle
- v2_a34_review → native CAPTCHA site-disable independent review
- v2_auth_fixture_compat → primitive authorization administrative typed contracts
- v2_m37_deletion_core → selected USER-key quota reduction
- v2_a60_review → selected fresh SCIM addresses Bulk Schema4 review
- v2_proxy_w2_close → OIDC select_account native bridge

Linear backfill complete and independently refetched: [project](https://linear.app/shipit-oy-ab/project/golib-identity-platform-e4df128f4daf/issues), 297 issues, 67 canonical parents; 86 Completed scopes, 96 Ready, 41 In Progress, 66 Blocked, 8 Deferred; zero completed unit parents. Incremental delivery updates continue.

## Ready

| Assignment | Unit → W2 | Next profile | Writable paths |
|---|---|---|---|

| P2-select-account | oauth-server/oidc | Deliver approved distinct-account native and HTTP selection profile after review | Identity Kernel/session; OAuth server root/child/native; dedicated Reference |
| P2-site-disable | identity/risk/captcha | Deliver approved root/Kernel and real native outbox site policy after review | Identity root/Kernel/risk; outbox adapter |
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
| P2-scim-bulk-addresses | scim/postgres | Explicit new selected versioned planner/execution after ordinary address delivery; preserve retained versions | go-scim native Bulk admission/planning and dedicated production tests |
| P2-member-search | organization | Exact optional member-list search contract/predicate and native/reference consumer | go-organization dedicated member read and Reference |
| P2-packed-passkey | passkey | Compose packed-self policy with genuine downstream selected consumer after native pin | go-passkey; dedicated Reference passkey files |
| P2-risk-cache | identity/risk/valkey | Remaining native recovery/topology catalog after journal-fenced delivery | risk/valkey/**; dedicated reference admission-cache files |

## Open deferred Linear issues per unit

identity/postgres: 1; scim/postgres: 1; sso/domain-verification: 1; all other units 0 recorded.

Launch scope decision: all named third-party OAuth provider integrations are parked until explicitly requested, including Apple and GitHub candidates A28/A29. Generic OAuth/OIDC, One Tap, proxy, OAuth server, SSO, SCIM, and all other core work remain required; the 67-unit inventory and full qualification target remain retained. Do not count named-driver implementation as a launch prerequisite or use it as parallel filler.
