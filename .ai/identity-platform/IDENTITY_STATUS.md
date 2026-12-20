# W1+: 67/67 · W2+: 10/67 · W3: 0/67 · slots busy: 12/12

Overall launch-scope estimate: ~70–75%, not a measured percentage. The four CAPTCHA leaves and i18n are W2. Selected SCIM Bulk, USER-key quota, packed-self passkey, OIDC UserInfo, CAPTCHA site disablement and member search have been composed or published. SSO Required CI has a known domain-verification lint blocker under correction; shared lifecycle and W3 remain substantial.

## Unit table

Recount from verified `origin/main`: identity `407b5a0b`; authentication `ea9b7da1`; authorization `71a3189b`; capability `43ce4669`; identifier `b0bb880e`; password `485645cb`; webauthn `7c002adb`; passkey `292c6885`; organization `ba67674a`; sso `29846443`; scim `c8d0e9df`; oauth-server `82ecd93f`. Source/test inspection, not fresh execution. W1 is a working-path lower bound; all 67 meet it, so Phase 2 begins. The +8 W1 checkpoint is already at its numerical ceiling.

| Unit | Level | Owner | Next step |
|---|---|---|---|
| primitive/authentication-identity-contracts | W2 | — | W3 after Phase 2 API review |
| primitive/authorization-identity-contracts | W1 | primary | Admin7f233b4 main Required green; final versioned statement98825b1 approved and protected CI carrier74 |
| primitive/capability-identity-contracts | W2 | — | W3 after Phase 2 API review |
| primitive/capability-postgres-identity-contracts | W1 | — | Exact provider-bound SSO adapter be7d744 main Required green; consumer composed |
| primitive/identifier-identity-contracts | W2 | — | W3 after Phase 2 API review |
| primitive/password-secret-contracts | W2 | — | W3 after Phase 2 API review |
| identity | W1 | v2_a68_identitytest | Canonical CAPTCHA site-disable root 328f35c6 published; forced-change user authority active |
| identity/postgres | W1 | v2_a34_otp_captcha | Site-disable Kernel 8baac335 published; keyed admin integration and forced-change ownership advancing |
| identity/session | W1 | v2_a68_identitytest | Exact admin revoke-policy typed prerequisite and keyed HTTP profile active |
| identity/session/postgres | W1 | — | Admin actor/complete target session revoke native 2902fe81 public |
| identity/session/valkey | W1 | — | Cache product profiles and cutoff complete; selected canonical lifecycle foundation/consumer composition remains |
| identity/delivery | W1 | — | Original typed message purpose and exact OTP capture-clear public ec0e8a0f |
| identity/delivery/postgres | W1 | — | Authenticated native attempt-purpose projection public 4a6eeb77 |
| identity/risk | W1 | — | M35 exact OTP CAPTCHA admission and audited denial pushed 42ca4fe8 |
| identity/risk/postgres | W1 | v2_a60_risk_captcha | Strict exhaustion audit public4c4ee67d; canonical risk epoch owner active; dedicated outbox adapter PG RED/GREEN |
| identity/risk/valkey | W1 | — | M35 missing configured root restore passed real TLS Valkey and pushed 9615b06e |
| identity/risk/captcha | W1 | v2_username_w2_close | Site-disable root328f35c6/Kernel8baac335/outbox55e5240/native5c8f7a58/docs5ac14809 public; selected configure-change active |
| identity/risk/captcha/recaptcha | W2 | — | Exact classic Siteverify v3 policy and consumer composition confirmed; public-pin tests/vet pass |
| identity/risk/captcha/turnstile | W2 | — | Exact v0/free policy complete; foreign-profile constructor correction public a361a304 |
| identity/risk/captcha/hcaptcha | W2 | — | Exact Publisher/Pro Siteverify profile and Reference composition mapped at 7f164801; standalone tests/vet pass; W3 pending |
| identity/risk/captcha/captchafox | W2 | — | Exact selected Free Siteverify profile and consumer composition confirmed; public-pin tests/vet pass |
| identity/risk/hibp | W1 | — | Protocol, breach and error outcomes complete; canonical configuration/cache-reset lifecycle remains |
| identity/password | W1 | v2_a68_identitytest | Explicit non-forced admin native public69a9dfe8; forced generation binding active |
| identity/password/postgres | W1 | v2_a34_otp_captcha | Approved keyed admin HTTP/native & Reference additive publication preparation |
| identity/username | W2 | — | Existing and configured username catalog composed; actual PG native/HTTPS passed, published 73aae354; W3 pending |
| identity/email | W1 | v2_a44_domain_verification | Existing ordinary operations composed; exact multi-address anonymization checkpoint owner active |
| identity/magiclink | W1 | — | Authenticated expiry native/HTTP and Reference public af26f09d/014f6874/f225f6a5 |
| identity/otp | W1 | — | Atomic CAPTCHA signin actual PG/HTTPS passed; native/HTTP/Reference pushed 771b9a95 |
| identity/otp/postgres | W1 | — | Native OTP CAPTCHA consumption/recovery PG passed; pushed c7567a6f |
| identity/phone | W1 | — | Ordinary eight operations composed; W2 lifecycle/export contributor remains |
| identity/anonymous | W1 | primary | Four-field retained selection source recovered, independently approved; publication queued |
| identity/anonymous/postgres | W1 | primary | Four-field native upgrade actual PG proof recovered, independent approval; publication queued |
| identity/mfa | W1 | — | Email-OTP recovery-code regeneration composed ca073595; remaining profiles open |
| identity/mfa/postgres | W1 | — | Native OTP regeneration published and composed; neutral OneTap and admin actor fence public |
| webauthn | W1 | — | Packed-self root d68f8af publicly delivered, exact Required green |
| webauthn/postgres | W1 | — | Packed-self native three-algorithm PG, review and Required passed; public b9ef9a4 |
| passkey | W1 | — | Packed-self native703b3d3 Required green, HTTP1304cbf7, Reference377a5c3b composed |
| passkey/postgres | W1 | — | Keyed-options6f15359 and packed-self703b3d3 main Required green |
| identity/oauth | W1 | — | Generic OAuth2 and OIDC Reference delivered; native fixture corrected 81217fdb |
| identity/oauth/postgres | W1 | — | Generic OIDC first-account and terminal refusal composed on main |
| identity/oauth/providers | W1 | — | Named third-party drivers deferred until explicitly requested; A28 Apple work preserved |
| identity/oauth/onetap | W1 | — | Neutral linked and first-account signup/co-enabled MFA readiness composed on main98370c83; other catalog lifecycle scopes remain |
| identity/oauth/proxy | W1 | — | Production-global binding and exact two-origin ack native/Reference public cac6ed18 |
| identity/apikey | W1 | v2_m37_deletion_core | Modern uncached USER quota root/native/HTTP3f78abde and Reference f2a9b45c public |
| identity/apikey/postgres | W1 | v2_m37_deletion_core | Native quota clamp/debit/old-reader fail-closed profile published |
| identity/apikey/valkey | W1 | v2_m37_deletion_core | Bare SHA-256/modern coexistence public; selected cache-backed quota profile active |
| identity/impersonation | W1 | — | Ordinary seven operations composed; shared lifecycle checkpoint seam remains |
| identity/impersonation/postgres | W1 | — | M24 native approved Start quota PG passed and pushed af0efcf3 |
| organization | W1 | v2_a44_capability_consumer | Member search root ed04ce9 public; invitation custom-ID correction tested and under focused review |
| organization/postgres | W1 | v2_a44_capability_consumer | Member native3dd6c8f and Reference bc209ef8 public; invitation cursor fix tracked as DEVELOP-8437 |
| sso | W1 | — | Opt-in discovery actual PG/HTTPS passed and Reference composed |
| sso/domain-verification | W1 | — | Provider-bound selected proof native187d32c and Reference0a713c3f public |
| sso/oidc | W1 | v2_a56_oauth_server_device | Optional bounded same-subject UserInfo root32fd944/leaf a7dbe74/native6e7a525/Reference440f5121 public; SSO Required red on prior domain lint |
| sso/oauth2 | W1 | primary | Basic grant refresh/revoke native actual PG and approval, publication-ready exact patches |
| sso/saml | W1 | — | Exact selected NameID policy leaf88f98a7/native0005ef1/Reference546c5d66 public |
| sso/postgres | W1 | v2_a56_oauth_server_device | UserInfo native6e7a525 public; domain-verification CI remediation isolated; Basic grant approved |
| scim | W1 | — | Fresh address-aware Schema4 root5b25bae and composed Reference ba4c2a7b public |
| scim/postgres | W1 | — | Schema4 native31d863c and approved actual PG/HTTPS Reference public |
| scim/organization | W1 | — | Group-role exact observation actual PG passed/reviewed; native be418ef and Reference d8c56ad7 pushed |
| oauth-server | W1 | — | Email claims update, phone guard and Reference composed |
| oauth-server/oidc | W1 | v2_proxy_w2_close | Combined prompts public; standalone select_account exact native and HTTPS actual PG passed, final freeze next |
| oauth-server/device | W1 | — | Device collision recovery public; exact native lint correction967be99 Required green |
| oauth-server/postgres | W1 | v2_proxy_w2_close | Combined prompts and Required green967be99; selected distinct-account bridge active |
| identity/i18n | W2 | — | Complete retained catalog and typed preference lifecycle; root/native174beed8 and Reference92a4506b public, real PG three lifecycle journeys and review pass; W3 pending |
| identity/http | W1 | — | OneTap signup, combined prompts, provider-bound SSO and admin key revoke composed on main |
| identity/reference | W1 | primary | Selected SCIM Schema4, i18n, USER quota, UserInfo, passkey and member-search composition public bc209ef8 |
| identity/identitytest | W1 | — | Typed native OTP-clear helper and exact purpose projection public4a6eeb77; consumer guidance5e77b8bf |

## Running

- primary → original session; integration, delivery, review and refill
- v2_a34_otp_captcha → approved keyed admin password profile integration
- v2_a44_domain_verification → exact email-owned anonymization checkpoint
- v2_a44_capability_consumer → invitation cursor compatibility correction
- v2_a56_oauth_server_device → concrete SSO native CI blocker repair
- v2_a68_identitytest → forced-change credential-authority anchor
- v2_a60_risk_captcha → canonical risk epoch publication lifecycle
- v2_a41_organization_pg → dedicated canonical risk epoch outbox persistence
- v2_username_w2_close → selected CAPTCHA configuration-change lifecycle
- v2_a44_review → focused invitation cursor correction review
- v2_m37_deletion_core → selected cache-backed USER-key quota reduction
- v2_proxy_w2_close → pairwise select_account native profile

Linear backfill complete and independently refetched: [project](https://linear.app/shipit-oy-ab/project/golib-identity-platform-e4df128f4daf/issues), 304 issues, 67 canonical parents; 91 Completed scopes, 95 Ready, 43 In Progress, 65 Blocked, 10 Deferred; zero completed unit parents. Batch08 incremental update active.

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
| P2-invitation-reference | organization/postgres | Compose public invitation status producer after cursor compatibility check | Dedicated Reference invitation paths |
| P2-hibp-lifecycle | identity/risk/hibp | Remaining canonical selected configuration/cache-reset lifecycle with existing owner | HIBP-specific policy and dedicated Reference |
| P2-packed-passkey | passkey | Compose packed-self policy with genuine downstream selected consumer after native pin | go-passkey; dedicated Reference passkey files |
| P2-risk-cache | identity/risk/valkey | Remaining native recovery/topology catalog after journal-fenced delivery | risk/valkey/**; dedicated reference admission-cache files |

## Open deferred Linear issues per unit

identity/postgres: 1; scim/postgres: 1; sso/domain-verification: 1; all other units 0 recorded.

Launch scope decision: all named third-party OAuth provider integrations are parked until explicitly requested, including Apple and GitHub candidates A28/A29. Generic OAuth/OIDC, One Tap, proxy, OAuth server, SSO, SCIM, and all other core work remain required; the 67-unit inventory and full qualification target remain retained. Do not count named-driver implementation as a launch prerequisite or use it as parallel filler.
