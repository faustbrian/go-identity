# W1+: 67/67 · W2+: 9/67 · W3: 0/67 · slots busy: 12/12

Overall launch-scope estimate: ~68–73%, not a measured percentage. All four CAPTCHA provider leaves are now W2; neutral OneTap linked-account, combined OIDC login/consent, and native packed-self WebAuthn are delivered. The shared lifecycle and qualification work remains substantial.

## Unit table

Recount from verified `origin/main`: identity `407b5a0b`; authentication `ea9b7da1`; authorization `71a3189b`; capability `43ce4669`; identifier `b0bb880e`; password `485645cb`; webauthn `7c002adb`; passkey `292c6885`; organization `ba67674a`; sso `29846443`; scim `c8d0e9df`; oauth-server `82ecd93f`. Source/test inspection, not fresh execution. W1 is a working-path lower bound; all 67 meet it, so Phase 2 begins. The +8 W1 checkpoint is already at its numerical ceiling.

| Unit | Level | Owner | Next step |
|---|---|---|---|
| primitive/authentication-identity-contracts | W2 | — | W3 after Phase 2 API review |
| primitive/authorization-identity-contracts | W1 | — | Role/permission profile reviewed; protected-main carrier CI running |
| primitive/capability-identity-contracts | W2 | — | W3 after Phase 2 API review |
| primitive/capability-postgres-identity-contracts | W1 | primary | Authenticated expiry and deletion public c8fb13e; selected provider-bound adapter be7d744 awaiting eligible CI on draft 68 |
| primitive/identifier-identity-contracts | W2 | — | W3 after Phase 2 API review |
| primitive/password-secret-contracts | W2 | — | W3 after Phase 2 API review |
| identity | W1 | v2_username_w2_close | Creation envelope public; real CAPTCHA site-disabled authority active; outbox canonical creation draft 79 awaiting eligible Required |
| identity/postgres | W1 | — | Native pending deletion and locale-only absent ack public 10cff8c7; SSO evidence Kernel guard also public |
| identity/session | W1 | — | Recovered password/code refresh native and HTTPS public 139d8dc1/f49221bd |
| identity/session/postgres | W1 | — | Native rotation real PG passed and public composition delivered |
| identity/session/valkey | W1 | — | Cache product profiles and cutoff complete; selected canonical lifecycle foundation/consumer composition remains |
| identity/delivery | W1 | — | Original typed message purpose and exact OTP capture-clear public ec0e8a0f |
| identity/delivery/postgres | W1 | — | Authenticated native attempt-purpose projection public 4a6eeb77 |
| identity/risk | W1 | — | M35 exact OTP CAPTCHA admission and audited denial pushed 42ca4fe8 |
| identity/risk/postgres | W1 | v2_a60_risk_captcha | Native unavailable audit public 0bd30826; selected publication audit actual PG passed, review next |
| identity/risk/valkey | W1 | — | M35 missing configured root restore passed real TLS Valkey and pushed 9615b06e |
| identity/risk/captcha | W1 | v2_username_w2_close | Explicit provisioned site-disable authority/typed event active; leaf providers complete |
| identity/risk/captcha/recaptcha | W2 | — | Exact classic Siteverify v3 policy and consumer composition confirmed; public-pin tests/vet pass |
| identity/risk/captcha/turnstile | W2 | — | Exact v0/free policy complete; foreign-profile constructor correction public a361a304 |
| identity/risk/captcha/hcaptcha | W2 | — | Exact Publisher/Pro Siteverify profile and Reference composition mapped at 7f164801; standalone tests/vet pass; W3 pending |
| identity/risk/captcha/captchafox | W2 | — | Exact selected Free Siteverify profile and consumer composition confirmed; public-pin tests/vet pass |
| identity/risk/hibp | W1 | — | Protocol, breach and error outcomes complete; canonical configuration/cache-reset lifecycle remains |
| identity/password | W1 | v2_a68_identitytest | Explicit native administrator password replacement approved; keyed/HTTP composition active |
| identity/password/postgres | W1 | v2_a68_identitytest | Genuine admin replacement/revoke-all PG passed; canonical outbox prerequisite and keyed/HTTP remaining |
| identity/username | W2 | — | Existing and configured username catalog composed; actual PG native/HTTPS passed, published 73aae354; W3 pending |
| identity/email | W1 | — | Ordinary operations composed; W2 lifecycle checkpoint/deletion dependency |
| identity/magiclink | W1 | — | Authenticated expiry native/HTTP and Reference public af26f09d/014f6874/f225f6a5 |
| identity/otp | W1 | — | Atomic CAPTCHA signin actual PG/HTTPS passed; native/HTTP/Reference pushed 771b9a95 |
| identity/otp/postgres | W1 | — | Native OTP CAPTCHA consumption/recovery PG passed; pushed c7567a6f |
| identity/phone | W1 | — | Ordinary eight operations composed; W2 lifecycle/export contributor remains |
| identity/anonymous | W1 | — | Four-field HTTP/Reference tested; paired publication pending |
| identity/anonymous/postgres | W1 | — | Four-field native upgrade reviewed; source delivery pending |
| identity/mfa | W1 | v2_auth_fixture_compat | Exact enrolled email-OTP recovery-code regeneration proof/consumer active |
| identity/mfa/postgres | W1 | v2_auth_fixture_compat | Neutral OneTap linked factor authority public; OTP regeneration now real PG |
| webauthn | W1 | — | Packed-self root d68f8af publicly delivered, exact Required green |
| webauthn/postgres | W1 | — | Packed-self native three-algorithm PG, review and Required passed; public b9ef9a4 |
| passkey | W1 | — | RS256 native/Reference tested; review/publication pending |
| passkey/postgres | W1 | primary | Keyed-options rollback 6f15359 manual Required green but ineligible; draft 21 eligible CI pending |
| identity/oauth | W1 | — | Generic OAuth2 and OIDC Reference delivered; native fixture corrected 81217fdb |
| identity/oauth/postgres | W1 | — | Generic OIDC first-account and terminal refusal composed on main |
| identity/oauth/providers | W1 | — | Named third-party drivers deferred until explicitly requested; A28 Apple work preserved |
| identity/oauth/onetap | W1 | v2_a34_otp_captcha | Neutral linked native+HTTP+Reference public 5e77b8bf; first-account and co-enabled migration/readiness approved, additive publication patches ready |
| identity/oauth/proxy | W1 | — | Production-global binding and exact two-origin ack native/Reference public cac6ed18 |
| identity/apikey | W1 | primary | Administrator Get/List public; selected keyed modern target revoke actual PG/HTTPS and review approved, publication active |
| identity/apikey/postgres | W1 | primary | Native administrator revoke reviewed; repin public new root and publish |
| identity/apikey/valkey | W1 | — | Bare SHA-256/modern coexistence real PG+TLS Valkey passed; fdb9220d/d5db696e pushed; required lifecycle foundation remains |
| identity/impersonation | W1 | — | Ordinary seven operations composed; shared lifecycle checkpoint seam remains |
| identity/impersonation/postgres | W1 | — | M24 native approved Start quota PG passed and pushed af0efcf3 |
| organization | W1 | v2_a44_capability_consumer | Exact invitation-list status selector/effective expiry/paging active |
| organization/postgres | W1 | v2_a44_capability_consumer | Selected invitation status read; provider-bound SSO proof awaits capability pin |
| sso | W1 | — | Opt-in discovery actual PG/HTTPS passed and Reference composed |
| sso/domain-verification | W1 | primary | Kernel10cff8c7, SSO root b59b31d, safe HTTP50d0eb7c public; consumer blocked on exact capability draft68 |
| sso/oidc | W1 | v2_a56_oauth_server_device | Explicit optional bounded same-subject UserInfo policy/provenance active |
| sso/oauth2 | W1 | — | Explicit generic ClientSecretBasic native and Reference pushed |
| sso/saml | W1 | v2_a44_domain_verification | Explicit NameID-format policy selected; default both unchanged |
| sso/postgres | W1 | primary | Domain proof selected native approved; public organization and capability producer prerequisites next |
| scim | W1 | v2_a39_review | Ordinary addresses and preserved historical Bulk planning actual PG passed; independent review active |
| scim/postgres | W1 | — | Legacy and selected Bulk User extension native correction 3b24ac0 public, Required CI pending |
| scim/organization | W1 | — | Group-role exact observation actual PG passed/reviewed; native be418ef and Reference d8c56ad7 pushed |
| oauth-server | W1 | — | Email claims update, phone guard and Reference composed |
| oauth-server/oidc | W1 | v2_proxy_w2_close | Combined prompts root/child/native/HTTP/Reference public 5e77b8bf; select_account standalone bridge active |
| oauth-server/device | W1 | — | Device collision recovery public; first glippy correction 213e7af, two native lint findings still open |
| oauth-server/postgres | W1 | — | Combined OIDC native public117e51b; focused public compile passed, Required lint repair pending |
| identity/i18n | W1 | primary | Same-Work locale deletion/proved absence native2b9b2f5a public; Reference selected public pins and tagged compile pass |
| identity/http | W1 | — | Neutral OneTap and combined OIDC HTTP public9b94be97/68f233e3; provider-bound SSO HTTP50d0eb7c |
| identity/reference | W1 | primary | Neutral linked OneTap, combined prompts, OTP toolkit and Turnstile consumer pin public5e77b8bf |
| identity/identitytest | W1 | — | Typed native OTP-clear helper and exact purpose projection public4a6eeb77; consumer guidance5e77b8bf |

## Running

- primary → original session; integration, delivery, review and refill
- v2_a34_otp_captcha → approved OneTap first-account and MFA readiness delivery patches
- v2_a44_domain_verification → selected SAML NameID format policy
- v2_a44_capability_consumer → organization invitation status filter and cursor custody
- v2_a56_oauth_server_device → selected optional SSO OIDC UserInfo policy/provenance
- v2_a68_identitytest → keyed administrative password-set + HTTP/Reference
- v2_a60_review → exact native publication audit independent review
- v2_username_w2_close → explicit CAPTCHA site-disable authority and typed event
- v2_auth_fixture_compat → OTP-based recovery code regeneration
- v2_m37_deletion_core → exact OAuth-server native CI lint repair
- v2_a39_review → exact SCIM ordinary addresses/Bulk legacy compatibility review
- v2_proxy_w2_close → OIDC select_account native bridge

Linear backfill complete and independently refetched: [project](https://linear.app/shipit-oy-ab/project/golib-identity-platform-e4df128f4daf/issues), 286 issues, 67 canonical parents; 73 Completed scopes, 94 Ready, 45 In Progress, 66 Blocked, 8 Deferred; zero completed unit parents. Incremental delivery updates continue.

## Ready

| Assignment | Unit → W2 | Next profile | Writable paths |
|---|---|---|---|

| P2-onetap-signup | identity/oauth/onetap | First-account signup and exact migrated coexistence readiness | Kernel/MFA/native signup; dedicated Reference files |
| P2-provider-domain | sso/domain-verification | Deliver approved capability/native proof and Reference | Capability adapter, Organization native, SSO native, dedicated Reference files |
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
| P2-captcha-outbox | identity/risk/captcha | Canonical site-disable record through original native outbox after typed root/owner contract | go-transactional-outbox/postgres/identity dedicated canonical event adapter |
| P2-packed-passkey | passkey | Compose packed-self policy with genuine downstream selected consumer after native pin | go-passkey; dedicated Reference passkey files |
| P2-risk-cache | identity/risk/valkey | Remaining native recovery/topology catalog after journal-fenced delivery | risk/valkey/**; dedicated reference admission-cache files |

## Open deferred Linear issues per unit

identity/postgres: 1; scim/postgres: 1; sso/domain-verification: 1; all other units 0 recorded.

Launch scope decision: all named third-party OAuth provider integrations are parked until explicitly requested, including Apple and GitHub candidates A28/A29. Generic OAuth/OIDC, One Tap, proxy, OAuth server, SSO, SCIM, and all other core work remain required; the 67-unit inventory and full qualification target remain retained. Do not count named-driver implementation as a launch prerequisite or use it as parallel filler.
