# W1+: 67/67 · W2+: 11/67 · W3: 0/67 · slots busy: 12/12

Overall launch-scope estimate: ~70–75%, not a measured percentage. Eleven units are W2. Recent public profiles include canonical risk publication, phone history export, immediate OAuth account freshness, scoped roster/team/own-team directories, optional SP SAML RelayState and exact email deletion checkpoint. The optional-relay SSO and immediate-freshness OAuth native commits have exact green CI; aggregate Identity remains pending. Shared lifecycle, remaining catalog composition and W3 are substantial.

## Unit table

Recount from verified `origin/main`: identity `407b5a0b`; authentication `ea9b7da1`; authorization `71a3189b`; capability `43ce4669`; identifier `b0bb880e`; password `485645cb`; webauthn `7c002adb`; passkey `292c6885`; organization `ba67674a`; sso `29846443`; scim `c8d0e9df`; oauth-server `82ecd93f`. Source/test inspection, not fresh execution. W1 is a working-path lower bound; all 67 meet it, so Phase 2 begins. The +8 W1 checkpoint is already at its numerical ceiling.

| Unit | Level | Owner | Next step |
|---|---|---|---|
| primitive/authentication-identity-contracts | W2 | — | W3 after Phase 2 API review |
| primitive/authorization-identity-contracts | W2 | — | Full typed root catalog, versioned statement98825b1 on main with Required green; W3 pending |
| primitive/capability-identity-contracts | W2 | — | Proof.Destroy storage-local custody prerequisite f3d1226 Required green; W3 after Phase 2 |
| primitive/capability-postgres-identity-contracts | W1 | — | Exact provider-bound SSO adapter be7d744 main Required green; consumer composed |
| primitive/identifier-identity-contracts | W2 | — | W3 after Phase 2 API review |
| primitive/password-secret-contracts | W2 | — | W3 after Phase 2 API review |
| identity | W1 | v2_a68_identitytest | Risk epoch root5ba082e7 with closed minor-marker correction published; forced-change authority active |
| identity/postgres | W1 | v2_a34_otp_captcha | Decoder bound fix2e108242; OAuth selected Kernel0872cf0c and risk projection14a3ea1c public; email OTP reset active |
| identity/session | W1 | v2_a68_identitytest | Exact admin revoke-policy typed prerequisite and keyed HTTP profile active |
| identity/session/postgres | W1 | v2_a34_otp_captcha | Exact account selection6af7f2ca public; new selected email-code preauth admission active |
| identity/session/valkey | W1 | — | Cache product profiles and cutoff complete; selected canonical lifecycle foundation/consumer composition remains |
| identity/delivery | W1 | — | Original typed message purpose and exact OTP capture-clear public ec0e8a0f |
| identity/delivery/postgres | W1 | — | Authenticated native attempt-purpose projection public 4a6eeb77 |
| identity/risk | W1 | — | M35 exact OTP CAPTCHA admission and audited denial pushed 42ca4fe8 |
| identity/risk/postgres | W1 | v2_a60_risk_captcha | Canonical native1970f413, actual TLS activation and selected Reference publication 60843e97 public; pending-known-commit recovery active |
| identity/risk/valkey | W1 | v2_a60_risk_captcha | Genuine TLS confirmation, healthy admission and selected Reference publication public; native pending-known-commit recovery active |
| identity/risk/captcha | W1 | v2_username_w2_close | Config root2dcd10a8/core763956fd/Kernel cc8abfc7/outbox db21c4b Required green/native b72e4e61 public, crossed custody fixed; provider-secret rotation active |
| identity/risk/captcha/recaptcha | W2 | — | Exact classic Siteverify v3 policy and consumer composition confirmed; public-pin tests/vet pass |
| identity/risk/captcha/turnstile | W2 | — | Exact v0/free policy complete; foreign-profile constructor correction public a361a304 |
| identity/risk/captcha/hcaptcha | W2 | — | Exact Publisher/Pro Siteverify profile and Reference composition mapped at 7f164801; standalone tests/vet pass; W3 pending |
| identity/risk/captcha/captchafox | W2 | — | Exact selected Free Siteverify profile and consumer composition confirmed; public-pin tests/vet pass |
| identity/risk/hibp | W1 | v2_auth_fixture_compat | Configured HIBP screening a74ab70d public with actual public provider pin, TLS/race/fuzz; exact cache-reset lifecycle active |
| identity/password | W1 | v2_a68_identitytest | Explicit non-forced admin native public69a9dfe8; forced generation binding active |
| identity/password/postgres | W1 | v2_a68_identitytest | Non-forced keyed admin root067fc68e/native c974aae6/HTTP75eabdfc/Reference c14a6735 public; forced-change active |
| identity/username | W2 | — | Existing and configured username catalog composed; actual PG native/HTTPS passed, published 73aae354; W3 pending |
| identity/email | W1 | v2_a44_domain_verification | Two-address anonymization and confirmed deletion checkpoint b6251ae8/2ab048e7/3c5800d7 public; tracked email-history PG and query proof pass, review next; zero-email producer missing |
| identity/magiclink | W1 | — | Authenticated expiry native/HTTP and Reference public af26f09d/014f6874/f225f6a5 |
| identity/otp | W1 | v2_a34_otp_captcha | Atomic CAPTCHA signin771b9a95 public; email-code reset selected root/purpose implementation active |
| identity/otp/postgres | W1 | v2_a34_otp_captcha | Selected exact original OTP/capability/preauth reset composition active |
| identity/phone | W1 | v2_a41_organization_pg | Tracked history export native55dd2811, docs be955252, Reference9621481a public; passkey deletion primary trace active |
| identity/anonymous | W1 | — | Explicit four-field KeepTarget native37cd5b43/HTTP323bbf58/Reference4ee2628a published with genuine PG/HTTPS review |
| identity/anonymous/postgres | W1 | — | Four-field original collision journal suffix and retained rollback/replay native37cd5b43 public |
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
| identity/apikey | W1 | v2_m37_deletion_core | Modern cached/uncached quota public; organization create metadata root00695684/native a1b518f2/HTTP cd8431ea/Reference77d7e9d5 public; user deletion revoke active |
| identity/apikey/postgres | W1 | v2_m37_deletion_core | Native quota clamp/debit/old-reader fail-closed profile published |
| identity/apikey/valkey | W1 | — | Selected cached quota PG/TLS old-epoch and deadline proof composed f58c16d1/4a846c04 public |
| identity/impersonation | W1 | — | Ordinary seven operations composed; shared lifecycle checkpoint seam remains |
| identity/impersonation/postgres | W1 | — | M24 native approved Start quota PG passed and pushed af0efcf3 |
| organization | W1 | v2_a44_capability_consumer | Scoped roster, team and own-team directory public; empty-search member.list active |
| organization/postgres | W1 | v2_a44_capability_consumer | Scoped own-team root ed54956/native2f0925b/Reference055a9e01; empty-search member.list active |
| sso | W1 | — | Opt-in discovery actual PG/HTTPS passed and Reference composed |
| sso/domain-verification | W1 | — | Provider-bound selected proof native187d32c and Reference0a713c3f public |
| sso/oidc | W1 | — | UserInfo composed440f5121; corrected domain CI at9c52734 Required green |
| sso/oauth2 | W1 | — | Basic grant refresh/revoke SDK44f30798/native52dc3f4 public Required green |
| sso/saml | W1 | v2_a56_oauth_server_device | Selected optional RelayState leaf c31e78f/native baa3d75 CI green, Reference52c77791 public; SP logout error projection PG/HTTPS pass, review next |
| sso/postgres | W1 | v2_a56_oauth_server_device | Selected optional RelayState native publicly composed; SP typed logout projection active |
| scim | W1 | — | Fresh address-aware Schema4 root5b25bae and composed Reference ba4c2a7b public |
| scim/postgres | W1 | — | Schema4 composed; broader Group reconciliation requires actual producer mapping |
| scim/organization | W1 | — | Group-role exact observation public; broader managed connection target authority dependency identified |
| oauth-server | W1 | — | Email claims update, phone guard and Reference composed |
| oauth-server/oidc | W1 | v2_proxy_w2_close | Nonpairwise and standalone pairwise public; immediate freshness root f080494/oidc0d52281/native a422e85/Reference40f0fbc2 public; positive age active |
| oauth-server/device | W1 | — | Device collision recovery public; exact native lint correction967be99 Required green |
| oauth-server/postgres | W1 | v2_proxy_w2_close | Immediate freshness native a422e85 CI green; selected positive-age deadline handoff and genuine retry PG pass, completion active |
| identity/i18n | W2 | — | Complete retained catalog and typed preference lifecycle; root/native174beed8 and Reference92a4506b public, real PG three lifecycle journeys and review pass; W3 pending |
| identity/http | W1 | — | OneTap signup, combined prompts, provider-bound SSO and admin key revoke composed on main |
| identity/reference | W1 | primary | Selected immediate OAuth freshness40f0fbc2, team directorycec02a22, canonical risk60843e97, tracked phone history9621481a, email deletion3c5800d7 and optional SAML RelayState52c77791 public |
| identity/identitytest | W1 | — | Typed native OTP-clear helper and exact purpose projection public4a6eeb77; consumer guidance5e77b8bf |

## Running

- primary → original session; integration, delivery, review and refill
- v2_a34_otp_captcha → selected email OTP password reset
- v2_a44_domain_verification → tracked email verification-history export
- v2_a44_capability_consumer → scoped empty-search member.list pagination
- v2_a56_oauth_server_device → typed SP SAML logout-error local revocation
- v2_a68_identitytest → forced-change credential-authority anchor
- v2_a60_risk_captcha → existing journal pending-known-commit recovery
- v2_a41_organization_pg → identity-owned deletion proof prerequisite for fresh UV
- v2_username_w2_close → selected reCAPTCHA provider-secret rotation
- v2_auth_fixture_compat → exact HIBP cache reset lifecycle
- v2_m37_deletion_core → selected user-key durable deletion revoke
- v2_proxy_w2_close → positive-age exact selected handoff/deadline profile

Linear backfill complete and independently refetched: [project](https://linear.app/shipit-oy-ab/project/golib-identity-platform-e4df128f4daf/issues), 331 issues, 67 canonical parents, 67 catalog and 67 qualification children; 121 Completed scopes, 94 Ready, 39 In Progress, 67 Blocked, 10 Deferred; zero completed unit parents. No missing canonical goal scope. Incremental updates continue with delivery.

## Ready

| Assignment | Unit → W2 | Next profile | Writable paths |
|---|---|---|---|

| P2-email-history-export | identity/email | Complete tracked historical verification and delivery metadata export | email native owners; dedicated Reference |
| P2-key-legacy-ownership | identity/apikey | Remaining legacy-key owner and lifecycle profile | apikey root/native; dedicated Reference |
| P2-captcha-provider-lifecycle | identity/risk/captcha | Selected supported provider profile lifecycle after rotation | Root/Kernel/risk CAPTCHA native owner |
| P2-otp-reset | identity/otp | Email OTP password reset protected profile after atomic sign-in publication | otp/**; password OTP-specific owners; http/otp |
| P2-sso-postgres | sso/postgres | Native provider registry/lifecycle profile independent of domain claim | go-sso/postgres provider paths excluding domain claim |
| P2-sso-oidc | sso/oidc | RP logout/discovery/replay and provider configuration coverage | go-sso/oidc; reference enterprise_oidc* |
| P2-saml | sso/saml | Remaining federation assertion/response and signed-request profile | go-sso/saml; reference enterprise_saml* |
| P2-scim | scim | Remaining protocol operations and explicit extension/patch profiles | go-scim root; reference scim protocol-specific files |
| P2-scim-membership | scim/postgres | Remaining connection-wide user membership/organization observation profiles | go-scim/postgres dedicated connection/group owners |
| P2-organization | organization | Remaining team/invitation/member custom-role management catalog | go-organization root + dedicated organization HTTP/Reference files |
| P2-password | identity/password | Remaining password reset/reauth/change profile independent of deletion | password root, password/postgres dedicated reset files, http/password |
| P2-anonymous | identity/anonymous | Remaining explicit lifecycle/export/upgrade result profiles after four-field delivery | anonymous/**; dedicated HTTP/Reference anonymous files |
| P2-mfa | identity/mfa | Remaining MFA factor/confirmation/backup/recovery profile excluding session rotation | mfa/**; dedicated Reference MFA files |
| P2-delivery | identity/delivery | Remaining native provider-neutral notice/custody and resubmit profile | delivery/**; dedicated HTTP/Reference delivery files |
| P2-session-lifecycle | identity/session | Remaining durable session lifecycle profile independent of forced change and OTP reset | session native dedicated lifecycle files; dedicated Reference |
| P2-hibp-lifecycle | identity/risk/hibp | Remaining canonical selected configuration/cache-reset lifecycle with existing owner | HIBP-specific policy and dedicated Reference |
| P2-passkey-catalog | passkey | Remaining registration/assertion and credential lifecycle profiles after packed-self | go-passkey; dedicated Reference passkey files |
| P2-risk-cache | identity/risk/valkey | Remaining native recovery/topology catalog after journal-fenced delivery | risk/valkey/**; dedicated reference admission-cache files |

## Open deferred Linear issues per unit

identity/postgres: 1; scim/postgres: 1; sso/domain-verification: 1; all other units 0 recorded.

Launch scope decision: all named third-party OAuth provider integrations are parked until explicitly requested, including Apple and GitHub candidates A28/A29. Generic OAuth/OIDC, One Tap, proxy, OAuth server, SSO, SCIM, and all other core work remain required; the 67-unit inventory and full qualification target remain retained. Do not count named-driver implementation as a launch prerequisite or use it as parallel filler.
