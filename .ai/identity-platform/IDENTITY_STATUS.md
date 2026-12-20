# W1+: 67/67 · W2+: 11/67 · W3: 0/67 · slots busy: 12/12

Overall launch-scope estimate: ~70–75%, not a measured percentage. Eleven units are W2. Recent public profiles include selected HIBP cache reset, reCAPTCHA credential rotation, native pending-counter recovery, inbound IdP logout outcomes and tracked email history. The outbox lifecycle adapter has exact green Required CI; reviewed fixes for all six reported Identity module-check failures are on main, with aggregate qualification still open.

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
| identity/risk/postgres | W1 | v2_a60_risk_captcha | Native ed730e81 and Reference39169f85 original pending-counter recovery public; replay audit composition active |
| identity/risk/valkey | W1 | v2_a60_risk_captcha | Genuine TLS admission and configured pending-counter recovery public; remaining selected lifecycle outcomes open |
| identity/risk/captcha | W1 | primary | Four selected credential rotation profiles reviewed; reCAPTCHA public with additional producer b33d790b, leaves f07582fa and native94aa282f |
| identity/risk/captcha/recaptcha | W2 | — | Exact classic Siteverify v3 policy and consumer composition confirmed; public-pin tests/vet pass |
| identity/risk/captcha/turnstile | W2 | — | Exact v0/free policy complete; foreign-profile constructor correction public a361a304 |
| identity/risk/captcha/hcaptcha | W2 | — | Exact Publisher/Pro Siteverify profile and Reference composition mapped at 7f164801; standalone tests/vet pass; W3 pending |
| identity/risk/captcha/captchafox | W2 | — | Exact selected Free Siteverify profile and consumer composition confirmed; public-pin tests/vet pass |
| identity/risk/hibp | W1 | v2_auth_fixture_compat | Native cache reset6d0098b7 and Reference b641e5fc public; selected configuration-change profile active |
| identity/password | W1 | v2_a68_identitytest | Explicit non-forced admin native public69a9dfe8; forced generation binding active |
| identity/password/postgres | W1 | v2_a68_identitytest | Non-forced keyed admin root067fc68e/native c974aae6/HTTP75eabdfc/Reference c14a6735 public; forced-change active |
| identity/username | W2 | — | Existing and configured username catalog composed; actual PG native/HTTPS passed, published 73aae354; W3 pending |
| identity/email | W1 | v2_a44_domain_verification | Two-address anonymization/deletion and tracked email history native2aeb48dd/docs f9a5febb/Reference3b9dc593 public; delivery metadata export active |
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
| identity/apikey | W1 | v2_a37_apikey | Modern cached/uncached quota public; user deletion revoke and legacy administrator profiles reviewed, publication assembly active |
| identity/apikey/postgres | W1 | v2_m37_deletion_core | Native quota clamp/debit/old-reader fail-closed profile published |
| identity/apikey/valkey | W1 | — | Selected cached quota PG/TLS old-epoch and deadline proof composed f58c16d1/4a846c04 public |
| identity/impersonation | W1 | — | Ordinary seven operations composed; shared lifecycle checkpoint seam remains |
| identity/impersonation/postgres | W1 | — | M24 native approved Start quota PG passed and pushed af0efcf3 |
| organization | W1 | v2_a44_capability_consumer | Scoped unfiltered member-directory root a930f93 public; selected role.list active |
| organization/postgres | W1 | v2_a44_capability_consumer | Scoped unfiltered member-directory native044dc0e and Reference321a6dfb public; role.list active |
| sso | W1 | — | Opt-in discovery actual PG/HTTPS passed and Reference composed |
| sso/domain-verification | W1 | — | Provider-bound selected proof native187d32c and Reference0a713c3f public |
| sso/oidc | W1 | — | UserInfo composed440f5121; corrected domain CI at9c52734 Required green |
| sso/oauth2 | W1 | — | Basic grant refresh/revoke SDK44f30798/native52dc3f4 public Required green |
| sso/saml | W1 | v2_a56_oauth_server_device | SP typed logout f508f151 and inbound IdP plural b20cfa3/Reference df649edc public; signed-context composition active |
| sso/postgres | W1 | v2_a56_oauth_server_device | SP typed logout and inbound IdP plural native16e166d public; signed-context composition active |
| scim | W1 | — | Fresh address-aware Schema4 root5b25bae and composed Reference ba4c2a7b public |
| scim/postgres | W1 | — | Schema4 composed; broader Group reconciliation requires actual producer mapping |
| scim/organization | W1 | — | Group-role exact observation public; broader managed connection target authority dependency identified |
| oauth-server | W1 | — | Email claims update, phone guard and Reference composed |
| oauth-server/oidc | W1 | v2_proxy_w2_close | Selected default-subject positive-age root7c5758a/oidc6abd18a public; pairwise immediate independently approved |
| oauth-server/device | W1 | — | Device collision recovery public; exact native lint correction967be99 Required green |
| oauth-server/postgres | W1 | v2_proxy_w2_close | Selected default-subject positive-age native23429385 and Reference5c66834a public; pairwise immediate independently approved |
| identity/i18n | W2 | — | Complete retained catalog and typed preference lifecycle; root/native174beed8 and Reference92a4506b public, real PG three lifecycle journeys and review pass; W3 pending |
| identity/http | W1 | — | OneTap signup, combined prompts, provider-bound SSO and admin key revoke composed on main |
| identity/reference | W1 | primary | HIBP reset b641e5fc, member directory321a6dfb, configured recovery39169f85 and positive OAuth freshness5c66834a public |
| identity/identitytest | W1 | — | Typed native OTP-clear helper and exact purpose projection public4a6eeb77; consumer guidance5e77b8bf |

## Running

- primary → original session; integration, delivery, review and refill
- v2_a34_otp_captcha → selected email OTP password reset
- v2_a44_domain_verification → reviewed email delivery export publication assembly
- v2_a44_capability_consumer → selected role.list, native/Reference acceptance passed; final handoff
- v2_a56_oauth_server_device → selected signed SAML authentication-context composition
- v2_a60_risk_captcha → selected existing-owner replay audit
- v2_a41_organization_pg → reviewed deletion prerequisite publication assembly
- v2_reference_delivery_merge → three reviewed CAPTCHA rotation publication assembly
- v2_auth_fixture_compat → selected HIBP configuration change
- v2_a37_apikey → reviewed API-key deletion and administration publication assembly
- v2_proxy_w2_close → selected pairwise positive freshness preparation
- v2_a50_scim_core → SCIM User employment descriptor profile
- v2_a47_sso_oidc → bounded configured OIDC discovery metadata cache

Linear bulk audit complete and independently refetched [project](https://linear.app/shipit-oy-ab/project/golib-identity-platform-e4df128f4daf/issues): 341 issues, 67 canonical parents, 67 catalog and 67 qualification children; 131 Completed scopes, 94 Ready, 39 In Progress, 67 Blocked, 10 Deferred; zero completed unit parents. No missing or duplicate canonical goal scope. The configured recovery and positive default-subject OAuth profiles are recorded separately.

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
