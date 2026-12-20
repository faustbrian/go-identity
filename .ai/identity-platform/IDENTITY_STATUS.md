# W1+: 67/67 · W2+: 11/67 · W3: 0/67 · slots busy: 12/12

Overall launch-scope estimate: ~70–75%, not a measured percentage. Authorization, the four CAPTCHA leaves and i18n are W2. Selected distinct-account OAuth, invitation status, four-field anonymous upgrade, SCIM Bulk, USER-key quota, packed-self passkey, OIDC UserInfo and managed CAPTCHA site disablement are publicly composed. SSO Required CI remediation is in final public-pin integration; shared lifecycle and W3 remain substantial.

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
| identity/risk/postgres | W1 | v2_a60_risk_captcha | Canonical root/Kernel public; 13 actual PG/outbox cases approved, adapter publication in progress |
| identity/risk/valkey | W1 | v2_a60_risk_captcha | Real TLS recovery public; selected genuine native epoch acknowledgement consumer active |
| identity/risk/captcha | W1 | v2_a39_review | Selected configuration-change real PG six-case and parser correction passing; independent review active |
| identity/risk/captcha/recaptcha | W2 | — | Exact classic Siteverify v3 policy and consumer composition confirmed; public-pin tests/vet pass |
| identity/risk/captcha/turnstile | W2 | — | Exact v0/free policy complete; foreign-profile constructor correction public a361a304 |
| identity/risk/captcha/hcaptcha | W2 | — | Exact Publisher/Pro Siteverify profile and Reference composition mapped at 7f164801; standalone tests/vet pass; W3 pending |
| identity/risk/captcha/captchafox | W2 | — | Exact selected Free Siteverify profile and consumer composition confirmed; public-pin tests/vet pass |
| identity/risk/hibp | W1 | v2_auth_fixture_compat | Configured consumer genuine loopback TLS and native-first audit/policy tests pass; final review next; lifecycle remains |
| identity/password | W1 | v2_a68_identitytest | Explicit non-forced admin native public69a9dfe8; forced generation binding active |
| identity/password/postgres | W1 | primary | Approved keyed admin seven-module publication packet ready; forced-change separate active |
| identity/username | W2 | — | Existing and configured username catalog composed; actual PG native/HTTPS passed, published 73aae354; W3 pending |
| identity/email | W1 | v2_a44_domain_verification | Exact two-address anonymization checkpoint actual PG/rollback/reauth denial passed; final freeze/review next |
| identity/magiclink | W1 | — | Authenticated expiry native/HTTP and Reference public af26f09d/014f6874/f225f6a5 |
| identity/otp | W1 | v2_a34_otp_captcha | Atomic CAPTCHA signin771b9a95 public; email-code reset selected root/purpose implementation active |
| identity/otp/postgres | W1 | v2_a34_otp_captcha | Selected exact original OTP/capability/preauth reset composition active |
| identity/phone | W1 | — | Ordinary eight operations composed; W2 lifecycle/export contributor remains |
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
| identity/apikey | W1 | v2_m37_deletion_core | Modern USER quota public; selected cache-backed PG/TLS HTTPS independently approved; org create metadata active |
| identity/apikey/postgres | W1 | v2_m37_deletion_core | Native quota clamp/debit/old-reader fail-closed profile published |
| identity/apikey/valkey | W1 | primary | Selected cached quota PG/TLS old-epoch and deadline proof approved, additive publication pending |
| identity/impersonation | W1 | — | Ordinary seven operations composed; shared lifecycle checkpoint seam remains |
| identity/impersonation/postgres | W1 | — | M24 native approved Start quota PG passed and pushed af0efcf3 |
| organization | W1 | v2_a44_capability_consumer | Member search public; invitation custom-ID correction cf39b7f; selected scoped team roster active |
| organization/postgres | W1 | v2_a44_capability_consumer | Member native3dd6c8f/Reference bc209ef8; corrected invitation native311296c and Reference11b3d3bb public |
| sso | W1 | — | Opt-in discovery actual PG/HTTPS passed and Reference composed |
| sso/domain-verification | W1 | — | Provider-bound selected proof native187d32c and Reference0a713c3f public |
| sso/oidc | W1 | primary | UserInfo composed440f5121; Required red on domain lint; approved cleanup prerequisite f3d1226 public and SSO pin integration active |
| sso/oauth2 | W1 | primary | Basic grant refresh/revoke SDK44f30798 public; approved native producer awaits domain CI correction |
| sso/saml | W1 | v2_a56_oauth_server_device | Selected NameID public; optional RelayState SP exact original-start profile active |
| sso/postgres | W1 | v2_a56_oauth_server_device | Approved domain CI correction on actual public pin in progress; optional RelayState separate active |
| scim | W1 | — | Fresh address-aware Schema4 root5b25bae and composed Reference ba4c2a7b public |
| scim/postgres | W1 | v2_a41_organization_pg | Schema4 native31d863c composed; selecting exact remaining Group reconciliation observation dependency |
| scim/organization | W1 | v2_a41_organization_pg | Group-role exact observation public; broader selected reconciliation scope active |
| oauth-server | W1 | — | Email claims update, phone guard and Reference composed |
| oauth-server/oidc | W1 | v2_proxy_w2_close | Distinct-account public selection root8bf1e83/leaf82f089b/native d61be15/Reference7c124406; pairwise selected genuine PG/HTTPS passed, freeze next |
| oauth-server/device | W1 | — | Device collision recovery public; exact native lint correction967be99 Required green |
| oauth-server/postgres | W1 | v2_proxy_w2_close | Original selected distinct-account bridge public d61be15; pairwise recovery profile active |
| identity/i18n | W2 | — | Complete retained catalog and typed preference lifecycle; root/native174beed8 and Reference92a4506b public, real PG three lifecycle journeys and review pass; W3 pending |
| identity/http | W1 | — | OneTap signup, combined prompts, provider-bound SSO and admin key revoke composed on main |
| identity/reference | W1 | primary | Selected invitation, browser account selection, anonymous collision profile public4ee2628a; cached quota next |
| identity/identitytest | W1 | — | Typed native OTP-clear helper and exact purpose projection public4a6eeb77; consumer guidance5e77b8bf |

## Running

- primary → original session; integration, delivery, review and refill
- v2_a34_otp_captcha → selected email OTP password reset
- v2_a44_domain_verification → exact email-owned anonymization checkpoint
- v2_a44_capability_consumer → scoped team roster pagination
- v2_a56_oauth_server_device → optional SP RelayState SAML profile
- v2_a68_identitytest → forced-change credential-authority anchor
- v2_a60_risk_captcha → genuine TLS Valkey native publication acknowledgement
- v2_a41_organization_pg → selected SCIM Group profile
- v2_a39_review → selected CAPTCHA configuration-change native/root review
- v2_auth_fixture_compat → configured HIBP consumer
- v2_m37_deletion_core → organization-owned API-key creation metadata
- v2_proxy_w2_close → pairwise select_account native profile

Linear backfill complete and independently refetched: [project](https://linear.app/shipit-oy-ab/project/golib-identity-platform-e4df128f4daf/issues), 310 issues, 67 canonical parents; 99 Completed scopes, 94 Ready, 42 In Progress, 65 Blocked, 10 Deferred; zero completed unit parents. Incremental updates continue.

## Ready

| Assignment | Unit → W2 | Next profile | Writable paths |
|---|---|---|---|

| P2-pairwise-select-account | oauth-server/oidc | Deliver exact approved pairwise account flow after review | OAuth server root/oidc/native, selected Reference |
| P2-captcha-config | identity/risk/captcha | Selected actual configuration transition after reciprocal parser review | Root/Kernel/risk, outbox adapter |
| P2-key-create-metadata | identity/apikey | Atomic selected organization creation metadata | apikey root/native/HTTP and dedicated Reference |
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
| P2-admin-keyed | identity/password | Deliver approved original-key administrator password replacement profile | Session/root/Kernel/password native/HTTP and dedicated Reference |
| P2-hibp-lifecycle | identity/risk/hibp | Remaining canonical selected configuration/cache-reset lifecycle with existing owner | HIBP-specific policy and dedicated Reference |
| P2-passkey-catalog | passkey | Remaining registration/assertion and credential lifecycle profiles after packed-self | go-passkey; dedicated Reference passkey files |
| P2-risk-cache | identity/risk/valkey | Remaining native recovery/topology catalog after journal-fenced delivery | risk/valkey/**; dedicated reference admission-cache files |

## Open deferred Linear issues per unit

identity/postgres: 1; scim/postgres: 1; sso/domain-verification: 1; all other units 0 recorded.

Launch scope decision: all named third-party OAuth provider integrations are parked until explicitly requested, including Apple and GitHub candidates A28/A29. Generic OAuth/OIDC, One Tap, proxy, OAuth server, SSO, SCIM, and all other core work remain required; the 67-unit inventory and full qualification target remain retained. Do not count named-driver implementation as a launch prerequisite or use it as parallel filler.
