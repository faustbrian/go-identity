# W1+: 67/67 · W2+: 15/67 · W3: 0/67 · slots busy: 11/12 (03:40 UTC audit; reviewer refill dispatched)

Overall launch-scope estimate: ~70–75%, not a measured percentage. Fifteen units are functionally W2, including standalone delivery and enterprise OAuth2 after independent catalog rechecks. Latest published prerequisites: resource-owned typed attributes `0d46176e`, OAuth2 native session participant `07d8af85`, canonical session envelope/command `7c09a60c/042e887e`, Valkey namespace/real Reference fixtures `696edf07/c5a8783c`, native OAuth2 JIT creation receipt `9fa771a5`, CAPTCHA Kernel successor `2033d68d`, organization OAuth2 role adapter/typed fields `9919377/01bbc8c`. Native Valkey fixture acceptance passed locally. Protected-main carrier PRs are not delivered: [postgrestest cleanup](https://github.com/faustbrian/go-postgres/pull/69) and [canonical outbox](https://github.com/faustbrian/go-transactional-outbox/pull/87). Five-minute live audits and completion-triggered refill continue; aggregate CI and W3 remain unqualified.

## Unit table

Recount from verified `origin/main`: identity `407b5a0b`; authentication `ea9b7da1`; authorization `71a3189b`; capability `43ce4669`; identifier `b0bb880e`; password `485645cb`; webauthn `7c002adb`; passkey `292c6885`; organization `ba67674a`; sso `29846443`; scim `c8d0e9df`; oauth-server `82ecd93f`. Source/test inspection, not fresh execution. W1 is a working-path lower bound; all 67 meet it, so Phase 2 begins. The +8 W1 checkpoint is already at its numerical ceiling.

| Unit | Level | Owner | Next step |
|---|---|---|---|
| primitive/authentication-identity-contracts | W2 | — | W3 after Phase 2 API review |
| primitive/authorization-identity-contracts | W2 | — | Full typed root catalog, versioned statement98825b1 on main with Required green; W3 pending |
| primitive/capability-identity-contracts | W2 | — | Proof.Destroy storage-local custody prerequisite f3d1226 Required green; W3 after Phase 2 |
| primitive/capability-postgres-identity-contracts | W1 | — | Reviewed required-change adapter 4831273 on public main, exact carrier Required green |
| primitive/identifier-identity-contracts | W2 | — | W3 after Phase 2 API review |
| primitive/password-secret-contracts | W2 | — | W3 after Phase 2 API review |
| identity | W1 | — | Required-change root350b06ca published; selected consumer assembly pending |
| identity/postgres | W1 | canonical session event owner | Native OAuth2 JIT receipt 9fa771a5 public; canonical session staging native candidate in review |
| identity/session | W1 | — | Display classification 3b6fb663 and canonical selected command 042e887e public |
| identity/session/postgres | W1 | canonical mapper | OAuth2 organization participant 07d8af85 public; selected strict native command mapper locally tested |
| identity/session/valkey | W1 | — | Cache product profiles and cutoff complete; selected canonical lifecycle foundation/consumer composition remains |
| identity/delivery | W2 | — | Public c8022fb7/61d73e2f/18cd4c98 selected processing and independent standalone functional catalog recheck complete |
| identity/delivery/postgres | W1 | — | Selected processing published through Reference 18cd4c98; remaining native retention/cleanup |
| identity/risk | W1 | — | Required-change risk action433a0b6f published |
| identity/risk/postgres | W1 | CAPTCHA successor native | Kernel 2033d68d public; selected native 2→3 configuration and retained participant transition evidence active |
| identity/risk/valkey | W1 | — | Genuine TLS admission and configured pending-counter recovery public; remaining selected lifecycle outcomes open |
| identity/risk/captcha | W1 | — | Typed defensive replay audit metadatae8dc0455 public; successive managed lifecycle and native durable audit ownership remain open |
| identity/risk/captcha/recaptcha | W2 | — | Exact classic Siteverify v3 policy and consumer composition confirmed; public-pin tests/vet pass |
| identity/risk/captcha/turnstile | W2 | — | Exact v0/free policy complete; foreign-profile constructor correction public a361a304 |
| identity/risk/captcha/hcaptcha | W2 | — | Exact Publisher/Pro Siteverify profile and Reference composition mapped at 7f164801; standalone tests/vet pass; W3 pending |
| identity/risk/captcha/captchafox | W2 | — | Exact selected Free Siteverify profile and consumer composition confirmed; public-pin tests/vet pass |
| identity/risk/hibp | W1 | — | Direct configuration and Reference public; full W2 waits on tenant and risk-policy owner contracts (DEVELOP-8493, DEVELOP-8492) |
| identity/password | W1 | — | Required-change typed password outcome64637a72 public; native and Reference composition remain |
| identity/password/postgres | W1 | — | Required-change native composition still needs reviewed remaining upstream session participant and public-pin integration |
| identity/username | W2 | — | Existing and configured username catalog composed; actual PG native/HTTPS passed, published 73aae354; W3 pending |
| identity/email | W1 | — | Typed export Kernel73679dc7, email55585014 and Referencec57b8cd2 public; broader catalog open |
| identity/magiclink | W1 | — | Authenticated expiry native/HTTP and Reference public af26f09d/014f6874/f225f6a5 |
| identity/otp | W1 | — | Atomic CAPTCHA signin771b9a95 public; reviewed reset candidate prepared for publication |
| identity/otp/postgres | W1 | — | Selected reset candidate prepared; upstream publication remains |
| identity/phone | W1 | v2_a41_organization_pg | Tracked history export native55dd2811, docs be955252, Reference9621481a public; passkey deletion primary trace active |
| identity/anonymous | W1 | — | Explicit four-field KeepTarget native37cd5b43/HTTP323bbf58/Reference4ee2628a published with genuine PG/HTTPS review |
| identity/anonymous/postgres | W1 | — | Four-field original collision journal suffix and retained rollback/replay native37cd5b43 public |
| identity/mfa | W1 | — | Combined OTP/TOTP and trusted-device inventory composed on Reference64b6e2e4; remaining factor profiles open |
| identity/mfa/postgres | W1 | — | Initial combined inventory397ea05d public; exact native query-gate evidence and independent review passed |
| webauthn | W1 | — | Packed-self root d68f8af publicly delivered, exact Required green |
| webauthn/postgres | W1 | — | Packed-self native three-algorithm PG, review and Required passed; public b9ef9a4 |
| passkey | W1 | — | Packed-self native703b3d3 Required green, HTTP1304cbf7, Reference377a5c3b composed |
| passkey/postgres | W1 | — | Keyed-options6f15359 and packed-self703b3d3 main Required green |
| identity/oauth | W1 | — | Generic OAuth2 and OIDC Reference delivered; native fixture corrected 81217fdb |
| identity/oauth/postgres | W1 | — | Generic OIDC first-account and terminal refusal composed on main |
| identity/oauth/providers | W1 | — | Named third-party drivers deferred until explicitly requested; A28 Apple work preserved |
| identity/oauth/onetap | W1 | — | Neutral linked and first-account signup/co-enabled MFA readiness composed on main98370c83; other catalog lifecycle scopes remain |
| identity/oauth/proxy | W1 | — | Production-global binding and exact two-origin ack native/Reference public cac6ed18 |
| identity/apikey | W1 | — | Key retirement core01124c95, nativeecb64091 and Referencef8f9e2c2 public |
| identity/apikey/postgres | W1 | — | Native retirementecb64091, imported permission maintenanceb73c319f and Referencef8f9e2c2 public |
| identity/apikey/valkey | W1 | — | Selected cached quota PG/TLS old-epoch and deadline proof composed f58c16d1/4a846c04 public |
| identity/impersonation | W1 | — | Ordinary seven operations composed; shared lifecycle checkpoint seam remains |
| identity/impersonation/postgres | W1 | — | M24 native approved Start quota PG passed and pushed af0efcf3 |
| organization | W1 | OAuth2 snapshot evidence | Typed field root 01bbc8c public; distinct issuer/snapshot evidence kind active |
| organization/postgres | W1 | typed fields | Native OAuth2 role adapter 9919377 and JIT membership participant 03304e8 published; selected typed field persistence active |
| sso | W1 | — | Configured discovery cache d540d4a/a89a6e0 and Reference f0cb8d58 public; SSO corrective Required green |
| sso/domain-verification | W2 | — | Standalone DNS/HTTPS and bounded method/result telemetry composed f1d165c/82b72ff/d18605ef; independent functional W2 recheck; exact latest CI and W3 pending |
| sso/oidc | W1 | — | UserInfo composed440f5121; corrected domain CI at9c52734 Required green |
| sso/oauth2 | W2 | — | Selected static standalone protocol complete; public Reference refresh/revocation 9e1ef015/bd38b64e; independent root recheck; JIT/link/sync remain native units |
| sso/saml | W1 | — | SP/IdP logout profiles plus signed-context leaf c9030c5 and Reference aaed123b public |
| sso/postgres | W1 | — | Selected signed-context native996e72d and Reference aaed123b public; actual native and HTTPS tests passed |
| scim | W1 | — | Employment-aware Bulk root10be177 and earlier ordinary profile public; required CI pending |
| scim/postgres | W1 | — | Employment-aware Bulk native9e0c6c6 and Referencea0c7219c public; required CI pending |
| scim/organization | W1 | — | Group-role exact observation public; broader managed connection target authority dependency identified |
| oauth-server | W1 | — | Email claims update, phone guard and Reference composed |
| oauth-server/oidc | W1 | — | Selected pairwise immediate/positive composed; OAuth Required green e6538057; Reference qualification pending |
| oauth-server/device | W2 | — | All five catalog operations and optional Reference profile present on committed source; OAuth Server exact Required green e6538057; Identity CI and W3 pending |
| oauth-server/postgres | W1 | — | Native public client fixture adoption 8457bd1 pushed; selected pairwise freshness d752fa34/5d121dc0 public |
| identity/i18n | W2 | — | Complete retained catalog and typed preference lifecycle; root/native174beed8 and Reference92a4506b public, real PG three lifecycle journeys and review pass; W3 pending |
| identity/http | W1 | — | Invitation status pages331330c6, required-change HTTP roots5932da6d/f5de06c4 public; broader native/Reference change composition pending |
| identity/reference | W1 | multiple independent consumers | Recipient and active-role HTTPS acceptance published; delivery metadata 94695359; display cache f1c40795 public |
| identity/identitytest | W1 | initialized Reference/Valkey consumer review | Valkey helper 696edf07 and real Reference fixture c5a8783c public; real TLS Valkey cleanup and initialized Reference HTTPS acceptance passed locally; PostgreSQL fixture awaits corrected dependency release |

## Running

- primary → original session; integration, delivery, review and refill
- five_minute_slot_watch → live periodic slot audit and refill reminder
- generic_sso_oauth2_consumer_contract → native MFA OAuth2 JIT owner (PG queue)
- review_session_display_snapshot_contract → canonical native Kernel staging review
- review_session_enrichment_malformed_classification → selected native command mapping review
- native_profile_write_fixture_consumer → distinct organization OAuth2 snapshot evidence
- delivery_explicit_notification_processing_profile → SSO root snapshot evidence/configuration
- organization_recipient_native_public_dependency_pin → native typed organization fields
- identitytest_canonical_username_lookup_profile → native CAPTCHA successor and recovery
- native_profile_write_fixture_plan → initialized real Reference HTTPS consumer review
- review_identitytest_deterministic_clock → native Valkey fixture adoption review

Linear bulk audit complete [project](https://linear.app/shipit-oy-ab/project/golib-identity-platform-e4df128f4daf/issues): 371 unique tickets; 67 canonical parents, 67 catalog and 67 qualification children. Latest progress comments on delivery, OAuth2, recipient detail and toolkit; catalog closures retain CI/qualification boundaries.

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
| P2-delivery | identity/delivery/postgres | Scheduled ordinary cleanup needs explicit operation/audit mapping and legal-hold fence; blocked pending that contract | delivery/postgres retention owner |
| P2-session-lifecycle | identity/session | Remaining durable session lifecycle profile independent of forced change and OTP reset | session native dedicated lifecycle files; dedicated Reference |
| P2-hibp-lifecycle | identity/risk/hibp | Remaining canonical selected configuration/cache-reset lifecycle with existing owner | HIBP-specific policy and dedicated Reference |
| P2-passkey-catalog | passkey | Remaining registration/assertion and credential lifecycle profiles after packed-self | go-passkey; dedicated Reference passkey files |
| P2-risk-cache | identity/risk/valkey | Remaining native recovery/topology catalog after journal-fenced delivery | risk/valkey/**; dedicated reference admission-cache files |

## Open deferred Linear issues per unit

identity/postgres: 1; scim/postgres: 1; sso/domain-verification: 1; all other units 0 recorded.

Launch scope decision: all named third-party OAuth provider integrations are parked until explicitly requested, including Apple and GitHub candidates A28/A29. Generic OAuth/OIDC, One Tap, proxy, OAuth server, SSO, SCIM, and all other core work remain required; the 67-unit inventory and full qualification target remain retained. Do not count named-driver implementation as a launch prerequisite or use it as parallel filler.
