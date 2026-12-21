# W1+: 67/67 · W2+: 20/67 · W3: 0/67 · slots busy: 12/12 (09:09 UTC active assignments; refills on completion)

Overall launch-scope estimate: ~70–75% (judgment, not measured). Anonymous root/native, generic OIDC and SCIM root are functional W2. Latest published profiles: native family revoke608b8eb3, signed OAuth prelogin Reference6b7f1425, protected OTP activation9d58ac06, API last-used root60d9460f, current-address Kernel e991266d, MagicLink native/HTTP a18ccccd, identitytest native a204b861, SSO SAML JIT7d5b8af and Group adapter0e99f9e, SCIM User Apply continuation ef4bd2b, capability65db57a and passkey0352c02 (both Required green). API native usage and role-sync Reference actual PG pass; final query/reconciliation pending. Root tenant and risk-policy authority prerequisites active. Last complete Linear assignment audit: 371/371 designated account; all named third-party drivers deferred.

## Unit table

Recount from verified `origin/main`: identity `407b5a0b`; authentication `ea9b7da1`; authorization `71a3189b`; capability `43ce4669`; identifier `b0bb880e`; password `485645cb`; webauthn `7c002adb`; passkey `292c6885`; organization `ba67674a`; sso `29846443`; scim `c8d0e9df`; oauth-server `82ecd93f`. Source/test inspection, not fresh execution. W1 is a working-path lower bound; all 67 meet it, so Phase 2 begins. The +8 W1 checkpoint is already at its numerical ceiling.

| Unit | Level | Owner | Next step |
|---|---|---|---|
| primitive/authentication-identity-contracts | W2 | — | W3 after Phase 2 API review |
| primitive/authorization-identity-contracts | W2 | — | Full typed root catalog, versioned statement98825b1 on main with Required green; W3 pending |
| primitive/capability-identity-contracts | W2 | — | Proof.Destroy storage-local custody prerequisite f3d1226 Required green; W3 after Phase 2 |
| primitive/capability-postgres-identity-contracts | W1 | — | Selected OTP recipient f1e41b1 and consumption e6ab055 public; exact Required carrier checks green; native composed use pending |
| primitive/identifier-identity-contracts | W2 | — | W3 after Phase 2 API review |
| primitive/password-secret-contracts | W2 | — | W3 after Phase 2 API review |
| identity | W1 | — | Required-change root350b06ca published; selected consumer assembly pending |
| identity/postgres | W1 | tenant lifecycle | Selected OTP and current-address Kernel admission public; authoritative tenant disable/restore owner underway |
| identity/session | W1 | — | Selected lifecycle admission/recovery and selected OAuth issuer d09552b7; canonical revoke Reference25ce1543 public |
| identity/session/postgres | W1 | MFA last-method | Native family revocation608b8eb3 public; selected completed MFA durable last-method observation prerequisite underway |
| identity/session/valkey | W1 | family lifecycle | Single-session revoke Reference169d240b public; real family Valkey consumer underway against native608b8eb3 |
| identity/delivery | W2 | — | Public c8022fb7/61d73e2f/18cd4c98 selected processing and independent standalone functional catalog recheck complete |
| identity/delivery/postgres | W2 | — | Independent native functional closure: bounded credential-expiry erasure, original retry/reconciliation/audit retained, selected processing Reference18cd4c98. W3 pending; no invented replay-record retirement policy |
| identity/risk | W1 | policy lifecycle | Required-change risk action433a0b6f public; selected authoritative policy generation root contract review |
| identity/risk/postgres | W1 | CAPTCHA successor Reference | Selected native 2→3 configuration published ceff0fdd; actual Reference consumer next |
| identity/risk/valkey | W1 | — | Standalone recovery public; replicated/cluster profiles require an explicit topology and continuity contract |
| identity/risk/captcha | W1 | — | Typed defensive replay audit metadatae8dc0455 public; successive managed lifecycle and native durable audit ownership remain open |
| identity/risk/captcha/recaptcha | W2 | — | Exact classic Siteverify v3 policy and consumer composition confirmed; public-pin tests/vet pass |
| identity/risk/captcha/turnstile | W2 | — | Exact v0/free policy complete; foreign-profile constructor correction public a361a304 |
| identity/risk/captcha/hcaptcha | W2 | — | Exact Publisher/Pro Siteverify profile and Reference composition mapped at 7f164801; standalone tests/vet pass; W3 pending |
| identity/risk/captcha/captchafox | W2 | — | Exact selected Free Siteverify profile and consumer composition confirmed; public-pin tests/vet pass |
| identity/risk/hibp | W1 | — | Direct configuration and Reference public; full W2 waits on tenant and risk-policy owner contracts (DEVELOP-8493, DEVELOP-8492) |
| identity/password | W1 | — | Selected recovery core aa903c26 public; native owner awaits selected issuer and effects |
| identity/password/postgres | W1 | OTP native journey | Origin discovery f1ba03b6 and selected Kernel activation9d58ac06 public; actual native reset/delivery/session recovery acceptance underway |
| identity/username | W2 | — | Existing and configured username catalog composed; actual PG native/HTTPS passed, published 73aae354; W3 pending |
| identity/email | W1 | current-address confirmation | Kernel e991266d public; issuer bridge6c6f49c reviewed, exact carrier CI nil-context test diagnostic pending scoped correction |
| identity/magiclink | W1 | Reference callback | Refusal root76f5a44a, native and HTTP a18ccccd public after real native PG; opt-in HTTPS profile underway |
| identity/otp | W1 | — | Selected recovery root 4ae90cfc and closed Kernel issuance custody 856af276; selected native capability/OTP/password owners remain |
| identity/otp/postgres | W1 | — | Selected original native custody a36b4891 and Kernel activation9d58ac06 public; full native reset witness in progress |
| identity/phone | W1 | v2_a41_organization_pg | Tracked history export native55dd2811, docs be955252, Reference9621481a public; passkey deletion primary trace active |
| identity/anonymous | W2 | — | All three owned catalog operations composed; independent root functional closure following selected-to-disabled same-DB Reference b9cd109d and native display/recovery/cleanup proof. W3 pending |
| identity/anonymous/postgres | W2 | — | Independent native functional closure for signin/delete/upgrade, cleanup and retained recovery; selected display transfer e612bfd4 and Reference b9cd109d. W3 pending |
| identity/mfa | W1 | — | Combined OTP/TOTP and trusted-device inventory composed on Reference64b6e2e4; remaining factor profiles open |
| identity/mfa/postgres | W1 | — | Native initial OAuth2 JIT e6d124af and selected recovery reader 048ccad8 public, actual native and dense-point query tests pass; complete reset composition open |
| webauthn | W1 | — | Packed-self root d68f8af publicly delivered, exact Required green |
| webauthn/postgres | W1 | — | Packed-self native three-algorithm PG, review and Required passed; public b9ef9a4 |
| passkey | W1 | — | Packed-self native703b3d3 Required green, HTTP1304cbf7, Reference377a5c3b composed |
| passkey/postgres | W1 | RS256 Reference | RS256 native0352c02 public with exact Required green; actual Reference selected consumer underway |
| identity/oauth | W1 | — | Generic OAuth2/OIDC Reference delivered; selected snapshot wire e96faccc public |
| identity/oauth/postgres | W1 | — | Generic OIDC first-account and terminal refusal composed on main |
| identity/oauth/providers | W1 | — | Named third-party drivers deferred until explicitly requested; A28 Apple work preserved |
| identity/oauth/onetap | W1 | queued native session query | Native41b3e9a/Reference151789bd, Kernel0c778ebf and Capability65db57a public; native session retirement query proof queued |
| identity/oauth/proxy | W1 | — | Genuine linked preview v2/removal unlink retirement Reference fec2a04a public; terminal cascade ack remains |
| identity/apikey | W1 | usage tracking | Root last-used60d9460f public, native bounded observation actual PG pass; exact query capture corrected, exclusive rerun and Reference pending |
| identity/apikey/postgres | W1 | — | Exact selected native standalone public-pin modern and finite/no-expiry legacy PG tests passed; native5fba5900 and Reference77f1771c public |
| identity/apikey/valkey | W1 | — | Selected cached quota PG/TLS old-epoch and deadline proof composed f58c16d1/4a846c04 public |
| identity/impersonation | W1 | lifecycle checkpoint | Ordinary operations composed; selected actor/target revocation lifecycle owner under investigation/implementation |
| identity/impersonation/postgres | W1 | — | M24 native approved Start quota PG passed and pushed af0efcf3 |
| organization | W1 | team fields native | Typed org fields and selected team root a7ee864 public; delete still needs exact durable plan and identity action authority |
| organization/postgres | W1 | — | Role snapshot8c36a76, native1810fac, HTTP1dcbe61d and real TEAM Reference c82cd329 public |
| sso | W1 | — | Configured discovery cache d540d4a/a89a6e0 and Reference f0cb8d58 public; SSO corrective Required green |
| sso/domain-verification | W2 | — | Standalone DNS/HTTPS and bounded method/result telemetry composed f1d165c/82b72ff/d18605ef; independent functional W2 recheck; exact latest CI and W3 pending |
| sso/oidc | W2 | — | Independent functional catalog closure; dynamic Reference9622877d public with selected real PG/TLS rotation/denial; hosted CI and W3 interoperability remain |
| sso/oauth2 | W2 | — | Native3241543 and Reference role72c88b25 public; linked/JIT, refresh/revocation, default lifecycle and selected role snapshots independently confirmed. W3 pending |
| sso/saml | W1 | JIT Reference queued | Native SAML first-login JIT7d5b8af public after actual signed eligible/rollback/eight denial tests; Reference compiled/vet, PG queued |
| sso/postgres | W1 | — | Native OAuth role3241543, SAML JIT7d5b8af and generation-bound Group contributor0e99f9e public |
| scim | W2 | — | Independent root functional catalog closure on0c3f080, native925bcf0 and Reference28227c34; all-eight real PG pass; W3 conformance pending |
| scim/postgres | W1 | Group Apply parent | User-containing SCC e152f41, Group dry-run fee4f4c and User continuation ef4bd2b public; SSO generation adapter0e99f9e public, selected Group withdrawal parent underway |
| scim/organization | W1 | — | Group-role exact observation public; broader managed connection target authority dependency identified |
| oauth-server | W1 | — | Native a004693, selected HTTP c86aa8f8 and signed prelogin complete real HTTPS Reference6b7f1425 public |
| oauth-server/oidc | W1 | — | Selected pairwise immediate/positive composed; OAuth Required green e6538057; Reference qualification pending |
| oauth-server/device | W2 | — | All five catalog operations and optional Reference profile present on committed source; OAuth Server exact Required green e6538057; Identity CI and W3 pending |
| oauth-server/postgres | W1 | — | Native public client fixture adoption 8457bd1 pushed; selected pairwise freshness d752fa34/5d121dc0 public |
| identity/i18n | W2 | — | Complete retained catalog and typed preference lifecycle; root/native174beed8 and Reference92a4506b public, real PG three lifecycle journeys and review pass; W3 pending |
| identity/http | W1 | — | Invitation status pages331330c6, required-change HTTP roots5932da6d/f5de06c4 public; broader native/Reference change composition pending |
| identity/reference | W1 | multiple independent consumers | Canonical cache169d240b, typed org, JIT d91b1a78, legacy API-key77f1771c, SAML b523547f, OIDC9622877d and One Tap151789bd public; anonymous/OAuth/SCIM consumers remain |
| identity/identitytest | W1 | — | Organization-save toolkit44517c00, User-create helper5ef078d5 and real Coordinator consumer a204b861 public; org delete needs separate upstream owner |

## Running

- primary → original session; integration, delivery, review and refill
- five_minute_slot_watch → live periodic slot audit and refill reminder
- canonical_session_event_contract: actual native selected OTP reset journey
- generic_proxy_catalog_functional_completion: authoritative tenant disable/restore
- generic_oidc_catalog_remaining_profile: retained MagicLink Reference callback refusal
- organization_recipient_native_public_dependency_pin: exact current-address Capability bridge
- identitytest_public_client_fixture_data_profile: authoritative risk-policy lifecycle
- session_valkey_canonical_lifecycle_consumer: real family cache consumer
- passkey_next_functional_catalog_profile: RS256 Reference
- generic_sso_oauth2_consumer_contract: reviewed role-snapshot Reference reconciliation
- scim_connection_selected_profile_resume: exact Group Apply parent
- review_selected_otp_output_erasure: risk-policy root prerequisite independent review

Terminal or queued work not counted active: CAPTCHA successor Reference, SAML JIT Reference, API-key usage native query proof, OneTap native session query proof. Replicated/cluster risk needs explicit topology; organization-scoped impersonation and passkey compromise require upstream owner. Frozen reviewed candidates retained pending serialized publication and isolated fixture handoffs.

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
