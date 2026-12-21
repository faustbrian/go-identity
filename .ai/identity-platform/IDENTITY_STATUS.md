# W1+: 67/67 · W2+: 17/67 · W3: 0/67 · slots busy: 12/12 (08:13 UTC watcher confirmed refill)

Overall launch-scope estimate: ~70–75% (judgment, not measured). Generic OIDC (`9622877d`) and SCIM root (`0c3f080`, Reference `28227c34`) functional W2; hosted CI and W3 interoperability remain. Remote-main deliveries include Reference typed TEAM fields `c82cd329`, SCIM native atomic User/Group Bulk `e152f41`, SSO native selected role snapshot `3241543`, identitytest User-create helper `5ef078d5`. Passkey RS256 real PG and independent review passed; exact Required carrier running. Anonymous same-DB selected-to-disabled acceptance passed and reconciled; OneTap Kernel prerequisite reviewed and ready. SCIM Group inactive-source correction passed and reconciled; OTP active-subject correction is active. Last complete Linear assignment audit: 371/371 designated account; all named third-party drivers deferred.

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
| identity/postgres | W1 | — | Native OAuth2 JIT receipt 9fa771a5 and canonical session staging 9521f416 public |
| identity/session | W1 | — | Selected lifecycle admission/recovery and selected OAuth issuer d09552b7; canonical revoke Reference25ce1543 public |
| identity/session/postgres | W1 | — | Native selected OAuth issue/read/consume b9f1764d/f44b4aab, checkpoint d8c0e3f9 and current-issued display f7afd93b public |
| identity/session/valkey | W1 | family lifecycle | Session revoke Reference169d240b, family command c75d7c0b and envelope9f130ea2 public; Kernel/outbox/apply next |
| identity/delivery | W2 | — | Public c8022fb7/61d73e2f/18cd4c98 selected processing and independent standalone functional catalog recheck complete |
| identity/delivery/postgres | W1 | — | Selected processing published through Reference 18cd4c98; remaining native retention/cleanup |
| identity/risk | W1 | — | Required-change risk action433a0b6f published |
| identity/risk/postgres | W1 | CAPTCHA successor Reference | Selected native 2→3 configuration published ceff0fdd; actual Reference consumer next |
| identity/risk/valkey | W1 | — | Standalone recovery public; replicated/cluster profiles require an explicit topology and continuity contract |
| identity/risk/captcha | W1 | — | Typed defensive replay audit metadatae8dc0455 public; successive managed lifecycle and native durable audit ownership remain open |
| identity/risk/captcha/recaptcha | W2 | — | Exact classic Siteverify v3 policy and consumer composition confirmed; public-pin tests/vet pass |
| identity/risk/captcha/turnstile | W2 | — | Exact v0/free policy complete; foreign-profile constructor correction public a361a304 |
| identity/risk/captcha/hcaptcha | W2 | — | Exact Publisher/Pro Siteverify profile and Reference composition mapped at 7f164801; standalone tests/vet pass; W3 pending |
| identity/risk/captcha/captchafox | W2 | — | Exact selected Free Siteverify profile and consumer composition confirmed; public-pin tests/vet pass |
| identity/risk/hibp | W1 | — | Direct configuration and Reference public; full W2 waits on tenant and risk-policy owner contracts (DEVELOP-8493, DEVELOP-8492) |
| identity/password | W1 | — | Selected recovery core aa903c26 public; native owner awaits selected issuer and effects |
| identity/password/postgres | W1 | OTP activation | Selected origin discovery f1ba03b6 public; Kernel activation review found exact active-subject retention fence, correction in progress; native witness follows |
| identity/username | W2 | — | Existing and configured username catalog composed; actual PG native/HTTPS passed, published 73aae354; W3 pending |
| identity/email | W1 | current-address confirmation | Seven ordinary operations mapped; selected current-address request/admission and issuer owner in progress |
| identity/magiclink | W1 | historical callback | Authenticated expiry and global signup-disabled request 2bb74bda public; original retained callback policy integration active |
| identity/otp | W1 | — | Selected recovery root 4ae90cfc and closed Kernel issuance custody 856af276; selected native capability/OTP/password owners remain |
| identity/otp/postgres | W1 | — | Selected original native custody a36b4891 public after actual indexed success/denied PostgreSQL repeated samples; full reset remains closed |
| identity/phone | W1 | v2_a41_organization_pg | Tracked history export native55dd2811, docs be955252, Reference9621481a public; passkey deletion primary trace active |
| identity/anonymous | W2 | — | All three owned catalog operations composed; independent root functional closure following selected-to-disabled same-DB Reference b9cd109d and native display/recovery/cleanup proof. W3 pending |
| identity/anonymous/postgres | W1 | — | Selected display transfer e612bfd4 public with real PG selected/default/recovery/rollback evidence |
| identity/mfa | W1 | — | Combined OTP/TOTP and trusted-device inventory composed on Reference64b6e2e4; remaining factor profiles open |
| identity/mfa/postgres | W1 | — | Native initial OAuth2 JIT e6d124af and selected recovery reader 048ccad8 public, actual native and dense-point query tests pass; complete reset composition open |
| webauthn | W1 | — | Packed-self root d68f8af publicly delivered, exact Required green |
| webauthn/postgres | W1 | — | Packed-self native three-algorithm PG, review and Required passed; public b9ef9a4 |
| passkey | W1 | — | Packed-self native703b3d3 Required green, HTTP1304cbf7, Reference377a5c3b composed |
| passkey/postgres | W1 | RS256 CI | RS256 real PG and review pass; exact carrier584b75b Required in flight; keyed-options and packed-self main green |
| identity/oauth | W1 | — | Generic OAuth2/OIDC Reference delivered; selected snapshot wire e96faccc public |
| identity/oauth/postgres | W1 | — | Generic OIDC first-account and terminal refusal composed on main |
| identity/oauth/providers | W1 | — | Named third-party drivers deferred until explicitly requested; A28 Apple work preserved |
| identity/oauth/onetap | W1 | retirement Capability | Native41b3e9a/Reference151789bd public; exact disable-generation Kernel scope reviewed; Capability grant owner underway |
| identity/oauth/proxy | W1 | — | Genuine linked preview v2/removal unlink retirement Reference fec2a04a public; terminal cascade ack remains |
| identity/apikey | W1 | — | Native user metadata6a337d41, HTTPfcc48f14, real PG Reference54d38177 public |
| identity/apikey/postgres | W1 | — | Exact selected native standalone public-pin modern and finite/no-expiry legacy PG tests passed; native5fba5900 and Reference77f1771c public |
| identity/apikey/valkey | W1 | — | Selected cached quota PG/TLS old-epoch and deadline proof composed f58c16d1/4a846c04 public |
| identity/impersonation | W1 | — | Ordinary seven operations composed; shared lifecycle checkpoint seam remains |
| identity/impersonation/postgres | W1 | — | M24 native approved Start quota PG passed and pushed af0efcf3 |
| organization | W1 | team fields native | Typed org fields and selected team root a7ee864 public; delete still needs exact durable plan and identity action authority |
| organization/postgres | W1 | — | Role snapshot8c36a76, native1810fac, HTTP1dcbe61d and real TEAM Reference c82cd329 public |
| sso | W1 | — | Configured discovery cache d540d4a/a89a6e0 and Reference f0cb8d58 public; SSO corrective Required green |
| sso/domain-verification | W2 | — | Standalone DNS/HTTPS and bounded method/result telemetry composed f1d165c/82b72ff/d18605ef; independent functional W2 recheck; exact latest CI and W3 pending |
| sso/oidc | W2 | — | Independent functional catalog closure; dynamic Reference9622877d public with selected real PG/TLS rotation/denial; hosted CI and W3 interoperability remain |
| sso/oauth2 | W1 | Reference role sync | Root4151171 and native linked-member grant/withdraw3241543 public after real PG; actual opt-in Reference consumer underway |
| sso/saml | W1 | selected JIT adapters | Refresh Reference b523547f and SP JIT Kernel4846cdb0 public; MFA four exact real PG/plan cases pass; membership adapter next |
| sso/postgres | W1 | role snapshot prerequisite | Native367a6b7/e899d25 and JIT Reference d91b1a78 public with PG denial/recovery; role sync next |
| scim | W2 | — | Independent root functional catalog closure on0c3f080, native925bcf0 and Reference28227c34; all-eight real PG pass; W3 conformance pending |
| scim/postgres | W1 | Group correction review | User-containing SCC success/replay/rollback and malformed dependency settlement e152f41 public; Group dry-run inactive/absent edge Conflict passed and reconciled; broader Apply open |
| scim/organization | W1 | — | Group-role exact observation public; broader managed connection target authority dependency identified |
| oauth-server | W1 | HTTP/Reference consumer | Root signed-context98f4543, native13f7c9b and composite a004693, selected HTTP rate3d209b66 public; nested HTTP/Reference next |
| oauth-server/oidc | W1 | — | Selected pairwise immediate/positive composed; OAuth Required green e6538057; Reference qualification pending |
| oauth-server/device | W2 | — | All five catalog operations and optional Reference profile present on committed source; OAuth Server exact Required green e6538057; Identity CI and W3 pending |
| oauth-server/postgres | W1 | — | Native public client fixture adoption 8457bd1 pushed; selected pairwise freshness d752fa34/5d121dc0 public |
| identity/i18n | W2 | — | Complete retained catalog and typed preference lifecycle; root/native174beed8 and Reference92a4506b public, real PG three lifecycle journeys and review pass; W3 pending |
| identity/http | W1 | — | Invitation status pages331330c6, required-change HTTP roots5932da6d/f5de06c4 public; broader native/Reference change composition pending |
| identity/reference | W1 | multiple independent consumers | Canonical cache169d240b, typed org, JIT d91b1a78, legacy API-key77f1771c, SAML b523547f, OIDC9622877d and One Tap151789bd public; anonymous/OAuth/SCIM consumers remain |
| identity/identitytest | W1 | user-create native consumer | Organization-save toolkit44517c00 and explicit User-create helper5ef078d5 public; actual Coordinator consumer tagged compile/vet pass, PG queued; org delete needs separate upstream owner |

## Running

- primary → original session; integration, delivery, review and refill
- five_minute_slot_watch → live periodic slot audit and refill reminder
- canonical_session_event_contract: selected protected OTP active-subject retention correction
- generic_proxy_catalog_functional_completion: One Tap exact Capability retirement
- generic_oidc_catalog_remaining_profile: MagicLink retained callback profile
- organization_recipient_native_public_dependency_pin: selected current-address confirmation
- review_anonymous_reference_display_selection: anonymous root functional catalog closure check
- review_apikey_user_metadata_http: API-key root functional catalog closure check
- saml_catalog_next_selected_profile: selected SP-first-login JIT callback
- generic_sso_oauth2_consumer_contract: public native role-snapshot Reference composition
- review_scim_group_org_work_observation: corrected native Group dry-run source review
- scim_connection_selected_profile_resume: Group correction finalization

Terminal or queued work not counted active: CAPTCHA successor Reference, signed OAuth authorization-server Reference (one expected-route fixture entry corrected), family lifecycle native PostgreSQL, identitytest native PostgreSQL, passkey RS256 hosted exact Required. Replicated/cluster risk needs explicit topology; organization-scoped impersonation and passkey compromise require upstream owner. Frozen reviewed candidates retained pending serialized publication and exclusive fixture handoffs.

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
