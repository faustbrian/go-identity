# W1+: 67/67 · W2+: 14/67 · W3: 0/67 · slots busy: 12/12 (06:36 UTC coordinator refill; watchdog rechecking)

Overall launch-scope estimate: ~70–75% (judgment, not measured). No newly complete W2 unit this interval. Reviewed remote-main additions include `d91b1a78` enterprise OAuth2 JIT Reference, `f7afd93b` issued OAuth preauth display, `77f1771c` legacy organization API-key Reference, `e612bfd4` anonymous native selected display transfer, `a7ee864` organization team-field root, `41b3e9a5` neutral One Tap epoch and `8e2357db` exact proxy preview association. Real PostgreSQL passed on all relevant selected native/consumer paths except the team root (native next). Canonical session-cache Reference now passed real PostgreSQL and TLS Valkey; dynamic OIDC, One Tap and SAML refresh passed selected PostgreSQL and review. SAML Reference is included in this delivery; other reviewed candidates are in reconciliation. Final journeys/qualification open; no W3 claim. Last complete Linear assignment audit: 371/371 designated account; named third-party providers deferred.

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
| identity/session/valkey | W1 | final review | Direct and corrected Reference PG/TLS Valkey confirmation, denial, retained history pass; review/publication pending |
| identity/delivery | W2 | — | Public c8022fb7/61d73e2f/18cd4c98 selected processing and independent standalone functional catalog recheck complete |
| identity/delivery/postgres | W1 | — | Selected processing published through Reference 18cd4c98; remaining native retention/cleanup |
| identity/risk | W1 | — | Required-change risk action433a0b6f published |
| identity/risk/postgres | W1 | CAPTCHA successor native | Kernel 2033d68d public; selected native 2→3 configuration and retained participant transition evidence active |
| identity/risk/valkey | W1 | — | Standalone recovery public; replicated/cluster profiles require an explicit topology and continuity contract |
| identity/risk/captcha | W1 | — | Typed defensive replay audit metadatae8dc0455 public; successive managed lifecycle and native durable audit ownership remain open |
| identity/risk/captcha/recaptcha | W2 | — | Exact classic Siteverify v3 policy and consumer composition confirmed; public-pin tests/vet pass |
| identity/risk/captcha/turnstile | W2 | — | Exact v0/free policy complete; foreign-profile constructor correction public a361a304 |
| identity/risk/captcha/hcaptcha | W2 | — | Exact Publisher/Pro Siteverify profile and Reference composition mapped at 7f164801; standalone tests/vet pass; W3 pending |
| identity/risk/captcha/captchafox | W2 | — | Exact selected Free Siteverify profile and consumer composition confirmed; public-pin tests/vet pass |
| identity/risk/hibp | W1 | — | Direct configuration and Reference public; full W2 waits on tenant and risk-policy owner contracts (DEVELOP-8493, DEVELOP-8492) |
| identity/password | W1 | — | Selected recovery core aa903c26 public; native owner awaits selected issuer and effects |
| identity/password/postgres | W1 | selected cleanup owner | Actual capability recipient/consume and OTP custody public; dormant selected native owner approved; bounded selected output erasure required before activation |
| identity/username | W2 | — | Existing and configured username catalog composed; actual PG native/HTTPS passed, published 73aae354; W3 pending |
| identity/email | W1 | — | All seven ordinary operations mapped; mandatory current-address confirmation awaits shared request admission and issuer selection |
| identity/magiclink | W1 | — | Authenticated expiry public; global signup-disabled request 2bb74bda public; historical callback profile/risk-denial taxonomy open |
| identity/otp | W1 | — | Selected recovery root 4ae90cfc and closed Kernel issuance custody 856af276; selected native capability/OTP/password owners remain |
| identity/otp/postgres | W1 | — | Selected original native custody a36b4891 public after actual indexed success/denied PostgreSQL repeated samples; full reset remains closed |
| identity/phone | W1 | v2_a41_organization_pg | Tracked history export native55dd2811, docs be955252, Reference9621481a public; passkey deletion primary trace active |
| identity/anonymous | W1 | anonymous consumer | Selected HTTP/Reference display transfer opt-in after native e612bfd4, ordinary unchanged |
| identity/anonymous/postgres | W1 | — | Selected display transfer e612bfd4 public with real PG selected/default/recovery/rollback evidence |
| identity/mfa | W1 | — | Combined OTP/TOTP and trusted-device inventory composed on Reference64b6e2e4; remaining factor profiles open |
| identity/mfa/postgres | W1 | — | Native initial OAuth2 JIT e6d124af and selected recovery reader 048ccad8 public, actual native and dense-point query tests pass; complete reset composition open |
| webauthn | W1 | — | Packed-self root d68f8af publicly delivered, exact Required green |
| webauthn/postgres | W1 | — | Packed-self native three-algorithm PG, review and Required passed; public b9ef9a4 |
| passkey | W1 | — | Packed-self native703b3d3 Required green, HTTP1304cbf7, Reference377a5c3b composed |
| passkey/postgres | W1 | — | Keyed-options6f15359 and packed-self703b3d3 main Required green |
| identity/oauth | W1 | — | Generic OAuth2/OIDC Reference delivered; selected snapshot wire e96faccc public |
| identity/oauth/postgres | W1 | — | Generic OIDC first-account and terminal refusal composed on main |
| identity/oauth/providers | W1 | — | Named third-party drivers deferred until explicitly requested; A28 Apple work preserved |
| identity/oauth/onetap | W1 | Reference reconcile | Neutral epoch native41b3e9a public; Reference selected real PG/TLS and review passed; retirement/ack remains |
| identity/oauth/proxy | W1 | proxy native retirement | Exact persisted selected preview account/link association8e2357db public; committed-unlink owner observation required for retirement |
| identity/apikey | W1 | — | Legacy organization source root3d9f540a and real PG Reference77f1771c public; original modern issuance preserved |
| identity/apikey/postgres | W1 | — | Exact selected native standalone public-pin modern and finite/no-expiry legacy PG tests passed; native5fba5900 and Reference77f1771c public |
| identity/apikey/valkey | W1 | — | Selected cached quota PG/TLS old-epoch and deadline proof composed f58c16d1/4a846c04 public |
| identity/impersonation | W1 | — | Ordinary seven operations composed; shared lifecycle checkpoint seam remains |
| identity/impersonation/postgres | W1 | — | M24 native approved Start quota PG passed and pushed af0efcf3 |
| organization | W1 | team fields native | Typed org fields and selected team root a7ee864 public; delete still needs exact durable plan and identity action authority |
| organization/postgres | W1 | snapshot review / team native | Native3abb93a/HTTP0bd61610/Referencea0cf8c07 public with real typed organization HTTPS; role snapshot reviewed candidate and team owner next |
| sso | W1 | — | Configured discovery cache d540d4a/a89a6e0 and Reference f0cb8d58 public; SSO corrective Required green |
| sso/domain-verification | W2 | — | Standalone DNS/HTTPS and bounded method/result telemetry composed f1d165c/82b72ff/d18605ef; independent functional W2 recheck; exact latest CI and W3 pending |
| sso/oidc | W1 | generic OIDC | Rotating-key constructor613b912 public; dynamic Reference PG/TLS rotation and review pass; public pin reconciliation and W2 catalog check next |
| sso/oauth2 | W1 | native provider selection | Selected wire e96faccc and protocol leaf cc2b33c public; native role-sync and full journey remain |
| sso/saml | W1 | catalog next profile | Active native refresh public ff31be4/7de4219; selected+ordinary Reference PG passed; included in current delivery |
| sso/postgres | W1 | role snapshot prerequisite | Native367a6b7/e899d25 and JIT Reference d91b1a78 public with PG denial/recovery; role sync next |
| scim | W1 | — | Exact connection service root contract prepared locally; delivery review unavailable |
| scim/postgres | W1 | — | Existing Bulk public; additive native connection adapter locally prepared and awaits root publication/PG |
| scim/organization | W1 | — | Group-role exact observation public; broader managed connection target authority dependency identified |
| oauth-server | W1 | OAuth authorize | Root selected prelogin signed-context98f4543 and native issued display f7afd93b public; original signed login-to-consent suite running |
| oauth-server/oidc | W1 | — | Selected pairwise immediate/positive composed; OAuth Required green e6538057; Reference qualification pending |
| oauth-server/device | W2 | — | All five catalog operations and optional Reference profile present on committed source; OAuth Server exact Required green e6538057; Identity CI and W3 pending |
| oauth-server/postgres | W1 | — | Native public client fixture adoption 8457bd1 pushed; selected pairwise freshness d752fa34/5d121dc0 public |
| identity/i18n | W2 | — | Complete retained catalog and typed preference lifecycle; root/native174beed8 and Reference92a4506b public, real PG three lifecycle journeys and review pass; W3 pending |
| identity/http | W1 | — | Invitation status pages331330c6, required-change HTTP roots5932da6d/f5de06c4 public; broader native/Reference change composition pending |
| identity/reference | W1 | multiple independent consumers | Canonical revoke, typed org, JIT d91b1a78, legacy API-key77f1771c public with genuine PG proof; SAML in current delivery; OIDC/One Tap/cache reviewed or reviewing |
| identity/identitytest | W1 | — | Organization-save toolkit44517c00 public; real toolkit org delete remains blocked by distinct upstream authority; other fixture proofs remain |

## Running

- primary → original session; integration, delivery, review and refill
- five_minute_slot_watch → live periodic slot audit and refill reminder
- anonymous_upgrade_catalog_profile_completion: selected HTTP/Reference display transfer
- organization_recipient_native_public_dependency_pin: selected team-field native owner
- identitytest_public_client_fixture_data_profile: selected password OTP activation erasure prerequisite
- saml_catalog_next_selected_profile: next confirmed SAML functional profile / W2 check
- generic_proxy_catalog_functional_completion: exact unlink receipt and proxy retirement
- oauth_server_client_catalog_next_profile: native original signed prelogin → consent/code
- generic_oidc_catalog_remaining_profile: reviewed dynamic OIDC Reference public pins
- generic_one_tap_functional_catalog: reviewed One Tap Reference public pins
- review_organization_snapshot_native: selected role snapshot final review
- review_reference_valkey_cache_confirmation: selected real PG/TLS cache consumer final review

Terminal or queued work not counted active: dormant password OTP native publication and selected Kernel activation, SCIM connection service and managed configuration successor. Current-address confirmation needs selected old-address request/issuer; replicated/cluster risk support needs explicit topology; organization-scoped impersonation and passkey compromise need exact upstream owner. Frozen reviewed candidates retained pending serialized publication.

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
