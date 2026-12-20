# W1+: 67/67 · W2+: 11/67 · W3: 0/67 · slots busy: 4/12

Overall launch-scope estimate: ~70–75%, not a measured percentage. Eleven units are W2. Public since the prior checkpoint: HIBP configuration and Reference (`71bdc385`, `8bc747d0`); provider-neutral SSO cache (`go-sso:d540d4a`, corrective `a89a6e0`, Reference `f0cb8d58`); selected pairwise freshness (`go-oauth-server:e6538057`, Reference `d752fa34`, `5d121dc0`); Reference operational metadata (`a7d6c2de`, `febe3314`, `4b343de1`); required-change prerequisites (`350b06ca`, `d64539cc`, `433a0b6f`, `64637a72`). Native risk outbox adapter `go-transactional-outbox:8b85df4` is public with Required green. These are bounded profiles, not whole-unit qualification; newest Identity and SSO CI still require readback. Slots are a live snapshot; completed workers are not counted.

## Unit table

Recount from verified `origin/main`: identity `407b5a0b`; authentication `ea9b7da1`; authorization `71a3189b`; capability `43ce4669`; identifier `b0bb880e`; password `485645cb`; webauthn `7c002adb`; passkey `292c6885`; organization `ba67674a`; sso `29846443`; scim `c8d0e9df`; oauth-server `82ecd93f`. Source/test inspection, not fresh execution. W1 is a working-path lower bound; all 67 meet it, so Phase 2 begins. The +8 W1 checkpoint is already at its numerical ceiling.

| Unit | Level | Owner | Next step |
|---|---|---|---|
| primitive/authentication-identity-contracts | W2 | — | W3 after Phase 2 API review |
| primitive/authorization-identity-contracts | W2 | — | Full typed root catalog, versioned statement98825b1 on main with Required green; W3 pending |
| primitive/capability-identity-contracts | W2 | — | Proof.Destroy storage-local custody prerequisite f3d1226 Required green; W3 after Phase 2 |
| primitive/capability-postgres-identity-contracts | W1 | capability_checked_length_ci_fix | Required-change carrier b21a955 failed a checked-conversion analyzer gate; correction active |
| primitive/identifier-identity-contracts | W2 | — | W3 after Phase 2 API review |
| primitive/password-secret-contracts | W2 | — | W3 after Phase 2 API review |
| identity | W1 | — | Required-change root350b06ca published; selected consumer assembly pending |
| identity/postgres | W1 | — | Required-change Kernel d64539cc published; cross-owner tenant lifecycle authority dependency remains |
| identity/session | W1 | — | Selected reviewed profile assembly prepared; publication pending |
| identity/session/postgres | W1 | — | Selected reviewed native assembly prepared; publication pending |
| identity/session/valkey | W1 | — | Cache product profiles and cutoff complete; selected canonical lifecycle foundation/consumer composition remains |
| identity/delivery | W1 | — | Original typed message purpose and exact OTP capture-clear public ec0e8a0f |
| identity/delivery/postgres | W1 | — | Retained normalized policy metadata6de33ec4 public; Reference consumer pending |
| identity/risk | W1 | — | Required-change risk action433a0b6f published |
| identity/risk/postgres | W1 | — | Unavailable-event outbox adapter8b85df4 public Required green; native candidate compiles but selected runtime acceptance remains open |
| identity/risk/valkey | W1 | — | Genuine TLS admission and configured pending-counter recovery public; remaining selected lifecycle outcomes open |
| identity/risk/captcha | W1 | primary | Four selected credential rotation profiles reviewed; reCAPTCHA public with additional producer b33d790b, leaves f07582fa and native94aa282f |
| identity/risk/captcha/recaptcha | W2 | — | Exact classic Siteverify v3 policy and consumer composition confirmed; public-pin tests/vet pass |
| identity/risk/captcha/turnstile | W2 | — | Exact v0/free policy complete; foreign-profile constructor correction public a361a304 |
| identity/risk/captcha/hcaptcha | W2 | — | Exact Publisher/Pro Siteverify profile and Reference composition mapped at 7f164801; standalone tests/vet pass; W3 pending |
| identity/risk/captcha/captchafox | W2 | — | Exact selected Free Siteverify profile and consumer composition confirmed; public-pin tests/vet pass |
| identity/risk/hibp | W1 | — | Direct configuration and Reference public; full W2 waits on tenant and risk-policy owner contracts (DEVELOP-8493, DEVELOP-8492) |
| identity/password | W1 | — | Required-change typed password outcome64637a72 public; native and Reference composition remain |
| identity/password/postgres | W1 | — | Non-forced profile public; reviewed forced-change assembly awaits upstream pins |
| identity/username | W2 | — | Existing and configured username catalog composed; actual PG native/HTTPS passed, published 73aae354; W3 pending |
| identity/email | W1 | — | Typed export Kernel73679dc7, email55585014 and Referencec57b8cd2 public; broader catalog open |
| identity/magiclink | W1 | — | Authenticated expiry native/HTTP and Reference public af26f09d/014f6874/f225f6a5 |
| identity/otp | W1 | — | Atomic CAPTCHA signin771b9a95 public; reviewed reset candidate prepared for publication |
| identity/otp/postgres | W1 | — | Selected reset candidate prepared; upstream publication remains |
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
| identity/apikey | W1 | — | Key retirement core01124c95, nativeecb64091 and Referencef8f9e2c2 public |
| identity/apikey/postgres | W1 | — | Native retirementecb64091, imported permission maintenanceb73c319f and Referencef8f9e2c2 public |
| identity/apikey/valkey | W1 | — | Selected cached quota PG/TLS old-epoch and deadline proof composed f58c16d1/4a846c04 public |
| identity/impersonation | W1 | — | Ordinary seven operations composed; shared lifecycle checkpoint seam remains |
| identity/impersonation/postgres | W1 | — | M24 native approved Start quota PG passed and pushed af0efcf3 |
| organization | W1 | — | Selected typed static/dynamic role directory root f8e5a0a public; active-role and CRUD profiles open |
| organization/postgres | W1 | — | Role directory native4f708dc and Reference7dea0f9c public; remaining profiles open |
| sso | W1 | — | Configured discovery cache d540d4a/a89a6e0 and Reference f0cb8d58 public; SSO corrective Required green |
| sso/domain-verification | W1 | — | Provider-bound selected proof native187d32c and Reference0a713c3f public |
| sso/oidc | W1 | — | UserInfo composed440f5121; corrected domain CI at9c52734 Required green |
| sso/oauth2 | W1 | — | Basic grant refresh/revoke SDK44f30798/native52dc3f4 public Required green |
| sso/saml | W1 | — | SP/IdP logout profiles plus signed-context leaf c9030c5 and Reference aaed123b public |
| sso/postgres | W1 | — | Selected signed-context native996e72d and Reference aaed123b public; actual native and HTTPS tests passed |
| scim | W1 | — | Employment-aware Bulk root10be177 and earlier ordinary profile public; required CI pending |
| scim/postgres | W1 | — | Employment-aware Bulk native9e0c6c6 and Referencea0c7219c public; required CI pending |
| scim/organization | W1 | — | Group-role exact observation public; broader managed connection target authority dependency identified |
| oauth-server | W1 | — | Email claims update, phone guard and Reference composed |
| oauth-server/oidc | W1 | — | Selected pairwise immediate/positive composed; OAuth Required green e6538057; Reference qualification pending |
| oauth-server/device | W1 | — | Device collision recovery public; exact native lint correction967be99 Required green |
| oauth-server/postgres | W1 | — | Selected pairwise freshness native and Reference d752fa34/5d121dc0 public |
| identity/i18n | W2 | — | Complete retained catalog and typed preference lifecycle; root/native174beed8 and Reference92a4506b public, real PG three lifecycle journeys and review pass; W3 pending |
| identity/http | W1 | — | OneTap signup, combined prompts, provider-bound SSO and admin key revoke composed on main |
| identity/reference | W1 | primary | Migration and graph sender metadata4b343de1 public; configured PostgreSQL ceiling dd9a2c56 verified locally, publication pending; full effective manifest remains incomplete |
| identity/identitytest | W1 | — | Synthetic org/user data factories acf4d3a1/37708157 and name-saveef2d2ce7 public; deletion helpers await isolated cleanup authority |

## Running

- primary → original session; integration, delivery, review and refill
- organization_invitation_status_list_review → independent review of status-filtered invitation HTTP/Reference candidate; selected real PG HTTPS passed
- mfa_inventory_combined_safe_projection → ordinary combined OTP/trusted-device inventory through existing read owner
- capability_checked_length_ci_fix → exact failed carrier checker correction

Linear bulk audit complete and freshly refetched [project](https://linear.app/shipit-oy-ab/project/golib-identity-platform-e4df128f4daf/issues): 361 tickets (359 freshly recounted + 2 verified new scopes), 67 canonical parents, 67 catalog and 67 qualification children; 137 Completed scopes, 93 Ready, 51 In Progress, 70 Blocked, 10 Deferred; zero completed unit parents. No missing or duplicate canonical goal scope. Selected scopes DEVELOP-8494–8499 remain open pending CI or composition.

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
