# W1+: 67/67 · W2+: 24/67 · W3: 0/67 · slots busy: 12/12 (2026-12-22 18:10 UTC)

Overall launch-scope estimate: ~72–76% (judgment). Landed 13:50–18:10 UTC: risk/valkey replay_completed.v1 (outbox 01a44d6, go-identity 4bde8383..901d5019) and epoch_unavailable.v1 S1+S2 (525fd605, retire_epoch audit 3432e626); OAuth AS discovery aa07b46f, RFC 9728 root (go-oauth-server 22075e3) + HTTP/Reference resource verification 5947e82a/017c0468; SSO OAuth2/SAML enabled cutover (go-sso 3c38722, go-identity da8824fb) closing sso/postgres W2; sso root v1 contracts begun (go-sso 718bba3..955a735: enforcement/break-glass roots, v1 typed + 84 per-operation errors); One Tap link kernel/session root cacc4621; email current-address Reference a7eebb0b; MFA security-key reset B-3a 89ecbe81; go-organization member team sets 8cc5cfc; go-passkey #24 a922af2. Decision: v1 PUBLIC_CONTRACTS shapes are authoritative for sso and apikey roots (facades over native). Proxy anonymize/delete and unlink cascade deferred (privacy/owner).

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
| identity/postgres | W1 | current-address; impersonation status | Tenant and risk Kernel prerequisites 33f25e48/2152e7c5 public; same-Work confirmation and impersonation status hooks underway |
| identity/session | W1 | phone_otp_mfa | Phone OTP primary + TOTP record/issuer b359fbd2/60e2d9a2 public; session/postgres read/revoke/rotate in progress |
| identity/session/postgres | W1 | phone_otp_mfa | Phone OTP+TOTP sessions approved, pushing after migration rerun; MFAPhoneOTP admission then Reference phone signin |
| identity/session/valkey | W1 | session_valkey_family | Family replay revocation Reference 486c42b7 public; outbox-to-cache Apply worker underway |
| identity/delivery | W2 | — | Public c8022fb7/61d73e2f/18cd4c98 selected processing and independent standalone functional catalog recheck complete |
| identity/delivery/postgres | W2 | — | Independent native functional closure: bounded credential-expiry erasure, original retry/reconciliation/audit retained, selected processing Reference18cd4c98. W3 pending; no invented replay-record retirement policy |
| identity/risk | W1 | policy lifecycle | Immutable executable policy binding and authentication-limit tightening fda30ee1 public |
| identity/risk/postgres | W1 | authoritative policy lifecycle | Actual current selection/tightening, old denial, same counter windows, rollback, canonical outbox and direct bound query proof passed; public reconciliation/review pending |
| identity/risk/valkey | W1 | risk_valkey_topology | replay_completed + epoch_unavailable emitted (S3 Reference landing); version matrix/multi-shard deferred |
| identity/risk/captcha | W1 | totp_pairwise_integration | Successor operator approved; restart-model serving proof queued; in-process switching deferred (native) |
| identity/risk/captcha/recaptcha | W2 | — | Exact classic Siteverify v3 policy and consumer composition confirmed; public-pin tests/vet pass |
| identity/risk/captcha/turnstile | W2 | — | Exact v0/free policy complete; foreign-profile constructor correction public a361a304 |
| identity/risk/captcha/hcaptcha | W2 | — | Exact Publisher/Pro Siteverify profile and Reference composition mapped at 7f164801; standalone tests/vet pass; W3 pending |
| identity/risk/captcha/captchafox | W2 | — | Exact selected Free Siteverify profile and consumer composition confirmed; public-pin tests/vet pass |
| identity/risk/hibp | W1 | risk_valkey_topology | Reference repin approved (Impact major), landing rerun; baseline graph still wires leaf HIBP |
| identity/password | W1 | password_change | Typed proof change 92d878e9 public; outage-as-Forbidden on other callers underway |
| identity/password/postgres | W1 | password_change | Change chain 0fc235c5/92d878e9 public; outage mapping next |
| identity/username | W2 | — | Existing and configured username catalog composed; actual PG native/HTTPS passed, published 73aae354; W3 pending |
| identity/email | W1 | selected keyed HTTP port | Native current-address0e1546b9 public, actual happy and independent rollback/security PG passed; selected keyed/HTTP composition remains |
| identity/magiclink | W2 | — | Independent functional catalog closure: original signup refusal and current risk denial through opt-in HTTPS, ordinary signup retained; actual native and Reference PG pass. W3 pending |
| identity/otp | W1 | — | Selected recovery root 4ae90cfc and closed Kernel issuance custody 856af276; selected native capability/OTP/password owners remain |
| identity/otp/postgres | W1 | phone_otp_mfa | Phone OTP MFA continuation 0569e36b..b130006e public; session completion pending |
| identity/phone | W1 | phone OTP to MFA | Tracked history export native55dd2811 and Reference9621481a public; typed non-final continuation delivered, native and HTTP composition remain |
| identity/anonymous | W2 | — | All three owned catalog operations composed; independent root functional closure following selected-to-disabled same-DB Reference b9cd109d and native display/recovery/cleanup proof. W3 pending |
| identity/anonymous/postgres | W2 | — | Independent native functional closure for signin/delete/upgrade, cleanup and retained recovery; selected display transfer e612bfd4 and Reference b9cd109d. W3 pending |
| identity/mfa | W1 | security key | Bound assertion input f2723fa2 public; native final-check correction underway after registration and exact retry query passes |
| identity/mfa/postgres | W1 | mfa_security_key | Pending series e5d7af11 public; B-2 approved, hardening then push; B-3a Reference; DEVELOP-8697 |
| webauthn | W1 | — | Packed-self root d68f8af publicly delivered, exact Required green |
| webauthn/postgres | W1 | — | Security-key admin removal e82ede6/cd80251/4d49dd7 public |
| passkey | W1 | — | Packed-self native703b3d3 Required green, HTTP1304cbf7, Reference377a5c3b composed |
| passkey/postgres | W1 | passkey_rs256 | Already-deleted result in convergence round 3 (go-passkey PRs) |
| identity/oauth | W1 | — | Generic OAuth2/OIDC Reference delivered; selected snapshot wire e96faccc public |
| identity/oauth/postgres | W1 | — | Generic OIDC first-account and terminal refusal composed on main |
| identity/oauth/providers | W1 | — | Named third-party drivers deferred until explicitly requested; A28 Apple work preserved |
| identity/oauth/onetap | W1 | onetap_retirement | Retirement ffcb5cb7 public; provider-disable drain in PG proof; callback link outcome and compromise/unlink consumption next |
| identity/oauth/proxy | W1 | — | Genuine linked preview v2/removal unlink retirement Reference fec2a04a public; terminal cascade ack remains |
| identity/apikey | W1 | apikey_revision | Retained revision approved; S1 fix then push; Reference retained option + deletion journey next |
| identity/apikey/postgres | W1 | — | Native usage079fa72b public after actual PG and 200-record page RED/GREEN; modern and finite/no-expiry legacy PG also passed |
| identity/apikey/valkey | W2 | — | Selected standalone functional closure, including actual warm-cache revocation between successful source verification and authority observation; TLS race passes and independent review approves. W3 pending |
| identity/impersonation | W1 | — | Status revocation on main; quorum/direct-start status revocation deferred |
| identity/impersonation/postgres | W1 | — | Native status revocation 9e1df53a/36e4e8a8/c57719c3 public (fixed-one profile; quorum/direct deferred DEVELOP-8643) |
| organization | W1 | impersonation_status | Member role-set replacement approved, docs fix + PG then push; TeamIDs/HTTP/Reference next |
| organization/postgres | W1 | — | Role snapshot8c36a76, native1810fac, HTTP1dcbe61d and real TEAM Reference c82cd329 public |
| sso | W1 | sso_registry | v1 root contracts: 95 types/56 missing, Service interface; typed errors 18572f0, 84 variants 955a735; enforcement/break-glass reshape next |
| sso/domain-verification | W2 | — | Standalone DNS/HTTPS and bounded method/result telemetry composed f1d165c/82b72ff/d18605ef; independent functional W2 recheck; exact latest CI and W3 pending |
| sso/oidc | W2 | — | Independent functional catalog closure; dynamic Reference9622877d public with selected real PG/TLS rotation/denial; hosted CI and W3 interoperability remain |
| sso/oauth2 | W2 | — | Native3241543 and Reference role72c88b25 public; linked/JIT, refresh/revocation, default lifecycle and selected role snapshots independently confirmed. W3 pending |
| sso/saml | W2 | — | Independent six-operation functional closure; actual ordinary and selected HTTPS passed, including signed denials, usable session, exact graph/audit/replay and retained-mode restart. W3 interoperability pending |
| sso/postgres | W2 | — | W2 gap list closed: OAuth2/SAML enabled cutover 7b9e811/9ac9a64/3c38722 + Reference da8824fb; DEVELOP-8925 deferred; W3 pending |
| scim | W2 | — | Independent root functional catalog closure on0c3f080, native925bcf0 and Reference28227c34; all-eight real PG pass; W3 conformance pending |
| scim/postgres | W1 | sso_registry | Next Group page approved; SSO regression rerun then push |
| scim/organization | W1 | — | Group-role exact observation public; broader managed connection target authority dependency identified |
| oauth-server | W1 | password_change | Discovery, RFC 9728 metadata and resource verify proof public; RFC 9728 §5 WWW-Authenticate next |
| oauth-server/oidc | W1 | — | Selected pairwise immediate/positive composed; OAuth Required green e6538057; Reference qualification pending |
| oauth-server/device | W2 | — | All five catalog operations and optional Reference profile present on committed source; OAuth Server exact Required green e6538057; Identity CI and W3 pending |
| oauth-server/postgres | W1 | — | Native public client fixture adoption 8457bd1 pushed; selected pairwise freshness d752fa34/5d121dc0 public |
| identity/i18n | W2 | — | Complete retained catalog and typed preference lifecycle; root/native174beed8 and Reference92a4506b public, real PG three lifecycle journeys and review pass; W3 pending |
| identity/http | W1 | — | Invitation status pages331330c6, required-change HTTP roots5932da6d/f5de06c4 public; broader native/Reference change composition pending |
| identity/reference | W1 | multiple independent consumers | Canonical cache169d240b, typed org, JIT d91b1a78, legacy API-key77f1771c, SAML b523547f, OIDC9622877d and One Tap151789bd public; anonymous/OAuth/SCIM consumers remain |
| identity/identitytest | W1 | — | Organization-save toolkit44517c00, User-create helper5ef078d5 and real Coordinator consumer a204b861 public; org delete needs separate upstream owner |

## Running

Workers follow ~/.cache/golib-identity-claude/WORKER_BRIEF.md; one heavy PostgreSQL/Valkey run at a time under heavy-lock.sh. Every commit gets one independent review before push; decisions in ~/.cache/golib-identity-claude/decisions.log.

- primary → dispatch, review routing, status
- risk_valkey_topology → epoch_unavailable S3 landing (outbox CanonicalLifecycleIndexSQL export, Reference)
- sso_registry → sso root v1: enforcement.update (domains table), break-glass issue/consume v1 shapes, go-capability PrepareSSOBreakGlassUntil + kernel bound
- password_change → oauth-server: resource-verify test follow-ups, RFC 9728 §5 challenge
- onetap_retirement → go-capability #71 (link grants) + session/postgres b2 landing, then stops
- onetap_link_c → One Tap link oauth/postgres c1 start, c2 callback (HANDOFF-onetap-link.md)
- impersonation_status → HTTP member.update role/team sets, Reference
- mfa_security_key → B-3b security-key enrollment Reference, then B-3c
- apikey_revision → N3 retained revision landing; W2 gaps (revoke disposition, archive revocation, cleanup, fixed-window, secret profile, v1 facade)
- email_current_address → email OTP reset W2 denials, /v1/otp/check, email current-address gaps
- ci_lint_sweep → DEVELOP-8905 keyed denials: admin-set, anonymous upgrade, OAuth link start, then MFA factor + other OAuth owners
- session_valkey_family → tenant lifecycle control-plane re-review
- phone_signin_ref → phone sign-in Reference steps (b)-(e)
- passkey_rs256 → Reference RS256 pins after go-passkey #24 (a922af2)
- totp_pairwise_integration → CAPTCHA restart-model serving proof

Held for us by another session: DEVELOP-7861 clock work; go-identifier /v3 bump DEVELOP-8715 announced before push. DEVELOP-7760 contention-oracle fix on its branch.

## Ready

| Assignment | Unit → W2 | Next profile | Writable paths |
|---|---|---|---|
| P2-tenant | identity/postgres | Native lifecycle representative bounded query | postgres/tenant_* |
| P2-impersonation-query | identity/impersonation/postgres | Bounded original-status checkpoint query | impersonation/postgres/status_* |
| P2-onetap-lifecycle | identity/oauth/onetap | Consume pending/reserved flows on global_compromise and social_provider_unlink | oauth/postgres onetap |
| P2-mfa-securitykey-signin | identity/mfa | Reference sign-in completion (B-3c) | reference mfa_security_key* |
| P2-sso-multidomain | sso/postgres | Native multi-domain enforcement (v1 VerifiedDomains) | sso/postgres enforcement* |
| P2-apikey-facade | identity/apikey | v1 Service facade over capability-split native | apikey root |
| P2-otp-check-http | identity/otp | /v1/otp/check HTTP + Reference mount | http/otp, reference otp* |
| P2-capability-postgres | capability-postgres | Native composed use of selected OTP recipient/consumption | go-capability postgres |
| P2-scim-org | scim/organization | Managed connection target authority | go-scim organization |
| P2-identity-http | identity/http | Native/Reference required-change composition | http, reference |
| P2-identitytest | identity/identitytest | Organization delete helper (upstream owner) | identitytest |
| P2-oauth-postgres | identity/oauth/postgres | Inventory W2 gaps vs v1 PUBLIC_CONTRACTS | oauth/postgres (non-onetap) |
| P2-session-postgres | identity/session/postgres | Inventory W2 gaps vs v1 PUBLIC_CONTRACTS | session/postgres |
| P2-organization-root | organization | Inventory v1 PUBLIC_CONTRACTS shape gaps | go-organization root |
| P2-webauthn | webauthn | Inventory W2 gaps vs v1 | go-webauthn |

## Open deferred Linear issues per unit

First batch DEVELOP-8640..8668; second batch parents DEVELOP-8757..8768 with 29 children (8769..8801). All capex/expense, Deferred.

Launch scope decision: all named third-party OAuth provider integrations are parked until explicitly requested, including Apple and GitHub candidates A28/A29. Generic OAuth/OIDC, One Tap, proxy, OAuth server, SSO, SCIM, and all other core work remain required; the 67-unit inventory and full qualification target remain retained. Do not count named-driver implementation as a launch prerequisite or use it as parallel filler.
