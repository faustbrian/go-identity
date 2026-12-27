# W1+: 67/67 · W2 by v1 operation coverage: ~13 W2 items in flight · W3: harnesses landing (coverage floors recorded, goleak trial, fuzz) · slots busy: 12 (2026-12-27 04:20 EET)

Overall launch-scope estimate: ~95% (judgment). Rulings since 20:25: settlement composes the full privacy export history (option A; a missing export-object table never reads as zero); C2' lands after Reference requires the acknowledgement ledger; capability anonymization revokes usable grants and ignores holds (nothing erased); Reference OIDC issuer with password MFA is a W2 gap for the oauth lane (MFA part 3 end-session row follows it); capability issuance after revocation is a suspicion pending an issuance-owner sweep; migrationGuard triggers dimension queued. Queues: ~/.cache/golib-identity-claude/deferred-findings.md, decisions.log.

Landed since 20:25 (go-identity unless noted): Q1 denied-retry row 61e5df3a; coverage floors 5c71479c (report-only); One Tap step 2 follow-up through 076c3d32; Reference ack-ledger requirement 8b64cb0d; C2' kernel-invoked compromise consumers bf224811/93e82875; S2 factor-neutral session predicates 8dce2a10; go-sso org deletion a1 80f4a50. Main CI green through 8dce2a10. In review/running: go-audit consumer 28 (PR #55), go-capability #27 (PR #76) then kernel application and Reference, webauthn #8 regression, OTP recoverers + immutability guard Reference rows, One Tap #11 (index fix, re-review), bearer OTP/security-key org selection (approved, full PG set), settlement export history, SCIM P2b-1, MFA-graph deletion fixture, password item 2, goleak trial 2, ack-ledger trigger-function guard fb3946f4.

## Unit table

Recount from verified `origin/main`: identity `407b5a0b`; authentication `ea9b7da1`; authorization `71a3189b`; capability `43ce4669`; identifier `b0bb880e`; password `485645cb`; webauthn `7c002adb`; passkey `292c6885`; organization `ba67674a`; sso `29846443`; scim `c8d0e9df`; oauth-server `82ecd93f`. Source/test inspection, not fresh execution. W1 is a working-path lower bound; all 67 meet it, so Phase 2 begins. The +8 W1 checkpoint is already at its numerical ceiling.

| Unit | Level | Owner | Next step |
|---|---|---|---|
| primitive/authentication-identity-contracts | W2 | — | W3 after Phase 2 API review |
| primitive/authorization-identity-contracts | W2 | — | Full typed root catalog, versioned statement98825b1 on main with Required green; W3 pending |
| primitive/capability-identity-contracts | W2 | — | Proof.Destroy storage-local custody prerequisite f3d1226 Required green; W3 after Phase 2 |
| primitive/capability-postgres-identity-contracts | W1 | onetap_link_c | Anonymization consumer go-capability PR #76 approved; kernel application and Reference wiring next; issuance-owner sweep after |
| primitive/identifier-identity-contracts | W2 | — | W3 after Phase 2 API review |
| primitive/password-secret-contracts | W2 | — | W3 after Phase 2 API review |
| identity | W1 | — | Required-change root350b06ca published; selected consumer assembly pending |
| identity/postgres | W1 | current-address; impersonation status | Tenant and risk Kernel prerequisites 33f25e48/2152e7c5 public; same-Work confirmation and impersonation status hooks underway |
| identity/session | W1 | phone_otp_mfa | Phone OTP primary + TOTP record/issuer b359fbd2/60e2d9a2 public; session/postgres read/revoke/rotate in progress |
| identity/session/postgres | W1 | phone_otp_mfa | Phone OTP+TOTP sessions approved, pushing after migration rerun; MFAPhoneOTP admission then Reference phone signin |
| identity/session/valkey | W1 | session_valkey_family | Bearer OTP/security-key completion with org selection approved, full PG set on exact head; OIDC end-session from MFA waits on oauth gap |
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
| identity/oauth/onetap | W1 | onetap_retirement | Step 2 follow-up through 076c3d32 public; #11 anonymization consumer index rework in re-review, then Reference row |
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
| sso/postgres | W2 | sso_registry | Org deletion a1 80f4a50 public; a2 login/logout-subject retirement, a3 revoke then erase, Reference slice b next; W3 pending |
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

Workers follow ~/.cache/golib-identity-claude/WORKER_BRIEF.md. Decisions in ~/.cache/golib-identity-claude/decisions.log.

- email_current_address → Reference settlement sweep with full export history (option A), then review and push
- mfa_security_key → webauthn #8 regression on re-resolved head, then S2 OTP step-up for org admin actions
- phone_signin_ref → OTP recoverers + immutability guard (ledger v42): Reference rows, review, push
- onetap_retirement → #11 One Tap anonymization (concurrent index, readiness) re-review, Reference row
- onetap_link_c → go-capability #27 PR #76 merge, kernel application, Reference wiring, issuance-owner sweep
- impersonation_status → go-audit PR #55 merge, Reference audit wiring with pin test
- sso_registry → go-sso org deletion a2, a3, Reference slice b
- session_valkey_family → bearer OTP/security-key org selection push, then 2b S1 cookie/TrustedDevice probes
- oauth_signin_token → go-scim P2b-1 abandoned-lease row, then P2b-2 service admission
- password_change → item 2 security-key assertion refusal diagnosis, then push with b83c4c4a
- ci_lint_sweep → MFA-graph deletion fixture (own TOTP owner), go-organization + main
- linear_deferrals → goleak trial 2, review, cherry-pick; fuzz promotion after two clean main runs

## Ready

Authoritative queue: ~/.cache/golib-identity-claude/W2_QUEUE.md. Unassigned: platform role/permission-statement HTTP (6), identity hooks before/after, identity/oauth (6), identity/delivery (2), identity/i18n resolve, identity/risk/hibp proof, identity/http (1), apikey session-authenticate, Reference OIDC issuer with password MFA (oauth lane), migrationGuard triggers dimension.

## Open deferred Linear issues per unit

First batch DEVELOP-8640..8668; second batch parents DEVELOP-8757..8768 with 29 children (8769..8801). All capex/expense, Deferred.

Launch scope decision: all named third-party OAuth provider integrations are parked until explicitly requested, including Apple and GitHub candidates A28/A29. Generic OAuth/OIDC, One Tap, proxy, OAuth server, SSO, SCIM, and all other core work remain required; the 67-unit inventory and full qualification target remain retained. Do not count named-driver implementation as a launch prerequisite or use it as parallel filler.
