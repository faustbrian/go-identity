# W1+: 67/67 · W2: closing (OAuth form_post account linking DEVELOP-9415, security-key export/rename, device grant B3) · W3: mutation, coverage, fuzz gates under way · workers active (2027-01-02)

Overall launch-scope estimate: W2 about 98% (judgment). W3 gates met: mutation for risk/valkey and session/valkey; coverage 100% with cited exclusions for http/otp (floor 100) and identity/risk (cf5f7bd9e + 0ca0d7c7c, floor 100, 22 exclusions, none over a security refusal); http/otp mutation 153 to 13 survivors, all reviewed dispositions (7185b0814..2c735a155). In progress: identity/risk mutation baseline (about 3,550 mutants), risk/postgres NOT COVERED (205 to about 137 after e3869b112; recovery family split to passkey_rs256), session/postgres file by file, password/postgres baseline (blocked on a coverage-mode lease timing row), go-sso saml batch 4 fix, http/anonymous Required* sweep.

Rulings (standing): a kernel readiness tightening that Reference consumes lands with its Reference fixture; a shared-module tightening runs every consumer's full unit package first; never exclude a security refusal (tenant, origin, scope, authority, replay, custody, destruction) and never justify an exclusion by one consumer-supplied implementation (test via fake or unexported seam); duplicate security re-checks are folded into one refusal path, never deleted; every exclusion reason cites the line that makes it unreachable; a survivor on a security guard is never "equivalent", so split the condition or kill it with a direct internal test; DB-repeated read-back checks become unexported pure functions with direct rows; chance-reachable race guards get a no-op seam plus a deterministic row; a possibly-committed answer says commitOutcome "unknown"; evidence runs must show tests ran; review artifacts are SHA-bound (format-patch or git show); a re-pick with conflict resolution needs a confirming range-diff verdict; timing-sensitive rows are fixed with controllable clocks, never looser assertions.

Decisions 2027-01-02: DEVELOP-9415 uses option A, where form_post link-start seals session ID/version/user, purpose=link, provider and tenant into state. The v1 __Secure-identity_frontchannel correlation cookie is one-use and state-bound. The bound session is DB-fenced at callback and commit, fail-closed; a forward migration widens the transactions CHECK. Device grant B3 removing the Reference MFA-profile refusal must prove partial-MFA refusal, completed-MFA approval and no single-factor fallback. Security-key privacy export: per-method Reference journeys plus one single-account union row in mfa/postgres.

Landed 2027-01-02 later: 15-commit http/otp mutation stack 7185b0814..2c735a155; Required* sweep f20ace591 and session.ParseCredential 97aec212f; device grant B3 456cb2622 (:904 exchange + device complete); DEVELOP-9363 S20 rows f9addd715, 178e0952e; DEVELOP-9415 migrations 52ab27654..95a5516a0, 08abf8e22, dcdfe76d1 and oauth API 7a029b530/3d9ac042c; MFA factors privacy export 91f44b39d, 7b4db93b0, c062319c2, fdfb0a629; risk/postgres recovery family abafb1a68..8a12de641; session/postgres batches 66cf4976f, e07edcba3; trigger guarded-by a8f442e76; migration-config trio 9f22241f1; L100 half A 467050b28; go-sso saml batch 4 0048640. Red mains fixed forward: redactguard 537aa6492, 616418d2a, af7a1339a (brief now requires full-workspace redactguard before any push adding a struct). Hosted CI queue saturated for hours; newest main runs queued. New: identity/risk mutation baseline 535/3,554 LIVED (batches under way); DEVELOP-9419 UTC enrollment defects; DEVELOP-9418 anonymous CallbackURL.

Landed 2027-01-02 (go-identity unless noted): http helpers RequiredCookieBearer 853c392b5 and RequiredIdempotencyKey b8e24bac9; http/otp mutation batch C 7c36cdc90 and stack 7185b0814..2c735a155; scan2 follow-up 8751f66ff; identity/risk coverage feb0be58d..cf5f7bd9e, 0ca0d7c7c; DEVELOP-9363 step 3 Reference bddf1a760 + 3ab7997af; session/postgres batch 3 rework 21ede3ebf; risk/postgres W3 batch 1 e3869b112; redactguard red-main fix 537aa6492 (post-push approved); go-oauth-server device B2 d49570b.

Landed 2026-12-30/31: UTC-year fixes DEVELOP-9387..9391, 9417; DEVELOP-9363 popup and steps 1-2; DEVELOP-9370, 9379, 9383, 9384, 9385 closed; MFA-login OTP export series; OTP-disable Reference; device B0/B1/A2; go-oauth-server A1/S2/AMR; cursor and CI fuzz; go-sso saml batches 2-3; DEVELOP-9376 closed as not reproducible.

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
| identity/oauth/onetap | W1 | onetap_retirement | #11 anonymization kernel/native/concurrent index 4a26c67d/be2b968a/921bab23 public; Reference 17a78b27 (Breaking) awaits exact-head row |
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
| sso/postgres | W2 | sso_registry | Org deletion a1 80f4a50, a2 8e7bf41 public (CI green); a3 service-actor revoke then erase in test; Reference slice b next; W3 pending |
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

Workers follow ~/.cache/golib-identity-claude/WORKER_BRIEF.md. Decisions in decisions.log; deferred findings in deferred-findings.md.

- onetap_retirement → DEVELOP-9415 (migration row queued, then link-start/callback, http/oauth dispatch, Reference, E2E), S20 stolen-handoff row
- mfa_security_key → security-key slice 3 f9dc64f3a PG run, per-method Reference export journeys, slice 4
- session_valkey_family → risk/postgres smaller NOT COVERED groups, then LIVED; session/postgres files; CI plan 3e53960e7 held
- passkey_rs256 → go-passkey W3 (PR delivery)
- journey_b → session/postgres active_totp_primary integration batch, mfa_recovery_regeneration_effect batch
- sso_registry → go-sso saml batch 4 deterministic 8192 test, re-review; batch 5
- email_current_address → email and http/email W3 (batches 1-2 fixes, email/postgres seeded PG rows, CI matrix)
- password_change → password/postgres mutation baseline after phone lease timing diagnosis
- impersonation_status → identity/risk mutation baseline, CI shard, docs/CHANGELOG
- linear_deferrals → go-oauth-server postgres integration fixture (Reference pin), then go-oauth-server W3
- phone_signin_ref → http/anonymous Required* sweep 5b826addc (approved) and mutation W3
- onetap_link_c → trigger-guard tool W3 coverage
- ci_lint_sweep → 8760 UTC normalisation and source-scan guard, then http/session coverage

## Ready

Authoritative queue: ~/.cache/golib-identity-claude/W2_QUEUE.md. Unassigned: platform role/permission-statement HTTP (6), identity hooks before/after, identity/oauth (6), identity/delivery (2), identity/i18n resolve, identity/risk/hibp proof, identity/http (1), apikey session-authenticate, Reference OIDC issuer with password MFA (oauth lane), migrationGuard triggers dimension.

## Open deferred Linear issues per unit

First batch DEVELOP-8640..8668; second batch parents DEVELOP-8757..8768 with 29 children (8769..8801). All capex/expense, Deferred.

Launch scope decision: all named third-party OAuth provider integrations are parked until explicitly requested, including Apple and GitHub candidates A28/A29. Generic OAuth/OIDC, One Tap, proxy, OAuth server, SSO, SCIM, and all other core work remain required; the 67-unit inventory and full qualification target remain retained. Do not count named-driver implementation as a launch prerequisite or use it as parallel filler.
