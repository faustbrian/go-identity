# Changelog

## Unreleased

- The organization response guard also hooks `FlushError`, so a flush
  through `http.ResponseController` behind a writer with `FlushError` but
  no `http.Flusher` no longer commits planted credential headers.

- Every time range check bounds the year in UTC. A time inside year 9999
  only in its own zone, which is year 10000 in UTC, is now refused like its
  UTC instant. Behaviour is unchanged for UTC inputs.

- An organization mutation the owner ran, whose receipt nothing ties to the
  request (a binding or actor mismatch, a committed receipt for another
  organization or invitation epoch, or an active selection committed from an
  impossible version), now answers 503 with `commitOutcome` `"unknown"` and
  withholds the owner-supplied command, instead of `"none"`, which told the
  client nothing happened. A receipt bound to the request without a valid
  outcome also answers `"unknown"`, keeping its validated correlation.

- `AdminRateLimiter.AdmitEnforcementUpdate` also admits
  `identity.sso.enforcement.recovery-exclusion`, charged to the same shared
  administrative budget as the enforcement update.

- Add `AdminRateLimiter.AdmitAuditLegalHold`, which admits the three audit
  legal-hold operations through the shared administrative budgets, each
  under its own operation name.

- Add the opt-in `identity.organization.deletion-plan` and
  `identity.organization.delete` routes with the `DeletionPlanner` and
  `Deleter` ports. The plan route derives the cascade key from the request
  key and returns the plan digest; delete cites it by organization, version
  and digest and returns the deletion-pending cascade. An uninitialized
  legal hold maps to 409 `hold_uninitialized`.

- Admit `identity.admin.mfa-reset` on the shared administrative quota
  through `AdminRateLimiter.AdmitMFAReset`.

- Admit `identity.user.get` and `identity.user.list` on the shared
  administrative quota through `AdmitUserStatus`.

- `AdminRateLimiter.AdmitAuthorizationAdministration` admits
  `identity.admin.user-delete` on the shared rate.admin quota.

- Admit the six platform catalog changes (`identity.platform.*` permission
  statement and role create, update and delete) through
  `AdminRateLimiter.AdmitAuthorizationAdministration`, as `http/catalog.json`
  selects rate.admin for them.

- Add `AdminRateLimiter.AdmitAuthorizationAdministration`, which admits
  `identity.admin.user-role-set` (rate.admin) on the shared administrative
  quota (HTTPS tenant facts and the current authenticated actor only).

- Admit `identity.user.create` on the shared administrative quota through
  `AdmitUserStatus`.

- Admit `identity.user.update-admin` on the shared administrative quota.

- Admit `identity.user.suspend` and `identity.user.restore` on the shared
  administrative quota in `AdminRateLimiter.AdmitUserStatus`.

- Accept optional `dynamicRoleIDs` and `teamIDs` on the selected member.update
  route when a `MemberRoles` owner is supplied, replacing the member's direct
  custom roles and teams in the same original command. Bodies without them
  keep the static-only `MemberUpdater`.

- Serve the catalog `role.list` page of static and custom roles on the
  selected `RoleList` route when the native `RoleDirectory` owner is supplied;
  without it the custom-only page is unchanged.

- Select typed ordinary team fields on existing original-key create/update
  routes, preserving raw team and organization-field wire and native authority.

- Add explicit ordinary typed organization fields to the existing original-key
  create/update owner and a separate `view=fields` projection, preserving raw
  requests, default reads, native per-field policy and redaction.

- Add a separately selected active-member role display using native
  `GetActiveRole`, preserving exact custom resource/effect statements and
  observed epochs without returning permission grants or session custody.

- Add an explicitly selected `view=recipient` to invitation detail on the
  existing get route, delegating to native `GetMine` while preserving the
  manager default, safe response and no cross-view fallback.

- Allow opt-in organization invitation HTTP lists to select lifecycle states
  with native filtered paging while preserving the legacy unfiltered limit
  and existing owner disclosure.

- Admit the exact administrative password replacement operation through the
  existing shared administrative budgets without widening sibling methods.

- Admit the explicitly selected native SSO domain-challenge operation through
  the existing shared administrative rate owner without widening other actions.

- Expose the opt-in current active-member read, using the original selected
  session and native membership authority.

- Share the existing administrative actor, tenant, and IP budgets with
  selected MFA recovery issuance. Rate admission does not authorize or issue
  a credential.

- Share the existing administrative actor, tenant, and IP budgets with
  selected OAuth client update and deletion. Rate admission does not authorize
  or mutate clients.

- Share existing administrative rate budgets with selected OAuth client
  creation attempts. Rate admission does not authorize or create clients.

- Expose a separately selected active-team preference adapter. The native
  owner authenticates the original cookie and synchronizer before using the
  request-bound safe-rate admission. Keyed execution and recovery remain native.

- Share the existing administrative actor, tenant, and IP budgets with
  selected SSO break-glass consumption. The native owner supplies the exact
  original recipient; rate admission does not authorize or consume a grant.

- Use the existing shared administrative rate budget for selected browser
  SSO break-glass issuance and managed SCIM reconciliation attempts.

- Explicitly select the existing current-self team list for a completed
  password/MFA cookie. Preserve exact native membership authority, bounded
  pagination, shared safe admission and original validity without bearer
  conversion, CSRF mutation, session refresh or another route alias.

- Charge exact SSO provider deletion and keyed retries to the shared
  administrative quotas, preserving exact denial attribution and bounded retries.

- Charge exact SSO provider credential rotations and keyed retries to the shared
  administrative quotas, preserving exact denial attribution and bounded retries.

- Select current-self organization listing for passkey and social OAuth
  cookies without enabling either profile implicitly. Preserve the native
  cookie, bounded list, safe disclosure checks and existing MFA profile.

- Explicitly select existing current-self organization discovery for a completed
  password/MFA cookie, alone or with Get/member-list under one feature. Preserve
  the exact native credential and bounded page, shared safe admission, original
  expiry and legacy profiles without bearer conversion or session renewal.

- Separately select organization Get and member-list reads for current
  passkey-only and ordinary social OAuth cookies through their genuine native
  owners, preserving bounded reads, known-empty factor fences and existing
  MFA/bearer profiles without fallback or mutation authority.

- Separately select existing organization Get and member-list routes for an
  exact completed password/MFA cookie, preserving native current authority,
  bounded safe projections and legacy bearer/active-selection behavior.

- Admit API-key expiry through the existing shared administrator rate limits
  and preserve the original operation in denial audits.

- Admit exact static SAML provider registration through the existing shared
  administrative budgets, retaining its exact operation in denial audits.

- Admit exact static OAuth2 provider registration through the existing shared
  administrative budgets, retaining its exact operation in denial audits.

- Use the shared administrative budgets and exact denial audit for static
  OIDC provider registration.

- Charge exact SSO provider enablement and keyed retries to the shared
  administrative quotas and retain exact denial attribution.

- Charge organization SSO enforcement updates and retries to the existing
  shared administrative budgets, preserving exact denial attribution.

- Apply the existing shared administrative budgets to exact SSO provider
  disable attempts, with the original operation retained in denial audits.

- Charge SSO provider settings updates and keyed retries to the shared
  administrative quotas. Keep the exact operation in denial audits.

- Admit exact user anonymization through the existing shared actor, tenant and
  trusted full-IP budgets, charging every attempt and retaining the exact
  operation in denial auditing without granting anonymization authority.

- Admit exact privacy archive hold placement and release through the existing
  shared actor, tenant and IP budgets, charging every attempt and retaining the
  exact operation in denial auditing without granting hold authority.

- Opt in to setting, clearing and reading the active organization of an
  exact password-bearer session. Replaying a request key returns the original
  selection receipt without changing the current selection.

- Charge exact Audit Export attempts and keyed retries to the existing shared
  administrator actor, tenant and IP budgets. Keep denial attribution distinct.

- Share audited administrative quota with the exact audit-record search.

- Share audited administrative quota with the exact audit-record listing.

- Share audited administrative quota with the exact audit-record lookup.

- Admit the exact Audit retention policy update through the existing shared
  actor, tenant and IP budgets and audited denial path.

- Use authentication v3 signed proof sources for selected owner transfer and
  organization lifecycle operations. Session bearer custody, route selection,
  original proof age, keyed recovery and failure mapping remain unchanged.

- Charge managed SCIM connection deletion to the existing atomic admin quota,
  including keyed retries, and retain the exact operation in denial audit.

- Charge managed SCIM mapping updates to the existing atomic admin quota,
  including keyed retries, and retain the exact operation in denial audit.

- Charge exact managed SCIM token revocation to the existing atomic admin
  quota and retain its own operation in the denial audit.

- Add exact direct impersonation-start admission on the existing atomic
  administrative quota. Preserve shared actor, tenant and trusted full-IP
  budgets, fresh attempt charges, exact denial auditing and bounded retry hints
  without granting impersonation authority or broadening other admission.

- Add exact impersonation-approve admission on the existing atomic
  administrative quota shared with request and revoke. Preserve shared actor,
  tenant and trusted full-IP budgets, exact denial auditing and bounded retry
  hints without granting approval authority or broadening other admission.

- Add exact impersonation-request admission on the existing atomic
  administrative quota shared with impersonation revoke. Preserve canonical
  actor, tenant and trusted full-IP debits, exact denial auditing and fail-closed
  retry semantics without broadening other operation admission.

- Add exact impersonation-revoke admission on the existing atomic
  administrative quota. Preserve shared actor, tenant and trusted full-IP
  budgets, exact denial auditing and bounded retry hints without broadening
  generic organization or other operation admission.

- Add exact administrative session list/revoke/revoke-all admission on the
  existing atomic administrative quota. Preserve shared actor, tenant and
  trusted full-IP budgets, exact denial auditing and bounded retry hints
  without broadening organization, directory-sync or user-status admission.

- Add exact administrative user-ban/unban admission on the existing atomic
  administrative quota. Preserve shared actor, tenant and trusted full-IP
  budgets, exact denial auditing and bounded retry hints without broadening
  generic organization or directory-sync admission.

- Add dedicated impersonation-quorum read admission on the existing atomic
  administrative quota. Preserve shared actor, tenant and trusted full-IP
  budgets, exact denial attribution and bounded retry hints without broadening
  generic organization or directory-sync operation admission.

- Add dedicated impersonation-deny admission on the existing atomic
  administrative quota. Preserve shared actor, tenant and full-IP budgets,
  exact denial attribution and fail-closed auditing without broadening generic
  organization or directory-sync operation admission.

- Add dedicated SCIM connection-create admission on the existing atomic
  administrative quota. Preserve shared organization/directory budgets and
  exact SCIM denial attribution without broadening generic operation admission.

- Add bounded directory-sync start/cancel admission on the existing shared
  administrative rate owner. Both exact operations consume the same atomic
  actor, tenant and trusted-IP budgets as organization mutations and retain
  their true operation IDs in required denial auditing. Existing organization
  admission accepts no additional operations.

- Add an independently selected current-member permission-check endpoint using
  the native evaluator, exact organization policy epoch and shared safe rates.
  Return explicit allow/deny only for matching native revisions; stale authority,
  failures and malformed inputs disclose no decision. This exact-resource profile
  accepts no actor, tenant, arbitrary context, wildcard, body or request-key
  overrides. Disabled selection exposes neither route nor metadata.

- Add independently selected strict-bearer custom-role create/get/list/update/
  delete using native typed statements, original keys, exact epochs and terminal
  deletion recovery. Shared rates, current manager/session authority and native
  permission policy remain mandatory; failed reads disclose no partial result.
  Disabled selections expose no routes or metadata. Existing Service ports remain
  compatible, and bindings/permission checks stay native-only.

- Add independently selected bearer team create/update/delete and manager-only
  team pagination through narrow native ports. Original keys, exact epochs and
  natural terminal history remain native-owned; no caller command, revived team
  identity or fabricated membership is exposed. Shared rates and current sessions
  apply; unknown/late receipts retain safe outcome and failed pages disclose no
  partial data. Exact team reads remain native-only.

- Add independently selected bearer team admission, exact-binding removal,
  current-user teams and team-member pagination through narrow native ports.
  Exact intent, current authorization and atomic effects remain native-owned;
  keyed admission and natural removal retain original receipts without reviving
  bindings after organization readmission. Shared rate admission applies, failed
  pages disclose no partial data and disabled selections expose no metadata.

- Add independently selected strict-bearer archive/restore using exact original
  keys and native signed action proofs. Current owner authority and atomic local
  lifecycle effects stay native-owned; terminal grants never revive. Receipts
  retain original/unknown outcomes, not external cascade completion.

- Add independently selected bearer-only invitation expiry with exact versions
  and an original registered reason. Shared administrative admission and native
  manager policy retain atomic proof invalidation and natural-repeat recovery.
  No client key, caller command or recipient proof is accepted; malformed native
  receipts disclose no unrelated correlation. Unknown and late outcomes retain
  safe commitment without inventing successful terminal state.

- Add independently selected bearer-only ownership transfer with a required
  original request key, exact organization/member versions and an original
  password-action proof ID. Narrow native/proof ports retain atomic proof
  consumption, current authority and original-outcome recovery without
  extending existing Service implementations or exposing proof custody.
  Shared administrative rates apply; disabled selection exposes no route or
  metadata, and malformed or expired transport authority cannot mutate roles.

- Add independently selected owner-only invitation listing through the narrow
  `InvitationLister` port without changing existing read implementations.
  Explicit organization and limit1..100 select current-state safe metadata;
  ID continuation, strict bearer/HTTPS and shared safe rates retain native
  owner authorization. Malformed or failed pages disclose no partial data;
  disabled selection exposes neither route nor metadata.

- Add independently selected bearer-only self-leave with exact organization
  version and shared safe-rate admission. The native owner derives self and
  retains last-owner protection, atomic effects and natural-repeat history.
  No target, key, caller command, proof or post-leave membership lookup is
  accepted. Unknown outcomes retain original correlation; disabled selection
  exposes no route or metadata.

- Add independently selected current-user organization listing with explicit
  bounded pagination, strict bearer/HTTPS tenant binding and shared safe rates.
  Configure `OrganizationLister` without extending the existing Service port.
  Native current membership/policy owns filtering and cursor authority; errors
  withhold the entire page and disabled selection exposes no route or metadata.

- Add independently selected strict-bearer advisory slug availability with a
  closed candidate-only GET query, shared safe-rate admission and mapped HTTPS
  tenant. Configure the narrow `SlugAvailability` owner without extending the
  existing Service interface. Responses contain only a boolean, never an
  organization identity or reservation; disabled selection exposes no route
  or metadata and late failure withholds availability.

- Add independently selected intended-recipient rejection with exact versions,
  current bearer session and canonical safe-rate admission. The native owner
  retains recipient policy, atomic rejection and natural-repeat original
  recovery; no manager, membership, proof, key or caller command is accepted.
  Responses expose validated original terminal metadata without membership or
  delivery projections; disabled selection exposes no route or metadata.

- Add independently selected strict-bearer invitation cancellation. Exact
  organization/invitation versions reach the native natural-repeat owner;
  Idempotency-Key and caller command/proof overrides are forbidden. Shared
  administrative admission and current authority apply to every attempt.
  Responses retain validated original commitment/recovery without inventing
  membership or delivery state; disabled selection exposes no route/metadata.

- Add independently selected strict-bearer invitation resend with the original
  required Idempotency-Key and exact invitation/organization versions. Preserve
  native recipient, role, exclusive expiry and original delivery observation;
  late observation failure retains known commitment without exposing delivery
  state. No current-invitation read, proof or effect ID is exported.

- Add independently selected exact-version metadata and static member-role
  updates through native original-key owners and shared administrative rates.
  Configure the narrow MetadataUpdater/MemberUpdater ports; existing Service
  implementations remain compatible. Matching retries recover original outcomes,
  while native authority and last-owner protection remain mandatory.

- Keep genuine PostgreSQL/HTTPS consumer journeys in the explicit nested
  `consumer` test module. The transport module no longer depends on Reference
  or persistence adapters just to compile its tests, allowing Reference to
  compose this feature without a reverse module dependency. Runtime APIs and
  invitation behavior are unchanged.

- Add independently selected once-only invitation acceptance through the actual
  native owner, strict bearer session and shared original-command secret rates.
  Preserve the caller-known command, signed original challenge interval and
  atomic membership/proof effects. Responses retain original outcomes and safe
  direct recovery scope, never proof or renewed authority. Configure the native
  accepter and secret limiter; Idempotency-Key is forbidden. HTTP recovery,
  resend and Reference composition are not selected by this feature.

- Add opt-in strict-bearer invitation send through the actual original-key
  native owner. Preserve exact recipient/version intent, atomic queue commitment,
  metadata-only retries and shared administrative rates. Current owner-authorized
  invitation/delivery projections never expose proof or provider custody; their
  failure retains the known original commit rather than implying rollback.
  Configure the native sender/reader and request-key expiry migration before
  selection. HTTP acceptance/resend and Reference composition remain separate.

- Add independently selected invitation recipient discovery and owner-only get
  routes through the native invitation reader, strict current bearer sessions
  and the shared safe-read budget. Recipient listing needs no membership and
  binds current verified identifier versions; owner-only get does not broaden
  recipient access. Responses are bounded address/proof-free current-state
  pages. Supply the native invitation owner and recipient-index migrations;
  invitation-only selection does not require unrelated mutation services.

- Add opt-in bearer-only create/get/member-list/add/remove routes using the
  actual transport-neutral native organization owner, canonical wire metadata,
  current session-rate custody, fixed shared atomic administrative budgets and
  bounded closed input/response handling. Create/add retain their single
  original request key; removal is non-keyed repeat with native last-owner and
  historical-receipt protection. Configure the real owner and required native
  migrations before selection; omission exposes no routes. Browser cookies,
  invitations, teams and active organization selection are not enabled.
